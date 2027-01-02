package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/0ArchLinux0/llmmesh/internal/actions"
	"github.com/0ArchLinux0/llmmesh/internal/exporter"
	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/prober"
	"github.com/0ArchLinux0/llmmesh/internal/setup"
	"github.com/0ArchLinux0/llmmesh/internal/store"
	"github.com/0ArchLinux0/llmmesh/internal/web"
)

// ClusterRuntimeUpdate notifies a desktop host when init-primary or join updates cluster topology.
type ClusterRuntimeUpdate struct {
	Mode              string
	ClusterListenAddr string
	PrimaryURL        string
	APIToken          string
}

const (
	defaultProbeInterval  = 15 * time.Second
	defaultFollowInterval = 30 * time.Second
	followRequestTimeout  = 3 * time.Second
	maxRequestBodyBytes   = 1 << 20 // 1 MiB
	maxFollowBodyBytes    = 2 << 20 // 2 MiB
)

// Config configures the llmmesh HTTP control plane server.
type Config struct {
	Version                string
	Hostname               string
	APIToken               string
	RequireAuthRead        bool
	AllowSecretExport      bool
	EnableLocalSetupAPI    bool
	TrustTailscaleUI       bool
	Initialized            *bool
	ConfigDir              string
	OMPDir                 string
	PiDir                  string
	OpenCodeConfigPath     string
	AutostartDir           string
	Transport              model.TransportMode
	DesktopExecutable      string
	DesktopArgs            []string
	LocalListenAddr        string
	ClusterListenAddr      string
	PrimaryURL             string
	OnClusterConfigChanged func(ClusterRuntimeUpdate) error
	ProbeInterval          time.Duration
	ReadOnly               bool
	FollowPrimary          string
	FollowInterval         time.Duration
	FollowToken            string
	FollowHTTPClient       *http.Client
	Logger                 *slog.Logger
}

// NodeView enriches a static Node with its RAM ProbeSnapshot and host-aware endpoint.
type NodeView struct {
	Node       model.Node                `json:"node"`
	Snapshot   *model.ProbeSnapshot      `json:"snapshot,omitempty"`
	Endpoint   exporter.ResolvedEndpoint `json:"endpoint"`
	ActiveMode string                    `json:"active_mode,omitempty"`
}

// StatusResponse summarizes cluster control-plane status.
type StatusResponse struct {
	Version              string     `json:"version"`
	Hostname             string     `json:"hostname"`
	NodesTotal           int        `json:"nodes_total"`
	NodesOnline          int        `json:"nodes_online"`
	RolesTotal           int        `json:"roles_total"`
	AuthEnabled          bool       `json:"auth_enabled"`
	AuthReadRequired     bool       `json:"auth_read_required"`
	ModeControlEnabled   bool       `json:"mode_control_enabled"`
	ReadOnly             bool       `json:"read_only"`
	FollowPrimary        string     `json:"follow_primary,omitempty"`
	FollowLastSync       *time.Time `json:"follow_last_sync,omitempty"`
	FollowLastError      string     `json:"follow_last_error,omitempty"`
	ProbeIntervalSeconds int        `json:"probe_interval_seconds"`
	UptimeSeconds        int64      `json:"uptime_seconds"`
	StartedAt            time.Time  `json:"started_at"`
}

type probeFlight struct {
	done  chan struct{}
	snaps []model.ProbeSnapshot
}

// Server implements the zero-proxy llmmesh REST API, embedded UI, background prober,
// singleflight probe coalescing, and optional read-only Follower mirror loop.
type Server struct {
	cfg          Config
	store        *store.Store
	prober       *prober.Prober
	modes        *actions.Controller
	ompExp       *exporter.OMPExporter
	jsonExp      *exporter.JSONSDKExporter
	followClient *http.Client
	logger       *slog.Logger
	startedAt    time.Time
	handler      http.Handler

	stateMu           sync.RWMutex
	apiToken          string
	readOnly          bool
	followPrimary     string
	followToken       string
	followInterval    time.Duration
	initialized       bool
	primaryURL        string
	localListenAddr   string
	clusterListenAddr string

	probeWG       sync.WaitGroup
	probeFlightMu sync.Mutex
	probeInFlight *probeFlight

	followWG        sync.WaitGroup
	followCancelMu  sync.Mutex
	followCancel    context.CancelFunc
	followMu        sync.RWMutex
	followETag      string
	followLastSync  time.Time
	followLastError string

	nonceMu sync.Mutex
	nonces  map[string]time.Time
	nowFn   func() time.Time
	pair    *pairingManager
}

// New constructs a Server ready to mount on an http.Server or httptest.Server.
func New(st *store.Store, pr *prober.Prober, modes *actions.Controller, cfg Config) *Server {
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	if strings.TrimSpace(cfg.Hostname) == "" {
		if h, err := os.Hostname(); err == nil {
			cfg.Hostname = h
		} else {
			cfg.Hostname = "localhost"
		}
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = defaultProbeInterval
	}
	cfg.FollowPrimary = strings.TrimRight(strings.TrimSpace(cfg.FollowPrimary), "/")
	// Split-brain guard: following a Primary ALWAYS enforces read-only mode.
	if cfg.FollowPrimary != "" {
		cfg.ReadOnly = true
	}
	if cfg.FollowInterval <= 0 {
		cfg.FollowInterval = defaultFollowInterval
	}
	cfg.APIToken = strings.TrimSpace(cfg.APIToken)
	if cfg.EnableLocalSetupAPI && cfg.APIToken == "" {
		gen, err := setup.GenerateAPIToken()
		if err != nil {
			panic(fmt.Sprintf("llmmesh: failed to generate API token for local setup API: %v", err))
		}
		cfg.APIToken = gen
	}
	if strings.TrimSpace(cfg.FollowToken) == "" {
		cfg.FollowToken = cfg.APIToken
	}
	initVal := true
	if cfg.Initialized != nil {
		initVal = *cfg.Initialized
	} else if cfg.EnableLocalSetupAPI {
		initVal = len(st.ListNodes()) > 0 || cfg.FollowPrimary != ""
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if modes == nil {
		modes = actions.NewController(false, nil)
	}
	if pr == nil {
		pr = prober.New(prober.Options{LocalHostname: cfg.Hostname})
	}
	followClient := cfg.FollowHTTPClient
	if followClient == nil {
		followClient = &http.Client{Timeout: followRequestTimeout}
	}

	s := &Server{
		cfg:               cfg,
		store:             st,
		prober:            pr,
		modes:             modes,
		ompExp:            exporter.NewOMPExporter(),
		jsonExp:           exporter.NewJSONSDKExporter(),
		followClient:      followClient,
		logger:            logger,
		startedAt:         time.Now().UTC(),
		apiToken:          cfg.APIToken,
		readOnly:          cfg.ReadOnly,
		followPrimary:     cfg.FollowPrimary,
		followToken:       strings.TrimSpace(cfg.FollowToken),
		followInterval:    cfg.FollowInterval,
		initialized:       initVal,
		primaryURL:        strings.TrimRight(strings.TrimSpace(cfg.PrimaryURL), "/"),
		localListenAddr:   strings.TrimSpace(cfg.LocalListenAddr),
		clusterListenAddr: strings.TrimSpace(cfg.ClusterListenAddr),
		nonces:            make(map[string]time.Time),
		nowFn:             time.Now,
		pair:              newPairingManager(),
	}
	s.handler = s.buildRouter()
	return s
}

// APIToken returns the current Bearer API token safely.
func (s *Server) APIToken() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.apiToken
}

// SetAPIToken updates the runtime Bearer API token safely.
func (s *Server) SetAPIToken(tok string) {
	s.stateMu.Lock()
	s.apiToken = strings.TrimSpace(tok)
	s.stateMu.Unlock()
}

// IsInitialized reports whether the server has been initialized as Primary or Follower.
func (s *Server) IsInitialized() bool {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.initialized
}

// SetInitialized updates the initialized flag safely.
func (s *Server) SetInitialized(v bool) {
	s.stateMu.Lock()
	s.initialized = v
	s.stateMu.Unlock()
}

// SetLocalListenAddr updates the resolved local loopback UI listen address (e.g. after binding :0).
func (s *Server) SetLocalListenAddr(addr string) {
	s.stateMu.Lock()
	s.localListenAddr = strings.TrimSpace(addr)
	s.stateMu.Unlock()
}

func (s *Server) currentLocalListenAddr() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.localListenAddr
}

// SetClusterListenAddr updates the active cluster listen address safely.
func (s *Server) SetClusterListenAddr(addr string) {
	s.stateMu.Lock()
	s.clusterListenAddr = strings.TrimSpace(addr)
	s.stateMu.Unlock()
}

func (s *Server) currentClusterListenAddr() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.clusterListenAddr
}

// IsReadOnly reports whether mutating cluster endpoints are disabled.
func (s *Server) IsReadOnly() bool {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.readOnly
}

// ProbeClusterNow executes a singleflight-coalesced probe across all registered nodes.
func (s *Server) ProbeClusterNow(ctx context.Context) []model.ProbeSnapshot {
	return s.probeCluster(ctx)
}

func (s *Server) currentFollowConfig() (primary string, token string, interval time.Duration) {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.followPrimary, s.followToken, s.followInterval
}

func (s *Server) currentPrimaryURL() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	if s.followPrimary != "" {
		return s.followPrimary
	}
	return s.primaryURL
}

// Handler returns the root http.Handler with middleware attached.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// NewHTTPServer constructs an *http.Server with explicit slowloris/hung-socket
// timeouts sized safely for both REST APIs and allowlisted mode-control operations.
func (s *Server) NewHTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// StartProberLoop launches the background node prober loop until ctx is canceled.
// Probe snapshots are written strictly to RAM and never touch state.json.
func (s *Server) StartProberLoop(ctx context.Context) {
	s.probeWG.Add(1)
	go func() {
		defer s.probeWG.Done()
		s.probeCluster(ctx)

		ticker := time.NewTicker(s.cfg.ProbeInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.probeCluster(ctx)
			}
		}
	}()
}

// WaitProberLoop blocks until the background prober goroutine exits.
func (s *Server) WaitProberLoop() {
	s.probeWG.Wait()
}

// StartFollowerLoop launches the periodic read-only state mirroring loop against FollowPrimary.
// No-op when FollowPrimary is empty.
func (s *Server) StartFollowerLoop(ctx context.Context) {
	primary, _, interval := s.currentFollowConfig()
	if primary == "" {
		return
	}
	s.startFollowerWithInterval(ctx, interval)
}

// StartOrRestartFollower transitions the server into read-only Follower mode and (re)starts syncing.
func (s *Server) StartOrRestartFollower(ctx context.Context, primary, token string, interval time.Duration) {
	primary = strings.TrimRight(strings.TrimSpace(primary), "/")
	if interval <= 0 {
		interval = defaultFollowInterval
	}
	s.stateMu.Lock()
	s.followPrimary = primary
	s.followToken = strings.TrimSpace(token)
	s.followInterval = interval
	s.readOnly = primary != ""
	s.primaryURL = primary
	s.stateMu.Unlock()

	s.followCancelMu.Lock()
	if s.followCancel != nil {
		s.followCancel()
		s.followCancel = nil
	}
	s.followCancelMu.Unlock()
	s.followWG.Wait()

	if primary != "" {
		s.startFollowerWithInterval(ctx, interval)
	}
}

func (s *Server) startFollowerWithInterval(parent context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultFollowInterval
	}
	loopCtx, cancel := context.WithCancel(parent)
	s.followCancelMu.Lock()
	s.followCancel = cancel
	s.followCancelMu.Unlock()

	s.followWG.Add(1)
	go func() {
		defer s.followWG.Done()
		_ = s.SyncFromPrimaryOnce(loopCtx)

		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-loopCtx.Done():
				return
			case <-ticker.C:
				_ = s.SyncFromPrimaryOnce(loopCtx)
			}
		}
	}()
}

// WaitFollowerLoop blocks until the follower mirror goroutine exits.
func (s *Server) WaitFollowerLoop() {
	s.followCancelMu.Lock()
	if s.followCancel != nil {
		s.followCancel()
		s.followCancel = nil
	}
	s.followCancelMu.Unlock()
	s.followWG.Wait()
}

// SyncFromPrimaryOnce pulls GET <primary>/api/v1/state using ETag/If-None-Match.
// On 200 OK it atomically updates local state.json only if canonical bytes changed,
// and triggers an immediate coalesced probe if the node set changed.
// On 304 Not Modified it updates follow_last_sync in RAM without touching disk.
// On error it preserves existing state.json and records follow_last_error in RAM.
func (s *Server) SyncFromPrimaryOnce(ctx context.Context) error {
	primary, followTok, _ := s.currentFollowConfig()
	if primary == "" {
		return nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, followRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, primary+"/api/v1/state", nil)
	if err != nil {
		s.recordFollowError(err)
		return err
	}
	req.Header.Set("Accept", "application/json")
	if tok := strings.TrimSpace(followTok); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	s.followMu.RLock()
	etag := s.followETag
	s.followMu.RUnlock()
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := s.followClient.Do(req)
	if err != nil {
		s.recordFollowError(err)
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode == http.StatusNotModified {
		s.followMu.Lock()
		if newETag := strings.TrimSpace(resp.Header.Get("ETag")); newETag != "" {
			s.followETag = newETag
		}
		s.followLastSync = time.Now().UTC()
		s.followLastError = ""
		s.followMu.Unlock()
		return nil
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		err := fmt.Errorf("primary state sync HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		s.recordFollowError(err)
		return err
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFollowBodyBytes+1))
	if err != nil {
		s.recordFollowError(err)
		return err
	}
	if len(raw) > maxFollowBodyBytes {
		err := fmt.Errorf("primary state payload exceeds %d bytes", maxFollowBodyBytes)
		s.recordFollowError(err)
		return err
	}

	var sf model.StateFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		err = fmt.Errorf("parse primary state JSON: %w", err)
		s.recordFollowError(err)
		return err
	}

	_, nodesChanged, err := s.store.ReplaceState(sf)
	if err != nil {
		s.recordFollowError(err)
		return err
	}

	s.followMu.Lock()
	if newETag := strings.TrimSpace(resp.Header.Get("ETag")); newETag != "" {
		s.followETag = newETag
	}
	s.followLastSync = time.Now().UTC()
	s.followLastError = ""
	s.followMu.Unlock()

	if nodesChanged {
		s.probeCluster(ctx)
	}
	return nil
}

func (s *Server) recordFollowError(err error) {
	if err == nil {
		return
	}
	s.followMu.Lock()
	s.followLastError = err.Error()
	s.followMu.Unlock()
	s.logger.Warn("follower primary state sync failed; retaining local state.json",
		"primary", s.cfg.FollowPrimary, "error", err.Error())
}

// probeCluster executes a singleflight-coalesced cluster probe so concurrent
// POST /api/v1/probe calls and background ticks share one in-flight probe burst.
func (s *Server) probeCluster(ctx context.Context) []model.ProbeSnapshot {
	s.probeFlightMu.Lock()
	if flight := s.probeInFlight; flight != nil {
		s.probeFlightMu.Unlock()
		select {
		case <-flight.done:
			return cloneSnapshotSlice(flight.snaps)
		case <-ctx.Done():
			return nil
		}
	}
	flight := &probeFlight{done: make(chan struct{})}
	s.probeInFlight = flight
	s.probeFlightMu.Unlock()

	// Detach from any single caller's cancellation while keeping a hard upper bound
	// so one aborted HTTP request does not cancel the shared probe for other waiters.
	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()

	nodes := s.store.ListNodes()
	var snaps []model.ProbeSnapshot
	if len(nodes) > 0 {
		snaps = s.prober.ProbeAll(runCtx, nodes)
		s.store.SetSnapshots(snaps)
	}

	flight.snaps = snaps

	s.probeFlightMu.Lock()
	s.probeInFlight = nil
	s.probeFlightMu.Unlock()
	close(flight.done)

	return cloneSnapshotSlice(snaps)
}

func cloneSnapshotSlice(in []model.ProbeSnapshot) []model.ProbeSnapshot {
	if len(in) == 0 {
		return nil
	}
	out := make([]model.ProbeSnapshot, len(in))
	for i, s := range in {
		out[i] = model.CloneSnapshot(s)
	}
	return out
}

func (s *Server) buildRouter() http.Handler {
	mux := http.NewServeMux()

	// Embedded offline UI & public health endpoint
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /healthz", s.handleHealthz)

	// Local desktop bootstrap & GUI setup APIs (strict 4-layer guard inside handlers)
	mux.HandleFunc("POST /api/v1/auth/bootstrap", s.handleAuthBootstrap)
	mux.HandleFunc("POST /api/v1/auth/session", s.handleAuthSession)
	mux.HandleFunc("GET /api/v1/setup/state", s.requireLocalSetupAPI(true, s.handleSetupState))
	mux.HandleFunc("POST /api/v1/setup/check-port", s.requireLocalSetupAPI(false, s.handleSetupCheckPort))
	mux.HandleFunc("POST /api/v1/setup/scan", s.requireLocalSetupAPI(false, s.handleSetupScan))
	mux.HandleFunc("POST /api/v1/setup/init-primary", s.requireLocalSetupAPI(false, s.handleSetupInitPrimary))
	mux.HandleFunc("POST /api/v1/setup/join", s.requireLocalSetupAPI(false, s.handleSetupJoin))
	mux.HandleFunc("GET /api/v1/setup/invite", s.requireLocalSetupAPI(false, s.handleSetupInvite))
	mux.HandleFunc("POST /api/v1/setup/pair-request", s.requireLocalSetupAPI(false, s.handleSetupPairRequest))
	mux.HandleFunc("POST /api/v1/setup/pair-complete", s.requireLocalSetupAPI(false, s.handleSetupPairComplete))
	mux.HandleFunc("GET /api/v1/setup/clients", s.requireLocalSetupAPI(false, s.handleSetupClients))
	mux.HandleFunc("POST /api/v1/setup/connect/omp", s.requireLocalSetupAPI(false, s.handleSetupConnectOMP))
	mux.HandleFunc("POST /api/v1/setup/connect/pi", s.requireLocalSetupAPI(false, s.handleSetupConnectPi))
	mux.HandleFunc("POST /api/v1/setup/connect/opencode", s.requireLocalSetupAPI(false, s.handleSetupConnectOpenCode))
	mux.HandleFunc("POST /api/v1/setup/chat/completions", s.requireLocalSetupAPI(false, s.handleSetupChatCompletions))
	mux.HandleFunc("GET /api/v1/setup/doctor", s.requireLocalSetupAPI(false, s.handleSetupDoctor))
	mux.HandleFunc("GET /api/v1/setup/autostart", s.requireLocalSetupAPI(false, s.handleSetupGetAutostart))
	mux.HandleFunc("POST /api/v1/setup/autostart", s.requireLocalSetupAPI(false, s.handleSetupSetAutostart))

	// Option B 6-digit pairing handshake (Primary only; read-only Follower returns 405)
	mux.HandleFunc("POST /api/v1/pair/start", s.requireWritable(s.handlePairStart))
	mux.HandleFunc("POST /api/v1/pair/request", s.requireWritable(s.handlePairRequest))
	mux.HandleFunc("GET /api/v1/pair/status", s.requireWritable(s.handlePairStatus))
	mux.HandleFunc("POST /api/v1/pair/approve", s.requireWritable(s.handlePairApprove))
	mux.HandleFunc("POST /api/v1/pair/deny", s.requireWritable(s.handlePairDeny))
	mux.HandleFunc("POST /api/v1/pair/cancel", s.requireWritable(s.handlePairCancel))
	mux.HandleFunc("POST /api/v1/pair/claim", s.requireWritable(s.handlePairClaim))

	// Control plane status, HA state export, & cluster probe
	mux.HandleFunc("GET /api/v1/status", s.handleStatus)
	mux.HandleFunc("GET /api/v1/state", s.handleGetState)
	mux.HandleFunc("POST /api/v1/probe", s.handleProbeAll)

	// Nodes CRUD + node probe + opt-in mode switching
	mux.HandleFunc("GET /api/v1/nodes", s.handleListNodes)
	mux.HandleFunc("GET /api/v1/nodes/{id}", s.handleGetNode)
	mux.HandleFunc("POST /api/v1/nodes", s.requireWritable(s.handleCreateNode))
	mux.HandleFunc("PUT /api/v1/nodes/{id}", s.requireWritable(s.handleUpdateNode))
	mux.HandleFunc("DELETE /api/v1/nodes/{id}", s.requireWritable(s.handleDeleteNode))
	mux.HandleFunc("POST /api/v1/nodes/{id}/probe", s.handleProbeNode)
	mux.HandleFunc("POST /api/v1/nodes/{id}/resources", s.handleNodeResources)
	mux.HandleFunc("GET /api/v1/nodes/{id}/runtime", s.handleGetNodeRuntime)
	mux.HandleFunc("POST /api/v1/nodes/{id}/runtime", s.requireWritable(s.handleApplyNodeRuntime))
	mux.HandleFunc("POST /api/v1/nodes/{id}/mode", s.handleSwitchMode)

	// Roles CRUD
	mux.HandleFunc("GET /api/v1/roles", s.handleListRoles)
	mux.HandleFunc("GET /api/v1/roles/{id}", s.handleGetRole)
	mux.HandleFunc("POST /api/v1/roles", s.requireWritable(s.handleCreateRole))
	mux.HandleFunc("PUT /api/v1/roles/{id}", s.requireWritable(s.handleUpdateRole))
	mux.HandleFunc("DELETE /api/v1/roles/{id}", s.requireWritable(s.handleDeleteRole))

	// Host-aware exporters & seed import
	mux.HandleFunc("GET /api/v1/export/omp", s.handleExportOMP)
	mux.HandleFunc("GET /api/v1/export/json", s.handleExportJSON)
	mux.HandleFunc("POST /api/v1/import-seed", s.requireWritable(s.handleImportSeed))
	mux.HandleFunc("POST /api/v1/import", s.requireWritable(s.handleImportSeed))

	return s.securityHeadersMiddleware(s.authMiddleware(mux))
}

func (s *Server) requireWritable(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.IsReadOnly() {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "server is in read-only follower mode")
			return
		}
		next(w, r)
	}
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Local setup and bootstrap endpoints enforce their own stricter loopback + CSRF + nonce/Bearer guards.
		if r.URL.Path == "/api/v1/auth/bootstrap" || r.URL.Path == "/api/v1/auth/session" || strings.HasPrefix(r.URL.Path, "/api/v1/setup/") {
			next.ServeHTTP(w, r)
			return
		}
		// Pairing request and claim are self-authenticated by 6-digit PIN (+ rate limit) or 256-bit claim_secret.
		if r.URL.Path == "/api/v1/pair/request" || r.URL.Path == "/api/v1/pair/claim" {
			next.ServeHTTP(w, r)
			return
		}
		token := s.APIToken()
		if token == "" {
			next.ServeHTTP(w, r)
			return
		}
		// Health check and static UI shell remain reachable without headers.
		if r.Method == http.MethodGet && (r.URL.Path == "/" || r.URL.Path == "/healthz") {
			next.ServeHTTP(w, r)
			return
		}
		isMutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
		// GET /api/v1/state and /api/v1/pair/status expose sensitive topology / PIN metadata
		// and MUST always require Bearer auth whenever LLMMESH_API_TOKEN is configured.
		isProtectedState := r.URL.Path == "/api/v1/state" || r.URL.Path == "/api/v1/pair/status"
		if !isMutating && !isProtectedState && !s.cfg.RequireAuthRead {
			next.ServeHTTP(w, r)
			return
		}

		provided, ok := extractBearerToken(r.Header.Get("Authorization"))
		if !ok || subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="llmmesh"`)
			writeError(w, http.StatusUnauthorized, "unauthorized: valid Bearer token required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func extractBearerToken(header string) (string, bool) {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func (s *Server) handleIndex(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(web.IndexHTML)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"version":        s.cfg.Version,
		"uptime_seconds": int64(time.Since(s.startedAt).Seconds()),
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	nodes, roles, snaps := s.store.StateSnapshot()
	online := 0
	for _, n := range nodes {
		if snap, ok := snaps[n.ID]; ok && snap.Online {
			online++
		}
	}

	s.followMu.RLock()
	var lastSync *time.Time
	if !s.followLastSync.IsZero() {
		ts := s.followLastSync
		lastSync = &ts
	}
	lastErr := s.followLastError
	s.followMu.RUnlock()

	s.stateMu.RLock()
	tok := s.apiToken
	readOnly := s.readOnly
	followPrimary := s.followPrimary
	s.stateMu.RUnlock()

	writeJSON(w, http.StatusOK, StatusResponse{
		Version:              s.cfg.Version,
		Hostname:             s.cfg.Hostname,
		NodesTotal:           len(nodes),
		NodesOnline:          online,
		RolesTotal:           len(roles),
		AuthEnabled:          tok != "",
		AuthReadRequired:     tok != "" && s.cfg.RequireAuthRead,
		ModeControlEnabled:   s.modes.Enabled(),
		ReadOnly:             readOnly,
		FollowPrimary:        followPrimary,
		FollowLastSync:       lastSync,
		FollowLastError:      lastErr,
		ProbeIntervalSeconds: int(s.cfg.ProbeInterval.Seconds()),
		UptimeSeconds:        int64(time.Since(s.startedAt).Seconds()),
		StartedAt:            s.startedAt,
	})
}

func (s *Server) handleGetState(w http.ResponseWriter, r *http.Request) {
	payload, etag, _, err := s.store.CanonicalStateBytes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func etagMatches(ifNoneMatch, current string) bool {
	if strings.TrimSpace(ifNoneMatch) == "" {
		return false
	}
	norm := func(v string) string {
		v = strings.TrimSpace(v)
		v = strings.TrimPrefix(v, "W/")
		return v
	}
	target := norm(current)
	for _, candidate := range strings.Split(ifNoneMatch, ",") {
		c := norm(candidate)
		if c == "*" || c == target {
			return true
		}
	}
	return false
}

func (s *Server) resolveOptsFromRequest(r *http.Request) exporter.ResolveOptions {
	caller := strings.TrimSpace(r.URL.Query().Get("hostname"))
	if caller == "" {
		caller = strings.TrimSpace(r.URL.Query().Get("host"))
	}
	if caller == "" {
		caller = s.cfg.Hostname
	}
	transport := parseTransport(r.URL.Query().Get("transport"))
	disableLoopback := r.URL.Query().Get("disable_loopback") == "true"
	return exporter.ResolveOptions{
		CallerHostname:  caller,
		Transport:       transport,
		DisableLoopback: disableLoopback,
	}
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, _, snaps := s.store.StateSnapshot()
	opts := s.resolveOptsFromRequest(r)

	views := make([]NodeView, 0, len(nodes))
	for _, n := range nodes {
		v := NodeView{
			Node:       model.RedactNodeSecrets(n),
			Endpoint:   exporter.ResolveNodeEndpoint(n, opts),
			ActiveMode: s.modes.ActiveMode(n.ID),
		}
		if snap, ok := snaps[n.ID]; ok {
			snapCopy := snap
			v.Snapshot = &snapCopy
		}
		views = append(views, v)
	}
	writeJSON(w, http.StatusOK, views)
}

func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	n, err := s.store.GetNode(id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	opts := s.resolveOptsFromRequest(r)
	v := NodeView{
		Node:       model.RedactNodeSecrets(n),
		Endpoint:   exporter.ResolveNodeEndpoint(n, opts),
		ActiveMode: s.modes.ActiveMode(n.ID),
	}
	if snap, ok := s.store.GetSnapshot(n.ID); ok {
		v.Snapshot = &snap
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	var n model.Node
	if err := decodeJSONBody(w, r, &n); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := s.store.CreateNode(n)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, model.RedactNodeSecrets(created))
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var n model.Node
	if err := decodeJSONBody(w, r, &n); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if n.ID != "" && n.ID != id {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("body id %q does not match path id %q", n.ID, id))
		return
	}
	n.ID = id
	// Preserve an existing inline api_key when non-secret fields are updated via redacted API responses.
	if prev, err := s.store.GetNode(id); err == nil {
		if prev.APIKey != "" && n.AuthMode == "bearer" && strings.TrimSpace(n.APIKey) == "" && strings.TrimSpace(n.APIKeyEnv) == prev.APIKeyEnv {
			n.APIKey = prev.APIKey
		}
	}
	updated, err := s.store.UpdateNode(n)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, model.RedactNodeSecrets(updated))
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteNode(id); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleProbeAll(w http.ResponseWriter, r *http.Request) {
	snaps := s.probeCluster(r.Context())
	writeJSON(w, http.StatusOK, snaps)
}

func (s *Server) handleProbeNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	node, err := s.store.GetNode(id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	snap := s.prober.ProbeNode(r.Context(), node)
	s.store.SetSnapshot(snap)
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleNodeResources(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	node, err := s.store.GetNode(id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	snap, hasSnap := s.store.GetSnapshot(node.ID)
	// Refresh backend probe once on demand when no cached snapshot exists or SSH telemetry is absent.
	needsProbe := !hasSnap || (!strings.EqualFold(node.Hostname, s.cfg.Hostname) && node.ResourceProbe == nil && node.RuntimeControl == nil && node.ModeControl == nil)
	if needsProbe && s.prober != nil && node.Enabled {
		fresh := s.prober.ProbeNode(r.Context(), node)
		s.store.SetSnapshot(fresh)
		snap = fresh
		hasSnap = true
	}
	var snapPtr *model.ProbeSnapshot
	if hasSnap {
		snapCopy := snap
		snapPtr = &snapCopy
	}
	res, err := s.modes.CollectNodeResources(r.Context(), node, s.cfg.Hostname, snapPtr)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetNodeRuntime(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	node, err := s.store.GetNode(id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	var snapPtr *model.ProbeSnapshot
	if snap, ok := s.store.GetSnapshot(node.ID); ok {
		snapCopy := snap
		snapPtr = &snapCopy
	}
	writeJSON(w, http.StatusOK, s.modes.GetRuntimeStatus(node, snapPtr))
}

func (s *Server) handleApplyNodeRuntime(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	node, err := s.store.GetNode(id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	var req actions.RuntimeTuneRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var snapPtr *model.ProbeSnapshot
	if snap, ok := s.store.GetSnapshot(node.ID); ok {
		snapCopy := snap
		snapPtr = &snapCopy
	}
	res, err := s.modes.ApplyRuntimeConfig(r.Context(), node, s.cfg.Hostname, snapPtr, req)
	if err != nil {
		switch {
		case errors.Is(err, actions.ErrRuntimeControlDisabled):
			writeError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, actions.ErrInvalidRuntimeConfig):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusBadGateway, err.Error())
		}
		return
	}
	if !req.DryRun && s.prober != nil {
		go func(n model.Node) {
			timer := time.NewTimer(3 * time.Second)
			defer timer.Stop()
			<-timer.C
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			snap := s.prober.ProbeNode(ctx, n)
			s.store.SetSnapshot(snap)
		}(node)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSwitchMode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	node, err := s.store.GetNode(id)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	var req struct {
		Mode   string `json:"mode"`
		DryRun bool   `json:"dry_run"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Mode) == "" {
		writeError(w, http.StatusBadRequest, "mode is required")
		return
	}

	res, err := s.modes.SwitchMode(r.Context(), node, req.Mode, req.DryRun)
	if err != nil {
		switch {
		case errors.Is(err, actions.ErrModeControlDisabled):
			writeError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, actions.ErrModeNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, actions.ErrUnitNotAllowed):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusBadGateway, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request) {
	nodes, roles, snaps := s.store.StateSnapshot()
	opts := s.resolveOptsFromRequest(r)

	nodeMap := make(map[string]model.Node, len(nodes))
	for _, n := range nodes {
		nodeMap[n.ID] = n
	}

	// Include both enabled and disabled roles in the management view.
	resolvedEnabled, _ := exporter.ResolveRoles(exporter.Input{
		CallerHostname:  opts.CallerHostname,
		Transport:       opts.Transport,
		DisableLoopback: opts.DisableLoopback,
		Nodes:           nodes,
		Roles:           roles,
		Snapshots:       snaps,
	})
	resolvedByID := make(map[string]exporter.ResolvedRole, len(resolvedEnabled))
	for _, rr := range resolvedEnabled {
		resolvedByID[rr.Role.ID] = rr
	}

	out := make([]exporter.ResolvedRole, 0, len(roles))
	for _, role := range roles {
		if rr, ok := resolvedByID[role.ID]; ok {
			rr.Node = model.RedactNodeSecrets(rr.Node)
			out = append(out, rr)
			continue
		}
		node := nodeMap[role.NodeID]
		providerName := role.ProviderName
		if providerName == "" {
			providerName = "llmmesh-" + role.ID
		}
		status := "disabled"
		if role.Enabled && !node.Enabled {
			status = "disabled"
		}
		out = append(out, exporter.ResolvedRole{
			Role:         role,
			Node:         model.RedactNodeSecrets(node),
			ProviderName: providerName,
			Endpoint:     exporter.ResolveNodeEndpoint(node, opts),
			PrimaryModel: role.ModelID,
			Capabilities: role.Capabilities,
			Status:       status,
			Backend:      node.Backend,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetRole(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	role, err := s.store.GetRole(id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, role)
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	var role model.Role
	if err := decodeJSONBody(w, r, &role); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := s.store.CreateRole(role)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var role model.Role
	if err := decodeJSONBody(w, r, &role); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if role.ID != "" && role.ID != id {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("body id %q does not match path id %q", role.ID, id))
		return
	}
	role.ID = id
	updated, err := s.store.UpdateRole(role)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteRole(id); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) exportInputFromRequest(r *http.Request) exporter.Input {
	nodes, roles, snaps := s.store.StateSnapshot()
	opts := s.resolveOptsFromRequest(r)
	return exporter.Input{
		CallerHostname:  opts.CallerHostname,
		Transport:       opts.Transport,
		DisableLoopback: opts.DisableLoopback,
		Nodes:           nodes,
		Roles:           roles,
		Snapshots:       snaps,
		GeneratedAt:     time.Now().UTC(),
	}
}

func (s *Server) handleExportOMP(w http.ResponseWriter, r *http.Request) {
	out, err := s.ompExp.Export(s.exportInputFromRequest(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (s *Server) handleExportJSON(w http.ResponseWriter, r *http.Request) {
	in := s.exportInputFromRequest(r)
	rawSec := strings.TrimSpace(r.URL.Query().Get("include_secrets"))
	wantSecrets := rawSec == "1" || strings.EqualFold(rawSec, "true")
	if wantSecrets {
		if !s.cfg.AllowSecretExport {
			writeError(w, http.StatusForbidden, "secret export is disabled (start server with --allow-secret-export)")
			return
		}
		tok := s.APIToken()
		if tok == "" {
			writeError(w, http.StatusForbidden, "secret export requires LLMMESH_API_TOKEN to be configured")
			return
		}
		provided, ok := extractBearerToken(r.Header.Get("Authorization"))
		if !ok || subtle.ConstantTimeCompare([]byte(provided), []byte(tok)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="llmmesh"`)
			writeError(w, http.StatusUnauthorized, "unauthorized: valid Bearer token required for include_secrets=1")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		in.IncludeSecrets = true
	}

	out, err := s.jsonExp.Export(in)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (s *Server) handleImportSeed(w http.ResponseWriter, r *http.Request) {
	limited := http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		writeError(w, http.StatusBadRequest, "read seed body: "+err.Error())
		return
	}
	var seed model.SeedFile
	// yaml.v3 cleanly unmarshals both YAML and JSON documents.
	if err := yaml.Unmarshal(raw, &seed); err != nil {
		writeError(w, http.StatusBadRequest, "parse seed YAML/JSON: "+err.Error())
		return
	}
	replace := r.URL.Query().Get("replace") == "true"
	nc, rc, err := s.store.ImportSeed(seed, replace)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"imported_nodes": nc,
		"imported_roles": rc,
		"replace":        replace,
	})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, store.ErrAlreadyExists), errors.Is(err, store.ErrNodeReferenced):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrValidation), errors.Is(err, store.ErrInvalidReference):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func parseTransport(raw string) model.TransportMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "lan":
		return model.TransportLAN
	case "tailscale":
		return model.TransportTailscale
	default:
		return model.TransportAuto
	}
}
