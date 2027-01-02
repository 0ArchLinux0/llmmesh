package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/actions"
	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/prober"
	"github.com/0ArchLinux0/llmmesh/internal/server"
	"github.com/0ArchLinux0/llmmesh/internal/setup"
	"github.com/0ArchLinux0/llmmesh/internal/store"
)

// AppOptions configures the in-process llmmesh desktop application.
type AppOptions struct {
	Version            string
	LocalListen        string
	DataDir            string
	ConfigDir          string
	OMPDir             string
	PiDir              string
	OpenCodeConfigPath string
	AutostartDir       string
	ProbeInterval      time.Duration
	Hostname           string
	Logger             *slog.Logger
}

// DesktopApp runs the llmmesh HTTP control plane in-process with dual-listener support:
// a loopback UI listener (with local setup APIs enabled) and an optional cluster listener.
type DesktopApp struct {
	opts      AppOptions
	store     *store.Store
	srv       *server.Server
	configDir string
	logger    *slog.Logger

	rootCtx    context.Context
	rootCancel context.CancelFunc

	localHTTPMu sync.Mutex
	localAddr   string
	localHTTP   *http.Server
	localWG     sync.WaitGroup

	clusterMu   sync.Mutex
	clusterAddr string
	clusterHTTP *http.Server
	clusterWG   sync.WaitGroup
}

// NewDesktopApp initializes Store, loads credentials/follower env if present, and creates Server.
func NewDesktopApp(opts AppOptions) (*DesktopApp, error) {
	if strings.TrimSpace(opts.LocalListen) == "" {
		opts.LocalListen = "127.0.0.1:8480"
	}
	if opts.ProbeInterval <= 0 {
		opts.ProbeInterval = 15 * time.Second
	}
	if strings.TrimSpace(opts.Hostname) == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			opts.Hostname = h
		} else {
			opts.Hostname = "localhost"
		}
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}

	cfgDir, err := setup.ResolveConfigDir(opts.ConfigDir)
	if err != nil {
		return nil, fmt.Errorf("resolve config dir: %w", err)
	}

	credEnv, _ := setup.ReadEnvFile(setup.CredentialsPath(cfgDir))
	followEnv, _ := setup.ReadEnvFile(setup.FollowerEnvPath(cfgDir))

	// Populate process env defaults from credentials.env BEFORE opening Store,
	// initializing Prober, or constructing Server so GUI launches (Finder/LaunchServices)
	// inherit LLMMESH_DATA_DIR, LLMMESH_ENABLE_MODE_CONTROL, and worker *_API_KEY vars.
	loadedEnvKeys := setup.ApplyEnvDefaults(credEnv)

	st, err := store.Open(opts.DataDir)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}

	apiToken := strings.TrimSpace(credEnv["LLMMESH_API_TOKEN"])
	if apiToken == "" {
		apiToken = strings.TrimSpace(followEnv["LLMMESH_API_TOKEN"])
	}
	if apiToken == "" {
		apiToken = strings.TrimSpace(os.Getenv("LLMMESH_API_TOKEN"))
	}
	followPrimary := strings.TrimSpace(followEnv["LLMMESH_FOLLOW_PRIMARY"])
	followToken := strings.TrimSpace(followEnv["LLMMESH_FOLLOW_TOKEN"])
	primaryURL := strings.TrimSpace(credEnv["LLMMESH_PRIMARY_URL"])
	if primaryURL == "" {
		primaryURL = followPrimary
	}
	enableModeControl := followPrimary == "" && setup.ParseBoolEnv(envOrMap("LLMMESH_ENABLE_MODE_CONTROL", credEnv))
	allowSecretExport := setup.ParseBoolEnv(envOrMap("LLMMESH_ALLOW_SECRET_EXPORT", credEnv))
	trustTailscaleUI := setup.ParseBoolEnv(envOrMap("LLMMESH_TRUST_TAILSCALE_UI", credEnv))
	transport := parseDesktopTransport(envOrMap("LLMMESH_TRANSPORT", credEnv))

	_, stateStatErr := os.Stat(st.StatePath())
	initialized := stateStatErr == nil || len(st.ListNodes()) > 0 || followPrimary != ""

	exe, _ := os.Executable()
	rootCtx, rootCancel := context.WithCancel(context.Background())

	app := &DesktopApp{
		opts:       opts,
		store:      st,
		configDir:  cfgDir,
		logger:     logger,
		rootCtx:    rootCtx,
		rootCancel: rootCancel,
	}

	pr := prober.New(prober.Options{
		LocalHostname: opts.Hostname,
		Transport:     transport,
	})
	modes := actions.NewController(enableModeControl, nil)

	app.srv = server.New(st, pr, modes, server.Config{
		Version:             opts.Version,
		Hostname:            opts.Hostname,
		APIToken:            apiToken,
		AllowSecretExport:   allowSecretExport,
		EnableLocalSetupAPI: true,
		TrustTailscaleUI:    trustTailscaleUI,
		Initialized:         &initialized,
		ConfigDir:           cfgDir,
		OMPDir:              opts.OMPDir,
		PiDir:               opts.PiDir,
		OpenCodeConfigPath:  opts.OpenCodeConfigPath,
		AutostartDir:        opts.AutostartDir,
		Transport:           transport,
		DesktopExecutable:   exe,
		LocalListenAddr:     opts.LocalListen,
		PrimaryURL:          primaryURL,
		FollowPrimary:       followPrimary,
		FollowToken:         followToken,
		FollowInterval:      30 * time.Second,
		ProbeInterval:       opts.ProbeInterval,
		Logger:              logger,
		OnClusterConfigChanged: func(update server.ClusterRuntimeUpdate) error {
			return app.handleClusterUpdate(update)
		},
	})

	logger.Info("desktop configuration loaded",
		"config_dir", cfgDir,
		"data_dir", st.DataDir(),
		"loaded_env_keys", len(loadedEnvKeys),
		"mode_control", enableModeControl,
		"allow_secret_export", allowSecretExport,
		"transport", string(transport),
	)

	return app, nil
}

// Start binds the loopback UI listener, starts background loops, and optionally binds the cluster listener.
func (a *DesktopApp) Start() error {
	ln, err := net.Listen("tcp", a.opts.LocalListen)
	if err != nil {
		return fmt.Errorf("listen local UI %s: %w", a.opts.LocalListen, err)
	}
	a.localHTTPMu.Lock()
	a.localAddr = ln.Addr().String()
	a.localHTTP = a.srv.NewHTTPServer(a.localAddr)
	a.localHTTPMu.Unlock()
	a.srv.SetLocalListenAddr(a.localAddr)

	a.localWG.Add(1)
	go func() {
		defer a.localWG.Done()
		if err := a.localHTTP.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.logger.Error("local UI listener failed", "addr", a.localAddr, "error", err)
		}
	}()

	a.srv.StartFollowerLoop(a.rootCtx)
	a.srv.StartProberLoop(a.rootCtx)

	// If already initialized with a non-loopback primary or follower address on this machine, try binding it cleanly.
	if a.srv.IsInitialized() {
		if envMap, err := setup.ReadEnvFile(setup.CredentialsPath(a.configDir)); err == nil {
			if !a.srv.IsReadOnly() {
				if p := strings.TrimSpace(envMap["LLMMESH_PRIMARY_URL"]); p != "" {
					if addr := hostPortFromURL(p); addr != "" && addr != a.LocalAddr() && isLocalBindableIP(addr) {
						if err := a.bindClusterListener(addr); err != nil {
							a.logger.Warn("cluster listener bind skipped/failed", "addr", addr, "error", err)
						}
					}
				}
			} else if servers := strings.TrimSpace(envMap["LLMMESH_SERVERS"]); servers != "" {
				for _, entry := range strings.Split(servers, ",") {
					if addr := hostPortFromURL(entry); addr != "" && addr != a.LocalAddr() && isLocalBindableIP(addr) {
						if err := a.bindClusterListener(addr); err != nil {
							a.logger.Warn("follower cluster listener bind skipped/failed", "addr", addr, "error", err)
						} else {
							break
						}
					}
				}
			}
		}
	}

	a.logger.Info("llmmesh-desktop ready",
		"local_ui", "http://"+a.LocalAddr(),
		"initialized", a.srv.IsInitialized(),
		"state_path", a.store.StatePath(),
	)
	return nil
}

func (a *DesktopApp) handleClusterUpdate(update server.ClusterRuntimeUpdate) error {
	addr := strings.TrimSpace(update.ClusterListenAddr)
	if addr == "" || addr == a.LocalAddr() {
		return nil
	}
	if err := a.bindClusterListener(addr); err != nil {
		a.logger.Warn("cluster listener bind skipped/failed", "addr", addr, "error", err)
		return err
	}
	return nil
}

func (a *DesktopApp) bindClusterListener(addr string) error {
	a.clusterMu.Lock()
	defer a.clusterMu.Unlock()
	if a.clusterAddr == addr && a.clusterHTTP != nil {
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if a.clusterHTTP != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = a.clusterHTTP.Shutdown(ctx)
		cancel()
	}
	srv := a.srv.NewHTTPServer(ln.Addr().String())
	a.clusterAddr = ln.Addr().String()
	a.clusterHTTP = srv
	a.srv.SetClusterListenAddr(a.clusterAddr)

	a.clusterWG.Add(1)
	go func() {
		defer a.clusterWG.Done()
		a.logger.Info("cluster listener active", "addr", srv.Addr)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.logger.Error("cluster listener failed", "addr", srv.Addr, "error", err)
		}
	}()
	return nil
}

// LocalAddr returns the bound loopback address (host:port).
func (a *DesktopApp) LocalAddr() string {
	a.localHTTPMu.Lock()
	defer a.localHTTPMu.Unlock()
	return a.localAddr
}

// ClusterAddr returns the bound Tailscale/LAN cluster listener address, if any.
func (a *DesktopApp) ClusterAddr() string {
	a.clusterMu.Lock()
	defer a.clusterMu.Unlock()
	return a.clusterAddr
}

// DashboardBootstrapURL issues a single-use nonce and returns the local auto-auth URL.
func (a *DesktopApp) DashboardBootstrapURL() (string, error) {
	nonce, err := a.srv.IssueLocalBootstrapNonce()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("http://%s/#bootstrap=%s", a.LocalAddr(), nonce), nil
}

// StatusSummary returns a short label suitable for the tray menu header.
func (a *DesktopApp) StatusSummary() string {
	if !a.srv.IsInitialized() {
		return "llmmesh · Setup Required"
	}
	nodes, _, snaps := a.store.StateSnapshot()
	online := 0
	for _, n := range nodes {
		if sn, ok := snaps[n.ID]; ok && sn.Online {
			online++
		}
	}
	role := "Primary"
	if a.srv.IsReadOnly() {
		role = "Follower"
	}
	return fmt.Sprintf("llmmesh (%s) · %d/%d Online", role, online, len(nodes))
}

// ProbeNow triggers an immediate coalesced cluster probe.
func (a *DesktopApp) ProbeNow() {
	ctx, cancel := context.WithTimeout(a.rootCtx, 10*time.Second)
	defer cancel()
	a.srv.ProbeClusterNow(ctx)
}

// BuildInvite constructs the current Primary invite token from credentials.env or runtime state.
func (a *DesktopApp) BuildInvite() (string, error) {
	envMap, _ := setup.ReadEnvFile(setup.CredentialsPath(a.configDir))
	primary := strings.TrimSpace(envMap["LLMMESH_PRIMARY_URL"])
	if primary == "" {
		primary = "http://" + a.LocalAddr()
	}
	tok := strings.TrimSpace(envMap["LLMMESH_API_TOKEN"])
	if tok == "" {
		tok = a.srv.APIToken()
	}
	return setup.EncodeInvite(primary, tok)
}

func (a *DesktopApp) autostartCfg() setup.AutostartConfig {
	exe, _ := os.Executable()
	return setup.AutostartConfig{
		OverrideDir: a.opts.AutostartDir,
		Executable:  exe,
	}
}

// AutostartEnabled reports whether login autostart is currently enabled.
func (a *DesktopApp) AutostartEnabled() bool {
	enabled, _, _ := setup.AutostartStatus(a.autostartCfg())
	return enabled
}

// SetAutostart enables or disables login autostart.
func (a *DesktopApp) SetAutostart(enabled bool) error {
	_, err := setup.SetAutostart(a.autostartCfg(), enabled)
	return err
}

// Shutdown cleanly stops listeners and background loops.
func (a *DesktopApp) Shutdown() {
	a.rootCancel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	a.localHTTPMu.Lock()
	ls := a.localHTTP
	a.localHTTPMu.Unlock()
	if ls != nil {
		_ = ls.Shutdown(ctx)
	}

	a.clusterMu.Lock()
	cs := a.clusterHTTP
	a.clusterMu.Unlock()
	if cs != nil {
		_ = cs.Shutdown(ctx)
	}

	a.srv.WaitFollowerLoop()
	a.srv.WaitProberLoop()
	a.localWG.Wait()
	a.clusterWG.Wait()
}

func hostPortFromURL(raw string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(raw), "http://"), "https://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func isLocalBindableIP(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	target := net.ParseIP(host)
	if target == nil || target.IsLoopback() {
		return false
	}
	netInfo := setup.DetectLocalNetwork()
	for _, ip := range append(netInfo.TailscaleIPs, netInfo.LANIPs...) {
		if ip == host {
			return true
		}
	}
	return false
}

func envOrMap(key string, m map[string]string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return strings.TrimSpace(m[key])
}

func parseDesktopTransport(raw string) model.TransportMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "lan":
		return model.TransportLAN
	case "tailscale":
		return model.TransportTailscale
	default:
		return model.TransportAuto
	}
}
