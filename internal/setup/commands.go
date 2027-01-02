package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	ompextension "github.com/0ArchLinux0/llmmesh/integrations/omp-extension"
	"github.com/0ArchLinux0/llmmesh/internal/exporter"
	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/store"
)

// InitOptions configures `llmmesh init`.
type InitOptions struct {
	Bind           string
	UnsafeBindAll  bool
	Port           int
	DataDir        string
	ConfigDir      string
	Scan           bool
	ExtraPorts     string
	Token          string
	InstallService bool
	System         bool
	DryRun         bool
	Force          bool
	Hostname       string
}

// InviteOptions configures `llmmesh invite`.
type InviteOptions struct {
	ConfigDir string
	Primary   string
	Token     string
	EnvSafe   bool
}

// JoinOptions configures `llmmesh join`.
type JoinOptions struct {
	InviteArg      string
	InviteEnv      string
	InviteFile     string
	Primary        string
	Token          string
	Mode           string // follower | worker
	ConfigDir      string
	DataDir        string
	Bind           string
	UnsafeBindAll  bool
	Port           int
	WorkerPort     int
	NodeID         string
	Role           string
	Backend        string
	APIKeyEnv      string
	WorkerAPIKey   string
	InstallService bool
	System         bool
	DryRun         bool
	Hostname       string
}

// ConnectOptions configures `llmmesh connect <target>`.
type ConnectOptions struct {
	Target         string // omp | pi | opencode | env | python | curl
	Server         string
	Token          string
	ConfigDir      string
	Transport      string
	Shell          string // bash | zsh | fish
	OMPDir         string
	PiDir          string
	OpenCodeConfig string
	IncludeSecrets bool
	DryRun         bool
}

// DoctorOptions configures `llmmesh doctor`.
type DoctorOptions struct {
	Server         string
	Token          string
	ConfigDir      string
	OMPDir         string
	PiDir          string
	OpenCodeConfig string
}

func formatVersion(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return "dev"
	}
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		return s
	}
	if s[0] >= '0' && s[0] <= '9' && strings.ContainsRune(s, '.') {
		return "v" + s
	}
	return s
}

func primaryHostIsPrivateLAN(primaryURL string) bool {
	u, err := url.Parse(strings.TrimSpace(primaryURL))
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && IsPrivateLANIP(ip)
}

func defaultHost(override string) string {
	if h := strings.TrimSpace(override); h != "" {
		return h
	}
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return "localhost"
}

func resolveAbsDataDir(override string) (string, error) {
	d, err := store.ResolveDataDir(override)
	if err != nil {
		return "", err
	}
	if abs, err := filepath.Abs(d); err == nil {
		return abs, nil
	}
	return d, nil
}

func resolveAbsConfigDir(override string) (string, error) {
	d, err := ResolveConfigDir(override)
	if err != nil {
		return "", err
	}
	if abs, err := filepath.Abs(d); err == nil {
		return abs, nil
	}
	return d, nil
}

func validatePort(port int, name string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s %d out of range (1..65535)", name, port)
	}
	return nil
}

// RunInit implements `llmmesh init`.
func RunInit(ctx context.Context, opts InitOptions, stdout, stderr io.Writer) error {
	if opts.Port == 0 {
		opts.Port = 8480
	}
	if err := validatePort(opts.Port, "--port"); err != nil {
		return err
	}
	extraPorts, err := ParseExtraPorts(opts.ExtraPorts)
	if err != nil {
		return err
	}

	netInfo := DetectLocalNetwork()
	bindIP, advertisedIP, err := ResolveBindAddress(opts.Bind, netInfo, opts.UnsafeBindAll)
	if err != nil {
		return err
	}
	listenAddr := net.JoinHostPort(bindIP, strconv.Itoa(opts.Port))
	primaryURL := "http://" + net.JoinHostPort(advertisedIP, strconv.Itoa(opts.Port))

	configDir, err := resolveAbsConfigDir(opts.ConfigDir)
	if err != nil {
		return err
	}
	dataDir, err := resolveAbsDataDir(opts.DataDir)
	if err != nil {
		return err
	}
	credPath := CredentialsPath(configDir)
	existingEnv, err := ReadEnvFile(credPath)
	if err != nil {
		return err
	}

	token := strings.TrimSpace(opts.Token)
	tokenAction := "provided"
	if token == "" {
		if prev := strings.TrimSpace(existingEnv["LLMMESH_API_TOKEN"]); prev != "" && !opts.Force {
			token = prev
			tokenAction = "preserved"
		} else {
			token, err = GenerateAPIToken()
			if err != nil {
				return err
			}
			tokenAction = "generated"
		}
	}

	skipDiskWrites := opts.DryRun && !opts.InstallService
	if !skipDiskWrites {
		envMap := map[string]string{
			"LLMMESH_API_TOKEN":   token,
			"LLMMESH_PRIMARY_URL": primaryURL,
			"LLMMESH_SERVERS":     primaryURL,
		}
		err := MergeWriteEnvFileAtomic(credPath, []string{"LLMMESH_API_TOKEN", "LLMMESH_PRIMARY_URL", "LLMMESH_SERVERS"}, envMap)
		if err != nil {
			return err
		}
	}

	hostname := defaultHost(opts.Hostname)
	var discovered []DiscoveredWorker
	statePath := filepath.Join(dataDir, store.StateFilename)
	if opts.Scan {
		scanPorts := MergeScanPorts(DefaultScanPorts, extraPorts)
		discovered = ScanLocalPorts(ctx, scanPorts, netInfo, hostname, ScanTimeout)
		if len(discovered) > 0 && !skipDiskWrites {
			st, err := store.Open(dataDir)
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}
			statePath = st.StatePath()
			nodes := make([]model.Node, 0, len(discovered))
			for _, w := range discovered {
				nodes = append(nodes, w.Node)
			}
			var roles []model.Role
			if len(st.ListRoles()) == 0 {
				roles = BuildDefaultRoles(discovered)
			}
			if _, _, err := st.ImportSeed(model.SeedFile{Version: model.StateVersion, Nodes: nodes, Roles: roles}, false); err != nil {
				return fmt.Errorf("persist discovered nodes: %w", err)
			}
		}
	}

	if opts.InstallService {
		spec := ServiceSpec{
			Role:       ServicePrimary,
			ListenAddr: listenAddr,
			DataDir:    dataDir,
			EnvFile:    credPath,
			System:     opts.System,
		}
		if err := InstallService(spec, opts.DryRun, stdout); err != nil {
			return err
		}
	}

	invite, err := EncodeInvite(primaryURL, token)
	if err != nil {
		return err
	}

	_ = stderr
	fmt.Fprintf(stdout, "llmmesh initialized (%s)\n", tokenAction+" token "+MaskToken(token))
	fmt.Fprintf(stdout, "  Dashboard:    %s/\n", primaryURL)
	fmt.Fprintf(stdout, "  Listen:       %s\n", listenAddr)
	if skipDiskWrites {
		fmt.Fprintf(stdout, "  Credentials:  %s (dry-run, not written)\n", credPath)
	} else {
		fmt.Fprintf(stdout, "  Credentials:  %s (0600)\n", credPath)
	}
	fmt.Fprintf(stdout, "  State:        %s\n", statePath)
	if opts.Scan {
		fmt.Fprintf(stdout, "  Discovered:   %d local LLM endpoint(s)\n", len(discovered))
		for _, w := range discovered {
			ctxStr := ""
			if w.Snapshot.DetectedCtx > 0 {
				ctxStr = fmt.Sprintf(" ctx=%d", w.Snapshot.DetectedCtx)
			}
			fmt.Fprintf(stdout, "    - %s backend=%s disable_loopback=%v%s (%s)\n",
				w.Node.ID, w.Node.Backend, w.Node.DisableLoopback, ctxStr, w.Snapshot.Endpoint)
		}
	}
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Onboard a Follower:")
	fmt.Fprintf(stdout, "  llmmesh join %s --mode follower --install-service\n", invite)
	fmt.Fprintf(stdout, "  LLMMESH_INVITE=%s llmmesh join --mode follower --install-service\n", invite)
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Onboard a Worker:")
	fmt.Fprintf(stdout, "  LLMMESH_INVITE=%s llmmesh join --mode worker\n", invite)
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Connect Oh My Pi:")
	fmt.Fprintf(stdout, "  llmmesh connect omp --server %s\n", primaryURL)
	return nil
}

// RunInvite implements `llmmesh invite`.
func RunInvite(opts InviteOptions, stdout io.Writer) error {
	configDir, err := resolveAbsConfigDir(opts.ConfigDir)
	if err != nil {
		return err
	}
	credPath := CredentialsPath(configDir)
	envMap, err := ReadEnvFile(credPath)
	if err != nil {
		return err
	}

	primary := strings.TrimSpace(opts.Primary)
	if primary == "" {
		primary = strings.TrimSpace(envMap["LLMMESH_PRIMARY_URL"])
	}
	if primary == "" {
		servers := ParseServerList(envMap["LLMMESH_SERVERS"])
		if len(servers) > 0 {
			primary = servers[0]
		}
	}
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		token = strings.TrimSpace(envMap["LLMMESH_API_TOKEN"])
	}
	if token == "" {
		token = strings.TrimSpace(os.Getenv("LLMMESH_API_TOKEN"))
	}

	invite, err := EncodeInvite(primary, token)
	if err != nil {
		return fmt.Errorf("cannot build invite from %s: %w", credPath, err)
	}

	fmt.Fprintf(stdout, "Invite Token:\n  %s\n\n", invite)
	if opts.EnvSafe {
		fmt.Fprintln(stdout, "Follower (env-safe, keeps token out of ps aux):")
		fmt.Fprintf(stdout, "  LLMMESH_INVITE=%s llmmesh join --mode follower --install-service\n\n", invite)
		fmt.Fprintln(stdout, "Worker (env-safe, keeps token out of ps aux):")
		fmt.Fprintf(stdout, "  LLMMESH_INVITE=%s llmmesh join --mode worker\n", invite)
	} else {
		fmt.Fprintln(stdout, "Follower:")
		fmt.Fprintf(stdout, "  llmmesh join %s --mode follower --install-service\n\n", invite)
		fmt.Fprintln(stdout, "Worker:")
		fmt.Fprintf(stdout, "  llmmesh join %s --mode worker\n", invite)
		fmt.Fprintln(stdout, "\nEnv-safe (keeps token out of ps aux):")
		fmt.Fprintf(stdout, "  LLMMESH_INVITE=%s llmmesh join --mode follower --install-service\n", invite)
		fmt.Fprintf(stdout, "  LLMMESH_INVITE=%s llmmesh join --mode worker\n", invite)
	}
	return nil
}

// RunJoin implements `llmmesh join [invite]`.
func RunJoin(ctx context.Context, opts JoinOptions, stdout, stderr io.Writer) error {
	inv, err := ResolveInvite(opts.InviteArg, opts.InviteEnv, opts.InviteFile, opts.Primary, opts.Token)
	if err != nil {
		return err
	}

	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "follower"
	}
	if mode != "follower" && mode != "worker" {
		return fmt.Errorf("invalid --mode %q (must be follower or worker)", opts.Mode)
	}

	// Verify Primary connectivity and Bearer auth before making local changes.
	stResp, stCode, err := FetchStatus(ctx, inv.Primary, inv.Token)
	if err != nil {
		if stCode == 401 {
			return fmt.Errorf("primary rejected invite token (HTTP 401): %w", err)
		}
		return fmt.Errorf("cannot reach primary %s: %w", inv.Primary, err)
	}
	pulledState, stateCode, err := FetchState(ctx, inv.Primary, inv.Token)
	if err != nil {
		if stateCode == 401 {
			return fmt.Errorf("primary rejected invite token on /api/v1/state (HTTP 401): %w", err)
		}
		return fmt.Errorf("failed to authenticate and fetch state from primary %s: %w", inv.Primary, err)
	}

	_ = stderr
	switch mode {
	case "follower":
		return runJoinFollower(inv, stResp, pulledState, opts, stdout)
	case "worker":
		return runJoinWorker(ctx, inv, stResp, opts, stdout)
	default:
		return fmt.Errorf("unsupported mode %q", mode)
	}
}

func runJoinFollower(inv InvitePayload, stResp StatusInfo, pulledState model.StateFile, opts JoinOptions, stdout io.Writer) error {
	if opts.Port == 0 {
		opts.Port = 8480
	}
	if err := validatePort(opts.Port, "--port"); err != nil {
		return err
	}

	netInfo := DetectLocalNetwork()
	bindIP, advertisedIP, err := ResolveBindAddress(opts.Bind, netInfo, opts.UnsafeBindAll)
	if err != nil {
		return err
	}
	listenAddr := net.JoinHostPort(bindIP, strconv.Itoa(opts.Port))
	followerURL := "http://" + net.JoinHostPort(advertisedIP, strconv.Itoa(opts.Port))

	configDir, err := resolveAbsConfigDir(opts.ConfigDir)
	if err != nil {
		return err
	}
	dataDir, err := resolveAbsDataDir(opts.DataDir)
	if err != nil {
		return err
	}
	followerEnvPath := FollowerEnvPath(configDir)
	credPath := CredentialsPath(configDir)
	statePath := filepath.Join(dataDir, store.StateFilename)
	serversVal := strings.Join(ParseServerList(inv.Primary+","+followerURL), ",")

	skipDiskWrites := opts.DryRun && !opts.InstallService
	if !skipDiskWrites {
		followerEnv := map[string]string{
			"LLMMESH_API_TOKEN":           inv.Token,
			"LLMMESH_FOLLOW_TOKEN":        inv.Token,
			"LLMMESH_FOLLOW_PRIMARY":      inv.Primary,
			"LLMMESH_ENABLE_MODE_CONTROL": "false",
		}
		if err := WriteEnvFileAtomic(followerEnvPath, []string{
			"LLMMESH_API_TOKEN",
			"LLMMESH_FOLLOW_TOKEN",
			"LLMMESH_FOLLOW_PRIMARY",
			"LLMMESH_ENABLE_MODE_CONTROL",
		}, followerEnv); err != nil {
			return err
		}

		credEnv := map[string]string{
			"LLMMESH_API_TOKEN":   inv.Token,
			"LLMMESH_PRIMARY_URL": inv.Primary,
			"LLMMESH_SERVERS":     serversVal,
		}
		if err := MergeWriteEnvFileAtomic(credPath, []string{
			"LLMMESH_API_TOKEN",
			"LLMMESH_PRIMARY_URL",
			"LLMMESH_SERVERS",
		}, credEnv); err != nil {
			return err
		}

		st, err := store.Open(dataDir)
		if err != nil {
			return fmt.Errorf("open follower store: %w", err)
		}
		statePath = st.StatePath()
		if _, _, err := st.ReplaceState(pulledState); err != nil {
			return fmt.Errorf("mirror initial state: %w", err)
		}
		if _, err := os.Stat(statePath); errors.Is(err, os.ErrNotExist) {
			raw, _, _, err := st.CanonicalStateBytes()
			if err != nil {
				return err
			}
			if err := exporter.AtomicWriteFile(statePath, raw, 0o600); err != nil {
				return err
			}
		}
	}

	if opts.InstallService {
		spec := ServiceSpec{
			Role:           ServiceFollower,
			ListenAddr:     listenAddr,
			DataDir:        dataDir,
			EnvFile:        followerEnvPath,
			PrimaryURL:     inv.Primary,
			FollowInterval: 30 * time.Second,
			System:         opts.System,
		}
		if err := InstallService(spec, opts.DryRun, stdout); err != nil {
			return err
		}
	}

	fmt.Fprintf(stdout, "joined primary %s (%s, host=%s) as follower\n", inv.Primary, formatVersion(stResp.Version), stResp.Hostname)
	fmt.Fprintf(stdout, "  Follower URL: %s\n", followerURL)
	fmt.Fprintf(stdout, "  Listen:       %s\n", listenAddr)
	fmt.Fprintf(stdout, "  Servers:      %s\n", serversVal)
	fmt.Fprintf(stdout, "  Mirrored:     %d node(s), %d role(s)\n", len(pulledState.Nodes), len(pulledState.Roles))
	if skipDiskWrites {
		fmt.Fprintf(stdout, "  Follower Env: %s (dry-run, not written)\n", followerEnvPath)
		fmt.Fprintf(stdout, "  Credentials:  %s (dry-run, not written)\n", credPath)
	} else {
		fmt.Fprintf(stdout, "  Follower Env: %s (0600)\n", followerEnvPath)
		fmt.Fprintf(stdout, "  Credentials:  %s (0600)\n", credPath)
		fmt.Fprintf(stdout, "  State:        %s\n", statePath)
	}
	return nil
}

func runJoinWorker(ctx context.Context, inv InvitePayload, stResp StatusInfo, opts JoinOptions, stdout io.Writer) error {
	hostname := defaultHost(opts.Hostname)
	netInfo := DetectLocalNetwork()

	workerPort := opts.WorkerPort
	var discovered *DiscoveredWorker
	if workerPort > 0 {
		if err := validatePort(workerPort, "--worker-port"); err != nil {
			return err
		}
		found := ScanLocalPorts(ctx, []int{workerPort}, netInfo, hostname, ScanTimeout)
		if len(found) > 0 {
			discovered = &found[0]
		}
	} else {
		found := ScanLocalPorts(ctx, DefaultScanPorts, netInfo, hostname, ScanTimeout)
		if len(found) == 0 {
			return errors.New("no local LLM endpoint detected on default ports; specify --worker-port <port>")
		}
		discovered = &found[0]
		workerPort = discovered.Port
	}

	loopbackReachable := CheckTCPReachable("127.0.0.1", workerPort, 500*time.Millisecond)
	disableLoopback := !loopbackReachable

	tsIP := ""
	if len(netInfo.TailscaleIPs) > 0 {
		tsIP = netInfo.TailscaleIPs[0]
	}
	lanIP := ""
	if len(netInfo.LANIPs) > 0 && netInfo.LANIPs[0] != tsIP {
		lanIP = netInfo.LANIPs[0]
	}

	tsReachable := tsIP != "" && CheckTCPReachable(tsIP, workerPort, 500*time.Millisecond)
	lanReachable := lanIP != "" && CheckTCPReachable(lanIP, workerPort, 500*time.Millisecond)

	addr := ""
	tsAddr := ""
	if discovered != nil {
		addr = discovered.Node.Address
		tsAddr = discovered.Node.TailscaleAddress
	}
	if b := strings.ToLower(strings.TrimSpace(opts.Bind)); b != "" && b != "auto" {
		if _, advIP, err := ResolveBindAddress(b, netInfo, opts.UnsafeBindAll); err == nil {
			addr = advIP
			if IsTailscaleIP(net.ParseIP(advIP)) {
				tsAddr = advIP
			}
		} else {
			return err
		}
	} else {
		switch {
		case tsReachable:
			tsAddr = tsIP
			if primaryHostIsPrivateLAN(inv.Primary) && lanReachable {
				addr = lanIP
			} else {
				addr = tsIP
			}
		case lanReachable:
			addr = lanIP
		case loopbackReachable:
			addr = "127.0.0.1"
		case addr == "":
			addr = bestDetectedIP(netInfo)
		}
		if tsAddr == "" && tsIP != "" {
			tsAddr = tsIP
		}
	}

	nodeID := strings.TrimSpace(opts.NodeID)
	if nodeID == "" {
		nodeID = fmt.Sprintf("%s-%d", SanitizeNodeID(hostname), workerPort)
	}

	backend := model.BackendType(strings.ToLower(strings.TrimSpace(opts.Backend)))
	if backend == "" || backend == model.BackendAuto {
		if discovered != nil && discovered.Snapshot.DetectedBackend != "" && discovered.Snapshot.DetectedBackend != model.BackendUnknown {
			backend = discovered.Snapshot.DetectedBackend
		} else {
			backend = model.BackendAuto
		}
	}

	authMode := "none"
	apiKeyEnv := strings.TrimSpace(opts.APIKeyEnv)
	workerAPIKey := strings.TrimSpace(opts.WorkerAPIKey)
	if workerAPIKey == "" {
		workerAPIKey = strings.TrimSpace(os.Getenv("LLMMESH_WORKER_API_KEY"))
	}
	if apiKeyEnv != "" || workerAPIKey != "" {
		authMode = "bearer"
	}

	var detectedCtx int
	var activeModel string
	if discovered != nil {
		detectedCtx = discovered.Snapshot.DetectedCtx
		activeModel = discovered.Snapshot.ActiveModel
	}

	node := model.Node{
		ID:               nodeID,
		Name:             nodeID,
		Hostname:         hostname,
		Scheme:           "http",
		Address:          addr,
		TailscaleAddress: tsAddr,
		Port:             workerPort,
		APIPath:          "/v1",
		DisableLoopback:  disableLoopback,
		Backend:          backend,
		AuthMode:         authMode,
		APIKey:           workerAPIKey,
		APIKeyEnv:        apiKeyEnv,
		Capabilities: model.ModelCapabilities{
			ContextWindow: detectedCtx,
		},
		Enabled: true,
	}
	if err := model.NormalizeAndValidateNode(&node); err != nil {
		return fmt.Errorf("invalid worker node config: %w", err)
	}

	var role *model.Role
	if roleID := strings.TrimSpace(opts.Role); roleID != "" {
		r := model.Role{
			ID:      roleID,
			Name:    roleID,
			NodeID:  node.ID,
			ModelID: activeModel,
			Capabilities: model.ModelCapabilities{
				ContextWindow: detectedCtx,
			},
			Enabled: true,
		}
		if err := model.NormalizeAndValidateRole(&r); err != nil {
			return fmt.Errorf("invalid role config: %w", err)
		}
		role = &r
	}

	if opts.DryRun {
		redacted := model.RedactNodeSecrets(node)
		payload := map[string]any{"node": redacted}
		if node.APIKey != "" {
			payload["api_key"] = MaskToken(node.APIKey)
		}
		if role != nil {
			payload["role"] = role
		}
		raw, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Fprintf(stdout, "[dry-run] would register on %s:\n%s\n", inv.Primary, string(raw))
		return nil
	}

	savedNode, err := UpsertNodeRemote(ctx, inv.Primary, inv.Token, node)
	if err != nil {
		return fmt.Errorf("register worker node %q on %s: %w", node.ID, inv.Primary, err)
	}
	if role != nil {
		if _, err := UpsertRoleRemote(ctx, inv.Primary, inv.Token, *role); err != nil {
			return fmt.Errorf("bind role %q to node %q on %s: %w", role.ID, node.ID, inv.Primary, err)
		}
	}

	snaps, probeErr := TriggerProbe(ctx, inv.Primary, inv.Token)
	var mySnap *model.ProbeSnapshot
	for i := range snaps {
		if snaps[i].NodeID == savedNode.ID {
			mySnap = &snaps[i]
			break
		}
	}

	fmt.Fprintf(stdout, "registered worker %q on primary %s (%s)\n", savedNode.ID, inv.Primary, formatVersion(stResp.Version))
	fmt.Fprintf(stdout, "  Address:          %s:%d\n", savedNode.Address, savedNode.Port)
	if savedNode.TailscaleAddress != "" {
		fmt.Fprintf(stdout, "  Tailscale:        %s\n", savedNode.TailscaleAddress)
	}
	fmt.Fprintf(stdout, "  disable_loopback: %v\n", savedNode.DisableLoopback)
	if node.AuthMode == "bearer" {
		switch {
		case node.APIKeyEnv != "" && node.APIKey != "":
			fmt.Fprintf(stdout, "  Auth:             bearer (api_key_env=%s + inline key stored in 0600 state.json)\n", node.APIKeyEnv)
		case node.APIKeyEnv != "":
			fmt.Fprintf(stdout, "  Auth:             bearer (api_key_env=%s)\n", node.APIKeyEnv)
		default:
			fmt.Fprintln(stdout, "  Auth:             bearer (inline key stored in 0600 state.json)")
		}
	}
	if role != nil {
		fmt.Fprintf(stdout, "  Role:             %s\n", role.ID)
	}
	if probeErr != nil {
		fmt.Fprintf(stdout, "  Probe warning:    %v\n", probeErr)
		return nil
	}
	if mySnap != nil {
		fmt.Fprintf(stdout, "  Status:           %s\n", strings.ToUpper(mySnap.Status))
		fmt.Fprintf(stdout, "  Backend:          %s\n", mySnap.DetectedBackend)
		fmt.Fprintf(stdout, "  detected_ctx:     %d\n", mySnap.DetectedCtx)
		fmt.Fprintf(stdout, "  Endpoint:         %s\n", mySnap.Endpoint)
		if mySnap.ActiveModel != "" {
			fmt.Fprintf(stdout, "  Active Model:     %s\n", mySnap.ActiveModel)
		}
		if mySnap.Error != "" {
			fmt.Fprintf(stdout, "  Probe Error:      %s\n", mySnap.Error)
		}
	}
	return nil
}

func resolveClientServersAndToken(serverFlag, tokenFlag, configDir string) ([]string, string, string, error) {
	credPath := CredentialsPath(configDir)
	envMap, err := ReadEnvFile(credPath)
	if err != nil {
		return nil, "", credPath, err
	}

	var servers []string
	if s := strings.TrimSpace(serverFlag); s != "" {
		servers = ParseServerList(s)
	} else if s := strings.TrimSpace(envMap["LLMMESH_SERVERS"]); s != "" {
		servers = ParseServerList(s)
	} else if s := strings.TrimSpace(envMap["LLMMESH_PRIMARY_URL"]); s != "" {
		servers = ParseServerList(s)
	} else if s := strings.TrimSpace(os.Getenv("LLMMESH_SERVERS")); s != "" {
		servers = ParseServerList(s)
	} else if s := strings.TrimSpace(os.Getenv("LLMMESH_SERVER")); s != "" {
		servers = ParseServerList(s)
	}

	token := strings.TrimSpace(tokenFlag)
	if token == "" {
		token = strings.TrimSpace(envMap["LLMMESH_API_TOKEN"])
	}
	if token == "" {
		token = strings.TrimSpace(os.Getenv("LLMMESH_API_TOKEN"))
	}
	return servers, token, credPath, nil
}

var staticLLMMeshProviderRe = regexp.MustCompile(`^\s{2}(llmmesh-[A-Za-z0-9._-]+)\s*:`)

// DetectStaticModelsYMLProviders inspects <dir>/models.yml for static llmmesh-* provider entries.
func DetectStaticModelsYMLProviders(agentDir string) []string {
	raw, err := os.ReadFile(filepath.Join(agentDir, "models.yml"))
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var found []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if m := staticLLMMeshProviderRe.FindStringSubmatch(line); len(m) == 2 {
			if _, dup := seen[m[1]]; !dup {
				seen[m[1]] = struct{}{}
				found = append(found, m[1])
			}
		}
	}
	sort.Strings(found)
	return found
}

type ompExtensionConfigFile struct {
	Servers   []string `json:"servers"`
	Transport string   `json:"transport"`
	APIToken  string   `json:"api_token"`
	TimeoutMs int      `json:"timeout_ms"`
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ConnectOMPResult summarizes files written and warnings emitted by ConnectOMP.
type ConnectOMPResult struct {
	InstalledPaths []string `json:"installed_paths"`
	ConfigPath     string   `json:"config_path"`
	Warnings       []string `json:"warnings"`
}

// buildMergedOMPConfig merges servers/transport/api_token/timeout_ms into an existing
// omp-extension.json map while strictly preserving any unknown/custom keys (e.g. node_api_keys).
func buildMergedOMPConfig(extCfgPath string, servers []string, transport, token string) (map[string]any, error) {
	merged := make(map[string]any)
	raw, err := os.ReadFile(extCfgPath)
	if err == nil {
		if jErr := json.Unmarshal(raw, &merged); jErr != nil || merged == nil {
			merged = make(map[string]any)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read existing %s: %w", extCfgPath, err)
	}
	merged["servers"] = servers
	merged["transport"] = transport
	merged["api_token"] = token
	if _, hasTimeout := merged["timeout_ms"]; !hasTimeout {
		merged["timeout_ms"] = 1200
	}
	return merged, nil
}

// ConnectOMP writes the embedded OMP extension and atomically merges <config-dir>/omp-extension.json (0600)
// without stripping custom fields such as node_api_keys.
func ConnectOMP(opts ConnectOptions) (ConnectOMPResult, error) {
	var res ConnectOMPResult
	configDir, err := resolveAbsConfigDir(opts.ConfigDir)
	if err != nil {
		return res, err
	}
	servers, token, _, err := resolveClientServersAndToken(opts.Server, opts.Token, configDir)
	if err != nil {
		return res, err
	}
	if len(servers) == 0 {
		servers = []string{"http://127.0.0.1:8480"}
	}
	transport := strings.ToLower(strings.TrimSpace(opts.Transport))
	if transport == "" {
		transport = "auto"
	}
	switch transport {
	case "auto", "lan", "tailscale":
	default:
		return res, fmt.Errorf("invalid --transport %q (must be auto, lan, or tailscale)", opts.Transport)
	}

	ompDir, err := ResolveOMPDir(opts.OMPDir)
	if err != nil {
		return res, err
	}
	if ompDir == "" {
		return res, errors.New("could not determine OMP agent directory; pass --omp-dir <path>")
	}
	extCfgPath := OMPExtensionConfigPath(configDir)
	res.ConfigPath = extCfgPath
	res.Warnings = []string{}

	merged, err := buildMergedOMPConfig(extCfgPath, servers, transport, token)
	if err != nil {
		return res, err
	}
	// Auto-fill missing *_API_KEY entries from local credentials.env into node_api_keys
	// while strictly preserving any existing node_api_keys entries.
	fillNodeAPIKeys(merged, configDir, false)

	if conflicts := DetectStaticModelsYMLProviders(ompDir); len(conflicts) > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf(
			"%s contains static provider(s) [%s]; remove duplicates to avoid runtime collisions",
			filepath.Join(ompDir, "models.yml"), strings.Join(conflicts, ", "),
		))
	}
	extPath := filepath.Join(ompDir, "extensions", "llmmesh", "index.ts")
	if !opts.DryRun {
		if err := exporter.AtomicWriteFile(extPath, ompextension.IndexTS, 0o644); err != nil {
			return res, fmt.Errorf("write OMP extension %s: %w", extPath, err)
		}
	}
	res.InstalledPaths = append(res.InstalledPaths, extPath)

	if !opts.DryRun {
		raw, err := json.MarshalIndent(merged, "", "  ")
		if err != nil {
			return res, err
		}
		raw = append(raw, '\n')
		if err := exporter.AtomicWriteFile(extCfgPath, raw, 0o600); err != nil {
			return res, fmt.Errorf("write OMP extension config %s: %w", extCfgPath, err)
		}
	}
	return res, nil
}

// RunConnect implements `llmmesh connect <target>`.
func RunConnect(opts ConnectOptions, stdout, stderr io.Writer) error {
	target := strings.ToLower(strings.TrimSpace(opts.Target))
	if target == "" {
		return errors.New("connect target is required (omp, pi, opencode, env, python, or curl)")
	}
	configDir, err := resolveAbsConfigDir(opts.ConfigDir)
	if err != nil {
		return err
	}
	servers, token, _, err := resolveClientServersAndToken(opts.Server, opts.Token, configDir)
	if err != nil {
		return err
	}
	if len(servers) == 0 {
		servers = []string{"http://127.0.0.1:8480"}
	}

	transport := strings.ToLower(strings.TrimSpace(opts.Transport))
	if transport == "" {
		transport = "auto"
	}
	switch transport {
	case "auto", "lan", "tailscale":
	default:
		return fmt.Errorf("invalid --transport %q (must be auto, lan, or tailscale)", opts.Transport)
	}

	switch target {
	case "omp":
		if opts.DryRun {
			res, err := ConnectOMP(opts)
			if err != nil {
				return err
			}
			for _, w := range res.Warnings {
				fmt.Fprintf(stderr, "warning: %s\n", w)
			}
			merged, err := buildMergedOMPConfig(res.ConfigPath, servers, transport, MaskToken(token))
			if err != nil {
				return err
			}
			raw, _ := json.MarshalIndent(merged, "", "  ")
			fmt.Fprintln(stdout, "[dry-run] would write OMP extension files:")
			for _, p := range res.InstalledPaths {
				fmt.Fprintf(stdout, "  - %s (%d bytes)\n", p, len(ompextension.IndexTS))
			}
			fmt.Fprintf(stdout, "  - %s (0600):\n%s\n", res.ConfigPath, string(raw))
			return nil
		}

		res, err := ConnectOMP(opts)
		if err != nil {
			return err
		}
		for _, w := range res.Warnings {
			fmt.Fprintf(stderr, "warning: %s\n", w)
		}
		for _, p := range res.InstalledPaths {
			fmt.Fprintf(stdout, "wrote OMP extension -> %s\n", p)
		}
		fmt.Fprintf(stdout, "wrote OMP config -> %s (0600)\n", res.ConfigPath)
		return nil

	case "pi":
		res, err := ConnectPi(opts)
		if err != nil {
			return err
		}
		for _, w := range res.Warnings {
			fmt.Fprintf(stderr, "warning: %s\n", w)
		}
		if opts.DryRun {
			merged, err := buildMergedOMPConfig(res.ConfigPath, servers, transport, MaskToken(token))
			if err != nil {
				return err
			}
			fillNodeAPIKeys(merged, configDir, true)
			raw, _ := json.MarshalIndent(redactExtensionConfigForPreview(merged, MaskToken(token)), "", "  ")
			fmt.Fprintln(stdout, "[dry-run] would write Pi extension files:")
			fmt.Fprintf(stdout, "  - %s (%d bytes)\n", res.InstalledPath, len(ompextension.PiIndexTS()))
			fmt.Fprintf(stdout, "  - %s (0600):\n%s\n", res.ConfigPath, string(raw))
			return nil
		}
		fmt.Fprintf(stdout, "wrote Pi extension -> %s\n", res.InstalledPath)
		fmt.Fprintf(stdout, "wrote Pi config -> %s (0600)\n", res.ConfigPath)
		return nil

	case "opencode":
		res, err := ConnectOpenCode(context.Background(), opts)
		if err != nil {
			return err
		}
		for _, w := range res.Warnings {
			fmt.Fprintf(stderr, "warning: %s\n", w)
		}
		prefix := ""
		if opts.DryRun {
			prefix = "[dry-run] would write "
		} else {
			prefix = "wrote "
		}
		modeLabel := "0644"
		if res.HasSecrets {
			modeLabel = "0600"
		}
		fmt.Fprintf(stdout, "%sOpenCode config (%s) -> %s (mode %s, %d provider(s))\n", prefix, res.SchemaFormat, res.ConfigPath, modeLabel, len(res.Providers))
		for _, p := range res.Providers {
			fmt.Fprintf(stdout, "  - %s -> %s (%s, %dk ctx, auth=%s)\n", p.ProviderKey, p.BaseURL, strings.Join(p.Models, ","), p.ContextWindow/1024, p.AuthSource)
		}
		if len(res.PrunedProviders) > 0 {
			fmt.Fprintf(stdout, "  pruned stale: %s\n", strings.Join(res.PrunedProviders, ", "))
		}
		return nil

	case "env":
		shell := strings.ToLower(strings.TrimSpace(opts.Shell))
		if shell == "" {
			shell = "bash"
		}
		joined := strings.Join(servers, ",")
		switch shell {
		case "fish":
			fmt.Fprintf(stdout, "set -gx LLMMESH_SERVERS %s\n", shellSingleQuote(joined))
			fmt.Fprintf(stdout, "set -gx LLMMESH_PRIMARY_URL %s\n", shellSingleQuote(servers[0]))
			fmt.Fprintf(stdout, "set -gx LLMMESH_TRANSPORT %s\n", shellSingleQuote(transport))
			if token != "" {
				fmt.Fprintf(stdout, "set -gx LLMMESH_API_TOKEN %s\n", shellSingleQuote(token))
			}
		case "bash", "zsh":
			fmt.Fprintf(stdout, "export LLMMESH_SERVERS=%s\n", shellSingleQuote(joined))
			fmt.Fprintf(stdout, "export LLMMESH_PRIMARY_URL=%s\n", shellSingleQuote(servers[0]))
			fmt.Fprintf(stdout, "export LLMMESH_TRANSPORT=%s\n", shellSingleQuote(transport))
			if token != "" {
				fmt.Fprintf(stdout, "export LLMMESH_API_TOKEN=%s\n", shellSingleQuote(token))
			}
		default:
			return fmt.Errorf("unsupported --shell %q (must be bash, zsh, or fish)", opts.Shell)
		}
		return nil

	case "python":
		serversJSON, _ := json.Marshal(servers)
		fmt.Fprintf(stdout, `import json, os, urllib.request
from openai import OpenAI

SERVERS = %s
TRANSPORT = %q
TOKEN = os.environ.get("LLMMESH_API_TOKEN", "")

def load_manifest():
    headers = {"Accept": "application/json"}
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    last_err = None
    for srv in SERVERS:
        try:
            req = urllib.request.Request(f"{srv}/api/v1/export/json?transport={TRANSPORT}", headers=headers)
            with urllib.request.urlopen(req, timeout=2.5) as resp:
                return json.load(resp)
        except Exception as err:
            last_err = err
    raise RuntimeError(f"all llmmesh servers failed: {last_err}")

manifest = load_manifest()
role = next(iter(manifest["roles"].values()))
client = OpenAI(base_url=role["base_url"], api_key=os.environ.get(role.get("api_key_env", ""), "not-needed"))
print(f"direct zero-proxy endpoint: {role['base_url']} model={role['model']}")
`, string(serversJSON), transport)
		return nil

	case "curl":
		authHeader := ""
		if token != "" {
			authHeader = ` -H "Authorization: Bearer $LLMMESH_API_TOKEN"`
		}
		fmt.Fprintf(stdout, "curl -sS%s %s/api/v1/export/json?transport=%s | jq '.roles'\n", authHeader, servers[0], transport)
		return nil

	default:
		return fmt.Errorf("unsupported connect target %q (must be omp, pi, opencode, env, python, or curl)", opts.Target)
	}
}

type doctorLevel string

const (
	docPass doctorLevel = "PASS"
	docWarn doctorLevel = "WARN"
	docFail doctorLevel = "FAIL"
)

// DoctorCheck is a single structured diagnostic result.
type DoctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // PASS | WARN | FAIL
	Detail string `json:"detail"`
}

// DoctorReport aggregates structured diagnostic checks.
type DoctorReport struct {
	Checks    []DoctorCheck `json:"checks"`
	FailCount int           `json:"fail_count"`
	WarnCount int           `json:"warn_count"`
}

// RunDoctorReport executes all diagnostic checks and returns structured results.
func RunDoctorReport(ctx context.Context, opts DoctorOptions) (DoctorReport, error) {
	report := DoctorReport{Checks: []DoctorCheck{}}
	configDir, err := resolveAbsConfigDir(opts.ConfigDir)
	if err != nil {
		return report, err
	}

	record := func(level doctorLevel, label, detail string) {
		report.Checks = append(report.Checks, DoctorCheck{
			Name:   label,
			Status: string(level),
			Detail: detail,
		})
		switch level {
		case docFail:
			report.FailCount++
		case docWarn:
			report.WarnCount++
		}
	}

	// 1. Credentials file & 0600 permissions check
	credPath := CredentialsPath(configDir)
	envMap, envErr := ReadEnvFile(credPath)
	if info, statErr := os.Stat(credPath); statErr != nil {
		if strings.TrimSpace(opts.Server) != "" {
			record(docWarn, "credentials", fmt.Sprintf("%s not found (using --server override)", credPath))
		} else {
			record(docFail, "credentials", fmt.Sprintf("%s not found", credPath))
		}
	} else if envErr != nil {
		record(docFail, "credentials", envErr.Error())
	} else {
		perm := info.Mode().Perm()
		if perm&0o077 != 0 {
			record(docFail, "credentials", fmt.Sprintf("%s has insecure mode %04o (expected 0600)", credPath, perm))
		} else {
			record(docPass, "credentials", fmt.Sprintf("%s (mode %04o)", credPath, perm))
		}
	}

	followerEnv := FollowerEnvPath(configDir)
	if info, err := os.Stat(followerEnv); err == nil {
		perm := info.Mode().Perm()
		if perm&0o077 != 0 {
			record(docFail, "follower.env", fmt.Sprintf("%s has insecure mode %04o (expected 0600)", followerEnv, perm))
		} else {
			record(docPass, "follower.env", fmt.Sprintf("%s (mode %04o)", followerEnv, perm))
		}
	}

	// Resolve servers & token
	servers, token, _, _ := resolveClientServersAndToken(opts.Server, opts.Token, configDir)
	if len(servers) == 0 && len(envMap) > 0 {
		servers = ParseServerList(envMap["LLMMESH_PRIMARY_URL"])
	}

	// 2. Server reachability & auth check
	var firstHealthy string
	for _, srv := range servers {
		st, code, err := FetchStatus(ctx, srv, token)
		if err != nil {
			if code == 401 {
				record(docFail, "server "+srv, "unauthorized (HTTP 401)")
			} else {
				record(docFail, "server "+srv, err.Error())
			}
			continue
		}
		if st.AuthEnabled {
			if _, stateCode, stateErr := FetchState(ctx, srv, token); stateErr != nil {
				if stateCode == 401 {
					record(docFail, "server "+srv, "Bearer auth check failed on /api/v1/state (HTTP 401)")
				} else {
					record(docFail, "server "+srv, stateErr.Error())
				}
				continue
			}
		}
		roleTag := "primary"
		if st.ReadOnly {
			roleTag = "read-only follower"
		}
		detail := fmt.Sprintf("%s host=%s (%s) nodes=%d/%d auth=%v",
			formatVersion(st.Version), st.Hostname, roleTag, st.NodesOnline, st.NodesTotal, st.AuthEnabled)
		if st.FollowLastSync != nil {
			detail += fmt.Sprintf(" last_sync=%s", st.FollowLastSync.UTC().Format(time.RFC3339))
		}
		if st.FollowLastError != "" {
			record(docWarn, "server "+srv, detail+" follow_last_error="+st.FollowLastError)
		} else {
			record(docPass, "server "+srv, detail)
		}
		if firstHealthy == "" {
			firstHealthy = srv
		}
	}
	if len(servers) == 0 {
		record(docFail, "servers", "no servers configured (pass --server or run llmmesh init)")
	}

	// 3. Online nodes & detected contexts
	if firstHealthy != "" {
		views, _, err := FetchNodes(ctx, firstHealthy, token)
		if err != nil {
			record(docFail, "nodes", fmt.Sprintf("failed to list nodes from %s: %v", firstHealthy, err))
		} else if len(views) == 0 {
			record(docWarn, "nodes", "0 / 0 nodes registered")
		} else {
			online := 0
			var ctxDetails []string
			for _, v := range views {
				if v.Snapshot != nil && v.Snapshot.Online {
					online++
					ctxVal := v.Snapshot.DetectedCtx
					if ctxVal == 0 {
						ctxVal = v.Node.Capabilities.ContextWindow
					}
					ctxDetails = append(ctxDetails, fmt.Sprintf("%s=%dk", v.Node.ID, ctxVal/1024))
				}
			}
			detail := fmt.Sprintf("%d / %d online", online, len(views))
			if len(ctxDetails) > 0 {
				detail += " (" + strings.Join(ctxDetails, ", ") + ")"
			}
			switch {
			case online == 0:
				record(docFail, "nodes", detail)
			case online < len(views):
				record(docWarn, "nodes", detail)
			default:
				record(docPass, "nodes", detail)
			}
		}
	}

	// 4. Independent OMP check (~/.omp/agent + omp-extension.json)
	if ompDir, ompErr := ResolveOMPDir(opts.OMPDir); ompErr == nil {
		extPath := filepath.Join(ompDir, "extensions", "llmmesh", "index.ts")
		extExists := fileExists(extPath)
		if extExists {
			record(docPass, "omp-extension", extPath)
		} else if strings.TrimSpace(opts.OMPDir) != "" || hasExec("omp") || dirExists(ompDir) {
			record(docWarn, "omp-extension", fmt.Sprintf("missing %s (run: llmmesh connect omp)", extPath))
		} else {
			record(docPass, "omp-extension", "not installed (optional)")
		}
		if conflicts := DetectStaticModelsYMLProviders(ompDir); len(conflicts) > 0 {
			record(docWarn, "omp-models.yml", fmt.Sprintf("%s defines static provider(s) [%s]", filepath.Join(ompDir, "models.yml"), strings.Join(conflicts, ", ")))
		}
	}

	extCfgPath := OMPExtensionConfigPath(configDir)
	if info, err := os.Stat(extCfgPath); err == nil {
		perm := info.Mode().Perm()
		if perm&0o077 != 0 {
			record(docFail, "omp-extension.json", fmt.Sprintf("%s has insecure mode %04o (expected 0600)", extCfgPath, perm))
		} else {
			record(docPass, "omp-extension.json", fmt.Sprintf("%s (mode %04o)", extCfgPath, perm))
		}
	} else if strings.TrimSpace(opts.OMPDir) != "" || hasExec("omp") {
		record(docWarn, "omp-extension.json", fmt.Sprintf("missing %s (run: llmmesh connect omp)", extCfgPath))
	} else {
		record(docPass, "omp-extension.json", "not configured (optional)")
	}

	// 5. Independent Pi check (~/.pi/agent + pi-extension.json)
	piCfgPath := PiExtensionConfigPath(configDir)
	piCfgInfo, piCfgErr := os.Stat(piCfgPath)
	if piDir, piErr := ResolvePiDir(opts.PiDir); piErr == nil {
		piExtPath := filepath.Join(piDir, "extensions", "llmmesh", "index.ts")
		piExtExists := fileExists(piExtPath)
		if piExtExists && piCfgErr == nil {
			perm := piCfgInfo.Mode().Perm()
			if perm&0o077 != 0 {
				record(docFail, "pi", fmt.Sprintf("%s has insecure mode %04o (expected 0600)", piCfgPath, perm))
			} else {
				record(docPass, "pi", fmt.Sprintf("%s + %s (mode %04o)", piExtPath, piCfgPath, perm))
			}
		} else if piExtExists && piCfgErr != nil {
			record(docWarn, "pi", fmt.Sprintf("extension present at %s but missing %s (run: llmmesh connect pi)", piExtPath, piCfgPath))
		} else if piCfgErr == nil {
			perm := piCfgInfo.Mode().Perm()
			if perm&0o077 != 0 {
				record(docFail, "pi", fmt.Sprintf("%s has insecure mode %04o (expected 0600)", piCfgPath, perm))
			} else {
				record(docWarn, "pi", fmt.Sprintf("config present at %s but missing %s (run: llmmesh connect pi)", piCfgPath, piExtPath))
			}
		} else if strings.TrimSpace(opts.PiDir) != "" {
			record(docWarn, "pi", fmt.Sprintf("missing %s (run: llmmesh connect pi)", piExtPath))
		} else {
			record(docPass, "pi", "not configured (optional; run: llmmesh connect pi)")
		}
		if conflicts := DetectStaticModelsYMLProviders(piDir); len(conflicts) > 0 {
			record(docWarn, "pi-models.yml", fmt.Sprintf("%s defines static provider(s) [%s]", filepath.Join(piDir, "models.yml"), strings.Join(conflicts, ", ")))
		}
	}

	// 6. Independent OpenCode check (optional; checks 0600 if literal keys are embedded)
	if ocPath, ocErr := ResolveOpenCodeConfigPath(opts.OpenCodeConfig); ocErr == nil {
		if info, err := os.Stat(ocPath); err == nil {
			llmProvs, _, hasLiteralKey, ok := inspectOpenCodeModels(ocPath)
			if ok && len(llmProvs) > 0 {
				sort.Strings(llmProvs)
				perm := info.Mode().Perm()
				if hasLiteralKey && perm&0o077 != 0 {
					record(docFail, "opencode", fmt.Sprintf("%s embeds worker key(s) with insecure mode %04o (expected 0600)", ocPath, perm))
				} else {
					record(docPass, "opencode", fmt.Sprintf("%s (%d provider(s), mode %04o)", ocPath, len(llmProvs), perm))
				}
			} else if strings.TrimSpace(opts.OpenCodeConfig) != "" {
				record(docWarn, "opencode", fmt.Sprintf("%s has no llmmesh-* providers (run: llmmesh connect opencode)", ocPath))
			} else {
				record(docPass, "opencode", "not configured (optional)")
			}
		} else if strings.TrimSpace(opts.OpenCodeConfig) != "" {
			record(docWarn, "opencode", fmt.Sprintf("missing %s (run: llmmesh connect opencode)", ocPath))
		} else {
			record(docPass, "opencode", "not configured (optional)")
		}
	}

	return report, nil
}

// RunDoctor implements `llmmesh doctor`.
// It returns an error (causing non-zero exit) iff any check reports FAIL.
func RunDoctor(ctx context.Context, opts DoctorOptions, stdout io.Writer) error {
	report, err := RunDoctorReport(ctx, opts)
	if err != nil {
		return err
	}
	for _, chk := range report.Checks {
		fmt.Fprintf(stdout, "[%s] %s: %s\n", chk.Status, chk.Name, chk.Detail)
	}
	fmt.Fprintf(stdout, "\nsummary: %d fail, %d warn\n", report.FailCount, report.WarnCount)
	if report.FailCount > 0 {
		return fmt.Errorf("doctor reported %d failure(s)", report.FailCount)
	}
	return nil
}
