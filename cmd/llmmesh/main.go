package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/0ArchLinux0/llmmesh/internal/actions"
	"github.com/0ArchLinux0/llmmesh/internal/buildinfo"
	"github.com/0ArchLinux0/llmmesh/internal/exporter"
	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/prober"
	"github.com/0ArchLinux0/llmmesh/internal/server"
	"github.com/0ArchLinux0/llmmesh/internal/setup"
	"github.com/0ArchLinux0/llmmesh/internal/store"
)

var (
	version = "dev"
	commit  = "dev"
	date    = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	subcmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch subcmd {
	case "init":
		err = runInit(args)
	case "invite":
		err = runInvite(args)
	case "join":
		err = runJoin(args)
	case "pair":
		err = runPair(args)
	case "connect":
		err = runConnect(args)
	case "doctor":
		err = runDoctor(args)
	case "serve":
		err = runServe(args)
	case "sync":
		err = runSync(args)
	case "import-seed":
		err = runImportSeed(args)
	case "probe":
		err = runProbe(args)
	case "version", "-v", "--version":
		v, c, d := buildinfo.Resolve(version, commit, date)
		fmt.Printf("llmmesh %s (commit=%s, built=%s, %s, %s/%s)\n",
			v, c, d, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", subcmd)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `llmmesh — Ultra-lightweight, zero-proxy Control Plane for local multi-node LLM clusters

Usage:
  llmmesh <command> [flags]

Commands:
  init         Bootstrap a Primary node (auto-detect IP, generate 0600 credentials, scan local LLMs)
  invite       Print a compact invite token and copy-ready join commands
  join         Join an existing Primary as a read-only Follower or register a local Worker node
  pair         Pair with a Primary Hub using a 6-digit one-time PIN (GUI Approve/Deny)
  connect      Install OMP/Pi/OpenCode integrations or print env/python/curl client snippets
  doctor       Check credentials, reachability, auth, nodes, and OMP/Pi/OpenCode health
  serve        Start the HTTP REST API, offline web dashboard, and background prober
  sync         Generate or merge host-aware client configs (Oh My Pi models.yml or JSON SDK)
  import-seed  Import nodes and roles from a YAML/JSON seed file into state.json (or remote server)
  probe        Probe cluster nodes concurrently and display auto-detected backends & models
  version      Print build version and runtime details

Run "llmmesh <command> -h" for command-specific flags.
`)
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	bind := fs.String("bind", "auto", "Bind mode: auto, tailscale, lan, loopback, or explicit IP")
	unsafeBindAll := fs.Bool("unsafe-bind-all", false, "Allow binding 0.0.0.0 / :: explicitly")
	port := fs.Int("port", 8480, "HTTP listen port")
	dataDir := fs.String("data-dir", "", "Data directory for state.json")
	configDir := fs.String("config-dir", "", "Config directory for credentials.env (default: ~/.config/llmmesh)")
	scan := fs.Bool("scan", true, "Scan common local LLM ports and persist discovered nodes")
	extraPorts := fs.String("extra-ports", "", "Comma-separated extra local ports to scan")
	token := fs.String("token", "", "Explicit API Bearer token (auto-generates 48-hex if omitted)")
	installService := fs.Bool("install-service", false, "Install user-level systemd/launchd service")
	systemService := fs.Bool("system", false, "Install system-level service instead of user-level")
	dryRun := fs.Bool("dry-run", false, "Render service/plan without writing service files or invoking systemctl/launchctl")
	force := fs.Bool("force", false, "Rotate existing API token in credentials.env")
	hostname := fs.String("hostname", defaultHostname(), "Override local hostname")
	if err := fs.Parse(reorderFlagArgs(fs, args)); err != nil {
		return err
	}
	return setup.RunInit(context.Background(), setup.InitOptions{
		Bind:           *bind,
		UnsafeBindAll:  *unsafeBindAll,
		Port:           *port,
		DataDir:        *dataDir,
		ConfigDir:      *configDir,
		Scan:           *scan,
		ExtraPorts:     *extraPorts,
		Token:          *token,
		InstallService: *installService,
		System:         *systemService,
		DryRun:         *dryRun,
		Force:          *force,
		Hostname:       *hostname,
	}, os.Stdout, os.Stderr)
}

func runInvite(args []string) error {
	fs := flag.NewFlagSet("invite", flag.ContinueOnError)
	configDir := fs.String("config-dir", "", "Config directory containing credentials.env")
	primary := fs.String("primary", "", "Override Primary URL")
	token := fs.String("token", "", "Override Bearer API token")
	envSafe := fs.Bool("env-safe", false, "Only print LLMMESH_INVITE env-safe commands")
	if err := fs.Parse(reorderFlagArgs(fs, args)); err != nil {
		return err
	}
	return setup.RunInvite(setup.InviteOptions{
		ConfigDir: *configDir,
		Primary:   *primary,
		Token:     *token,
		EnvSafe:   *envSafe,
	}, os.Stdout)
}

func runJoin(args []string) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	mode := fs.String("mode", "follower", "Join mode: follower or worker")
	configDir := fs.String("config-dir", "", "Config directory for credentials.env / follower.env")
	dataDir := fs.String("data-dir", "", "Data directory for state.json (follower mode)")
	bind := fs.String("bind", "auto", "Bind mode: auto, tailscale, lan, loopback, or explicit IP")
	unsafeBindAll := fs.Bool("unsafe-bind-all", false, "Allow binding 0.0.0.0 / :: explicitly")
	port := fs.Int("port", 8480, "Follower HTTP listen port")
	workerPort := fs.Int("worker-port", 0, "Local LLM worker port (auto-scanned if omitted)")
	nodeID := fs.String("node-id", "", "Node ID when registering a worker")
	role := fs.String("role", "", "Optional role ID to bind to the registered worker")
	backend := fs.String("backend", "auto", "Worker backend hint: auto|llamacpp|omlx|vllm|ollama|openai")
	apiKeyEnv := fs.String("api-key-env", "", "Worker API key env var name (sets auth_mode=bearer)")
	workerAPIKey := fs.String("worker-api-key", os.Getenv("LLMMESH_WORKER_API_KEY"), "Inline worker Bearer API key stored in Primary's 0600 state.json (env: LLMMESH_WORKER_API_KEY)")
	inviteFile := fs.String("invite-file", "", "Read invite token from file instead of CLI argument")
	primary := fs.String("primary", "", "Explicit Primary URL (alternative to invite token)")
	token := fs.String("token", "", "Explicit Bearer API token when using --primary")
	installService := fs.Bool("install-service", false, "Install user-level Follower systemd/launchd service")
	systemService := fs.Bool("system", false, "Install system-level service instead of user-level")
	dryRun := fs.Bool("dry-run", false, "Preview service unit or worker payload without applying changes")
	hostname := fs.String("hostname", defaultHostname(), "Override local hostname")
	if err := fs.Parse(reorderFlagArgs(fs, args)); err != nil {
		return err
	}
	inviteArg := ""
	if fs.NArg() > 0 {
		inviteArg = fs.Arg(0)
	}
	return setup.RunJoin(context.Background(), setup.JoinOptions{
		InviteArg:      inviteArg,
		InviteEnv:      os.Getenv("LLMMESH_INVITE"),
		InviteFile:     *inviteFile,
		Primary:        *primary,
		Token:          *token,
		Mode:           *mode,
		ConfigDir:      *configDir,
		DataDir:        *dataDir,
		Bind:           *bind,
		UnsafeBindAll:  *unsafeBindAll,
		Port:           *port,
		WorkerPort:     *workerPort,
		NodeID:         *nodeID,
		Role:           *role,
		Backend:        *backend,
		APIKeyEnv:      *apiKeyEnv,
		WorkerAPIKey:   *workerAPIKey,
		InstallService: *installService,
		System:         *systemService,
		DryRun:         *dryRun,
		Hostname:       *hostname,
	}, os.Stdout, os.Stderr)
}

func runPair(args []string) error {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	mode := fs.String("mode", "client", "Pairing mode: client, worker, or follower")
	configDir := fs.String("config-dir", "", "Config directory for credentials.env / omp-extension.json")
	dataDir := fs.String("data-dir", "", "Data directory for state.json (follower mode)")
	bind := fs.String("bind", "auto", "Bind mode: auto, tailscale, lan, loopback, or explicit IP")
	unsafeBindAll := fs.Bool("unsafe-bind-all", false, "Allow binding 0.0.0.0 / :: explicitly")
	port := fs.Int("port", 8480, "Follower HTTP listen port")
	workerPort := fs.Int("worker-port", 0, "Local LLM worker port (auto-scanned if omitted)")
	nodeID := fs.String("node-id", "", "Node ID when registering a worker")
	role := fs.String("role", "", "Optional role ID to bind to the registered worker")
	backend := fs.String("backend", "auto", "Worker backend hint: auto|llamacpp|omlx|vllm|ollama|openai")
	apiKeyEnv := fs.String("api-key-env", "", "Worker API key env var name (sets auth_mode=bearer)")
	workerAPIKey := fs.String("worker-api-key", os.Getenv("LLMMESH_WORKER_API_KEY"), "Inline worker Bearer API key (env: LLMMESH_WORKER_API_KEY)")
	deviceName := fs.String("device-name", "", "Friendly device name shown on Primary approval card")
	installService := fs.Bool("install-service", false, "Install user-level Follower systemd/launchd service")
	systemService := fs.Bool("system", false, "Install system-level service instead of user-level")
	dryRun := fs.Bool("dry-run", false, "Preview service unit or worker payload without applying changes")
	hostname := fs.String("hostname", defaultHostname(), "Override local hostname")
	if err := fs.Parse(reorderFlagArgs(fs, args)); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return errors.New("usage: llmmesh pair <primary_url> <6-digit-pin> [--mode client|worker|follower]")
	}
	return setup.RunPair(context.Background(), setup.PairOptions{
		PrimaryURL:     fs.Arg(0),
		PIN:            fs.Arg(1),
		Mode:           *mode,
		ConfigDir:      *configDir,
		DataDir:        *dataDir,
		Bind:           *bind,
		UnsafeBindAll:  *unsafeBindAll,
		Port:           *port,
		WorkerPort:     *workerPort,
		NodeID:         *nodeID,
		Role:           *role,
		Backend:        *backend,
		APIKeyEnv:      *apiKeyEnv,
		WorkerAPIKey:   *workerAPIKey,
		DeviceName:     *deviceName,
		InstallService: *installService,
		System:         *systemService,
		DryRun:         *dryRun,
		Hostname:       *hostname,
	}, os.Stdout, os.Stderr)
}

func runConnect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	serverURL := fs.String("server", "", "Comma-separated llmmesh server URLs (defaults to credentials.env)")
	token := fs.String("token", "", "Bearer API token (defaults to credentials.env)")
	configDir := fs.String("config-dir", "", "Config directory for credentials.env and omp-extension.json")
	transport := fs.String("transport", "auto", "Transport preference: tailscale, lan, or auto")
	shell := fs.String("shell", "bash", "Shell syntax for env target: bash, zsh, or fish")
	ompDir := fs.String("omp-dir", "", "Override OMP agent directory (writes only to this directory)")
	piDir := fs.String("pi-dir", "", "Override Pi agent directory (writes only to this directory)")
	openCodeConfig := fs.String("opencode-config", "", "Override OpenCode config path (default: ~/.config/opencode/opencode.json)")
	includeSecrets := fs.Bool("include-secrets", false, "Embed resolved worker Bearer API keys in opencode.json / pi-extension.json (sets mode 0600)")
	dryRun := fs.Bool("dry-run", false, "Print planned paths and token-masked JSON without modifying disk")
	if err := fs.Parse(reorderFlagArgs(fs, args)); err != nil {
		return err
	}
	target := ""
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	return setup.RunConnect(setup.ConnectOptions{
		Target:         target,
		Server:         *serverURL,
		Token:          *token,
		ConfigDir:      *configDir,
		Transport:      *transport,
		Shell:          *shell,
		OMPDir:         *ompDir,
		PiDir:          *piDir,
		OpenCodeConfig: *openCodeConfig,
		IncludeSecrets: *includeSecrets,
		DryRun:         *dryRun,
	}, os.Stdout, os.Stderr)
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	serverURL := fs.String("server", "", "Comma-separated llmmesh server URLs (defaults to credentials.env)")
	token := fs.String("token", "", "Bearer API token (defaults to credentials.env)")
	configDir := fs.String("config-dir", "", "Config directory containing credentials.env")
	ompDir := fs.String("omp-dir", "", "Override OMP agent directory to inspect")
	piDir := fs.String("pi-dir", "", "Override Pi agent directory to inspect")
	openCodeConfig := fs.String("opencode-config", "", "Override OpenCode config path to inspect")
	if err := fs.Parse(reorderFlagArgs(fs, args)); err != nil {
		return err
	}
	return setup.RunDoctor(context.Background(), setup.DoctorOptions{
		Server:         *serverURL,
		Token:          *token,
		ConfigDir:      *configDir,
		OMPDir:         *ompDir,
		PiDir:          *piDir,
		OpenCodeConfig: *openCodeConfig,
	}, os.Stdout)
}

type boolFlag interface {
	IsBoolFlag() bool
}

// reorderFlagArgs moves flag tokens ahead of positional arguments so commands like
// `llmmesh join <invite> --mode follower` and `llmmesh connect omp --omp-dir /tmp/x`
// parse identically regardless of argument ordering.
func reorderFlagArgs(fs *flag.FlagSet, args []string) []string {
	var flags, positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flags = append(flags, arg)
			if strings.Contains(arg, "=") {
				continue
			}
			name := strings.TrimLeft(arg, "-")
			f := fs.Lookup(name)
			if f == nil {
				continue
			}
			if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positionals = append(positionals, arg)
	}
	return append(flags, positionals...)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", envOr("LLMMESH_LISTEN", "127.0.0.1:8480"), "HTTP listen address (env: LLMMESH_LISTEN)")
	dataDir := fs.String("data-dir", "", "Data directory for state.json (default: $LLMMESH_DATA_DIR or ~/.local/share/llmmesh)")
	probeInterval := fs.Duration("probe-interval", envDuration("LLMMESH_PROBE_INTERVAL", 15*time.Second), "Background probe interval")
	probeTimeout := fs.Duration("probe-timeout", envDuration("LLMMESH_PROBE_TIMEOUT", 2500*time.Millisecond), "Per-node HTTP probe timeout (capped at 2.5s)")
	apiToken := fs.String("api-token", os.Getenv("LLMMESH_API_TOKEN"), "Bearer token protecting mutating endpoints (env: LLMMESH_API_TOKEN)")
	requireAuthRead := fs.Bool("require-auth-read", envBool("LLMMESH_AUTH_READ"), "Also require Bearer token for GET /api/v1/* endpoints")
	allowSecretExport := fs.Bool("allow-secret-export", envBool("LLMMESH_ALLOW_SECRET_EXPORT"), "Allow GET /api/v1/export/json?include_secrets=1 with valid Bearer auth (env: LLMMESH_ALLOW_SECRET_EXPORT)")
	enableLocalSetupAPI := fs.Bool("enable-local-setup-api", envBool("LLMMESH_ENABLE_LOCAL_SETUP_API"), "Enable loopback-only GUI setup APIs (/api/v1/setup/*) and single-use bootstrap auth")
	trustTailscaleUI := fs.Bool("trust-tailscale-ui", envBool("LLMMESH_TRUST_TAILSCALE_UI"), "Allow same-origin Web UI auto-session auth from Tailscale CGNAT peers (env: LLMMESH_TRUST_TAILSCALE_UI)")
	configDir := fs.String("config-dir", "", "Config directory for credentials.env, omp-extension.json, and pi-extension.json")
	ompDir := fs.String("omp-dir", "", "Override OMP agent directory for local setup APIs")
	piDir := fs.String("pi-dir", "", "Override Pi agent directory for local setup APIs")
	autostartDir := fs.String("autostart-dir", "", "Override OS autostart directory for local setup APIs")
	enableMode := fs.Bool("enable-mode-control", envBool("LLMMESH_ENABLE_MODE_CONTROL"), "Enable opt-in allowlisted SSH systemctl mode switching")
	readOnly := fs.Bool("read-only", envBool("LLMMESH_READ_ONLY"), "Disable state mutations (returns HTTP 405 on writes)")
	followPrimary := fs.String("follow", os.Getenv("LLMMESH_FOLLOW_PRIMARY"), "Primary llmmesh URL to mirror state from (forces --read-only)")
	followInterval := fs.Duration("follow-interval", envDuration("LLMMESH_FOLLOW_INTERVAL", 30*time.Second), "State mirror interval when --follow is set")
	followToken := fs.String("follow-token", envOr("LLMMESH_FOLLOW_TOKEN", os.Getenv("LLMMESH_API_TOKEN")), "Bearer token for GET /api/v1/state on Primary (env: LLMMESH_FOLLOW_TOKEN)")
	hostname := fs.String("hostname", defaultHostname(), "Override local hostname used for 0-hop loopback detection")
	fs.StringVar(hostname, "host", defaultHostname(), "Alias for --hostname")
	transport := fs.String("transport", "auto", "Default transport for probing remote nodes (auto|lan|tailscale)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	effectiveReadOnly := *readOnly || strings.TrimSpace(*followPrimary) != ""

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	st, err := store.Open(*dataDir)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}

	pr := prober.New(prober.Options{
		Timeout:       *probeTimeout,
		LocalHostname: *hostname,
		Transport:     parseTransport(*transport),
	})
	modeCtrl := actions.NewController(*enableMode, nil)
	resolvedVersion, _, _ := buildinfo.Resolve(version, commit, date)
	srv := server.New(st, pr, modeCtrl, server.Config{
		Version:             resolvedVersion,
		Hostname:            *hostname,
		APIToken:            strings.TrimSpace(*apiToken),
		RequireAuthRead:     *requireAuthRead,
		AllowSecretExport:   *allowSecretExport,
		EnableLocalSetupAPI: *enableLocalSetupAPI,
		TrustTailscaleUI:    *trustTailscaleUI,
		ConfigDir:           *configDir,
		OMPDir:              *ompDir,
		PiDir:               *piDir,
		AutostartDir:        *autostartDir,
		Transport:           parseTransport(*transport),
		LocalListenAddr:     *listen,
		ProbeInterval:       *probeInterval,
		ReadOnly:            effectiveReadOnly,
		FollowPrimary:       strings.TrimSpace(*followPrimary),
		FollowInterval:      *followInterval,
		FollowToken:         strings.TrimSpace(*followToken),
		Logger:              logger,
	})

	if *apiToken == "" && !isLoopbackListen(*listen) {
		logger.Warn("listening on non-loopback address without LLMMESH_API_TOKEN; mutating endpoints are unauthenticated",
			"listen", *listen)
	}
	if *enableMode {
		logger.Warn("opt-in SSH systemctl mode control is ENABLED; only allowlisted units per node are permitted")
	}
	if *allowSecretExport {
		logger.Warn("opt-in worker secret export is ENABLED (?include_secrets=1 requires valid Bearer LLMMESH_API_TOKEN)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv.StartFollowerLoop(ctx)
	srv.StartProberLoop(ctx)

	httpSrv := srv.NewHTTPServer(*listen)

	errCh := make(chan error, 1)
	go func() {
		logger.Info("llmmesh control plane listening",
			"listen", *listen,
			"state_path", st.StatePath(),
			"hostname", *hostname,
			"probe_interval", probeInterval.String(),
			"auth_enabled", strings.TrimSpace(*apiToken) != "",
			"read_only", effectiveReadOnly,
			"follow_primary", strings.TrimSpace(*followPrimary),
			"mode_control", *enableMode,
		)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		stop()
		srv.WaitFollowerLoop()
		srv.WaitProberLoop()
		return err
	case <-ctx.Done():
		logger.Info("shutting down llmmesh control plane")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		srv.WaitFollowerLoop()
		srv.WaitProberLoop()
		return nil
	}
}

func runSync(args []string) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	target := fs.String("target", "omp", "Export target format: omp or json")
	output := fs.String("output", "", "Output file path (default: ~/.omp/agent/models.yml for omp; stdout for json)")
	serverURL := fs.String("server", os.Getenv("LLMMESH_SERVER"), "Comma-separated llmmesh control plane URLs for failover (e.g. http://primary:8480,http://follower:8480)")
	token := fs.String("token", os.Getenv("LLMMESH_API_TOKEN"), "Bearer token for remote server (env: LLMMESH_API_TOKEN)")
	dataDir := fs.String("data-dir", "", "Local data dir when syncing directly from state.json")
	hostname := fs.String("hostname", defaultHostname(), "Caller hostname for 0-hop loopback vs 1-hop direct routing")
	fs.StringVar(hostname, "host", defaultHostname(), "Alias for --hostname")
	transport := fs.String("transport", "auto", "Remote transport preference: auto, lan, or tailscale")
	disableLoopback := fs.Bool("disable-loopback", false, "Always emit remote LAN/Tailscale URLs even when hostname matches")
	doProbe := fs.Bool("probe", true, "Probe local nodes before exporting when reading directly from state.json")
	probeTimeout := fs.Duration("probe-timeout", 2500*time.Millisecond, "Per-node timeout when --probe is enabled (capped at 2.5s)")
	dryRun := fs.Bool("dry-run", false, "Print rendered config without modifying files")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var in exporter.Input
	var err error
	if servers := parseServerList(*serverURL); len(servers) > 0 {
		in, err = fetchExportInputWithFailover(servers, *token, *hostname, parseTransport(*transport), *disableLoopback, os.Stderr)
		if err != nil {
			return err
		}
	} else {
		st, err := store.Open(*dataDir)
		if err != nil {
			return fmt.Errorf("open store: %w", err)
		}
		nodes, roles, snaps := st.StateSnapshot()
		if *doProbe && len(nodes) > 0 {
			pr := prober.New(prober.Options{
				Timeout:       *probeTimeout,
				LocalHostname: *hostname,
				Transport:     parseTransport(*transport),
			})
			probed := pr.ProbeAll(context.Background(), nodes)
			snaps = make(map[string]model.ProbeSnapshot, len(probed))
			for _, s := range probed {
				snaps[s.NodeID] = s
			}
		}
		in = exporter.Input{
			CallerHostname:  *hostname,
			Transport:       parseTransport(*transport),
			DisableLoopback: *disableLoopback,
			Nodes:           nodes,
			Roles:           roles,
			Snapshots:       snaps,
			GeneratedAt:     time.Now().UTC(),
		}
	}

	switch strings.ToLower(strings.TrimSpace(*target)) {
	case "omp":
		omp := exporter.NewOMPExporter()
		res, rendered, err := omp.Sync(in, *output, *dryRun)
		if err != nil {
			return err
		}
		for _, w := range res.Warnings {
			fmt.Fprintf(os.Stderr, "warning: %s\n", w)
		}
		if *dryRun {
			_, _ = os.Stdout.Write(rendered)
			return nil
		}
		fmt.Printf("synced OMP config -> %s (changed=%v, written=%d, removed=%d, preserved=%d)\n",
			res.Path, res.Changed, res.ProvidersWritten, res.ProvidersRemoved, res.ProvidersPreserved)
		return nil

	case "json":
		js := exporter.NewJSONSDKExporter()
		if strings.TrimSpace(*output) == "" || *dryRun {
			rendered, err := js.Export(in)
			if err != nil {
				return err
			}
			_, _ = os.Stdout.Write(rendered)
			return nil
		}
		res, _, err := js.Sync(in, *output, false)
		if err != nil {
			return err
		}
		for _, w := range res.Warnings {
			fmt.Fprintf(os.Stderr, "warning: %s\n", w)
		}
		fmt.Printf("synced JSON SDK manifest -> %s (changed=%v, roles=%d)\n",
			res.Path, res.Changed, res.ProvidersWritten)
		return nil

	default:
		return fmt.Errorf("unsupported --target %q (must be omp or json)", *target)
	}
}

func runImportSeed(args []string) error {
	fs := flag.NewFlagSet("import-seed", flag.ContinueOnError)
	filePath := fs.String("file", "", "Path to YAML or JSON seed file")
	dataDir := fs.String("data-dir", "", "Local data dir for state.json")
	replace := fs.Bool("replace", false, "Replace existing nodes and roles instead of merging")
	serverURL := fs.String("server", "", "Push seed to a running llmmesh server instead of local state.json")
	token := fs.String("token", os.Getenv("LLMMESH_API_TOKEN"), "Bearer token for remote server (env: LLMMESH_API_TOKEN)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	path := strings.TrimSpace(*filePath)
	if path == "" && fs.NArg() > 0 {
		path = fs.Arg(0)
	}
	if path == "" {
		return errors.New("seed file path is required (use --file <path> or pass as argument)")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read seed file %s: %w", path, err)
	}

	if strings.TrimSpace(*serverURL) != "" {
		u := strings.TrimRight(*serverURL, "/") + "/api/v1/import-seed"
		if *replace {
			u += "?replace=true"
		}
		req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/yaml")
		if *token != "" {
			req.Header.Set("Authorization", "Bearer "+*token)
		}
		resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			return fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		fmt.Printf("imported seed into %s: %s\n", *serverURL, strings.TrimSpace(string(body)))
		return nil
	}

	var seed model.SeedFile
	if err := yaml.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("parse seed file %s: %w", path, err)
	}

	st, err := store.Open(*dataDir)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	nc, rc, err := st.ImportSeed(seed, *replace)
	if err != nil {
		return fmt.Errorf("import seed: %w", err)
	}
	fmt.Printf("imported %d nodes and %d roles into %s (replace=%v)\n", nc, rc, st.StatePath(), *replace)
	return nil
}

func runProbe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "Local data dir for state.json")
	nodeID := fs.String("node", "", "Probe only a specific node ID")
	timeout := fs.Duration("timeout", 2500*time.Millisecond, "Per-node HTTP probe timeout (capped at 2.5s)")
	hostname := fs.String("hostname", defaultHostname(), "Local hostname for loopback probing")
	fs.StringVar(hostname, "host", defaultHostname(), "Alias for --hostname")
	transport := fs.String("transport", "auto", "Remote transport: auto, lan, or tailscale")
	asJSON := fs.Bool("json", false, "Output probe snapshots as JSON")
	serverURL := fs.String("server", "", "Comma-separated llmmesh control plane URLs for failover")
	token := fs.String("token", os.Getenv("LLMMESH_API_TOKEN"), "Bearer token for remote server")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var snaps []model.ProbeSnapshot
	if servers := parseServerList(*serverURL); len(servers) > 0 {
		var err error
		snaps, err = probeServersWithFailover(servers, *token, *nodeID, os.Stderr)
		if err != nil {
			return err
		}
	} else {
		st, err := store.Open(*dataDir)
		if err != nil {
			return fmt.Errorf("open store: %w", err)
		}
		var nodes []model.Node
		if *nodeID != "" {
			n, err := st.GetNode(*nodeID)
			if err != nil {
				return err
			}
			nodes = []model.Node{n}
		} else {
			nodes = st.ListNodes()
		}
		pr := prober.New(prober.Options{
			Timeout:       *timeout,
			LocalHostname: *hostname,
			Transport:     parseTransport(*transport),
		})
		snaps = pr.ProbeAll(context.Background(), nodes)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(snaps)
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NODE\tSTATUS\tBACKEND\tLATENCY\tENDPOINT\tMODELS / ERROR")
	for _, s := range snaps {
		lat := "-"
		if s.Online {
			lat = fmt.Sprintf("%dms", s.LatencyMs)
		}
		detail := s.Error
		if len(s.Models) > 0 {
			ids := make([]string, 0, len(s.Models))
			for _, m := range s.Models {
				ids = append(ids, m.ID)
			}
			detail = strings.Join(ids, ", ")
		} else if s.Online {
			detail = "(no models loaded)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			s.NodeID, strings.ToUpper(s.Status), s.DetectedBackend, lat, s.Endpoint, detail)
	}
	return tw.Flush()
}

const cliServerTimeout = 2500 * time.Millisecond

func parseServerList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		u := strings.TrimRight(strings.TrimSpace(part), "/")
		if u != "" {
			out = append(out, u)
		}
	}
	return out
}

type httpStatusError struct {
	code int
	msg  string
}

func (e *httpStatusError) Error() string {
	return e.msg
}

func isRetryableFailoverError(err error) bool {
	if err == nil {
		return false
	}
	var stErr *httpStatusError
	if errors.As(err, &stErr) {
		return stErr.code >= 500
	}
	return true // connection refused, timeout, DNS, EOF, etc.
}

func fetchExportInputWithFailover(servers []string, token, caller string, transport model.TransportMode, disableLoopback bool, warnOut io.Writer) (exporter.Input, error) {
	var errs []string
	for i, srv := range servers {
		in, err := fetchExportInputFromServer(srv, token, caller, transport, disableLoopback)
		if err == nil {
			return in, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", srv, err))
		if !isRetryableFailoverError(err) || i == len(servers)-1 {
			break
		}
		if warnOut != nil {
			fmt.Fprintf(warnOut, "warning: server %s failed (%v); failing over to next server\n", srv, err)
		}
	}
	return exporter.Input{}, fmt.Errorf("all llmmesh servers failed: %s", strings.Join(errs, "; "))
}

func probeServersWithFailover(servers []string, token, nodeID string, warnOut io.Writer) ([]model.ProbeSnapshot, error) {
	client := &http.Client{Timeout: cliServerTimeout}
	var errs []string
	for i, base := range servers {
		endpoint := base + "/api/v1/probe"
		if nodeID != "" {
			endpoint = base + "/api/v1/nodes/" + url.PathEscape(nodeID) + "/probe"
		}
		snaps, err := probeSingleServer(client, endpoint, token, nodeID)
		if err == nil {
			return snaps, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", base, err))
		if !isRetryableFailoverError(err) || i == len(servers)-1 {
			break
		}
		if warnOut != nil {
			fmt.Fprintf(warnOut, "warning: probe on %s failed (%v); failing over to next server\n", base, err)
		}
	}
	return nil, fmt.Errorf("all llmmesh servers failed: %s", strings.Join(errs, "; "))
}

func probeSingleServer(client *http.Client, endpoint, token, nodeID string) ([]model.ProbeSnapshot, error) {
	req, err := http.NewRequest(http.MethodPost, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, &httpStatusError{
			code: resp.StatusCode,
			msg:  fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))),
		}
	}
	if nodeID != "" {
		var single model.ProbeSnapshot
		if err := json.Unmarshal(body, &single); err != nil {
			return nil, err
		}
		return []model.ProbeSnapshot{single}, nil
	}
	var snaps []model.ProbeSnapshot
	if err := json.Unmarshal(body, &snaps); err != nil {
		return nil, err
	}
	return snaps, nil
}

func fetchExportInputFromServer(serverURL, token, caller string, transport model.TransportMode, disableLoopback bool) (exporter.Input, error) {
	base := strings.TrimRight(serverURL, "/")
	q := url.Values{}
	if caller != "" {
		q.Set("hostname", caller)
	}
	if transport != "" {
		q.Set("transport", string(transport))
	}
	if disableLoopback {
		q.Set("disable_loopback", "true")
	}
	client := &http.Client{Timeout: cliServerTimeout}

	fetch := func(path string, dst any) error {
		req, err := http.NewRequest(http.MethodGet, base+path+"?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return &httpStatusError{
				code: resp.StatusCode,
				msg:  fmt.Sprintf("GET %s returned HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body))),
			}
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(dst)
	}

	var nodeViews []server.NodeView
	if err := fetch("/api/v1/nodes", &nodeViews); err != nil {
		return exporter.Input{}, err
	}
	var roleViews []exporter.ResolvedRole
	if err := fetch("/api/v1/roles", &roleViews); err != nil {
		return exporter.Input{}, err
	}

	nodes := make([]model.Node, 0, len(nodeViews))
	snaps := make(map[string]model.ProbeSnapshot, len(nodeViews))
	for _, nv := range nodeViews {
		nodes = append(nodes, nv.Node)
		if nv.Snapshot != nil {
			snaps[nv.Node.ID] = *nv.Snapshot
		}
	}
	roles := make([]model.Role, 0, len(roleViews))
	for _, rv := range roleViews {
		roles = append(roles, rv.Role)
	}

	return exporter.Input{
		CallerHostname:  caller,
		Transport:       transport,
		DisableLoopback: disableLoopback,
		Nodes:           nodes,
		Roles:           roles,
		Snapshots:       snaps,
		GeneratedAt:     time.Now().UTC(),
	}, nil
}

func defaultHostname() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "localhost"
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	b, err := strconv.ParseBool(v)
	return err == nil && b
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return fallback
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

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
