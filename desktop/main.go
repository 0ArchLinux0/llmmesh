package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/buildinfo"
)

var (
	version = "dev"
	commit  = "dev"
	date    = "unknown"
)

func main() {
	localListen := flag.String("local-listen", "127.0.0.1:8480", "Loopback UI listen address (hosts local setup APIs)")
	dataDir := flag.String("data-dir", "", "Data directory for state.json")
	configDir := flag.String("config-dir", "", "Config directory for credentials.env, omp-extension.json, and pi-extension.json")
	ompDir := flag.String("omp-dir", "", "Override OMP agent directory")
	piDir := flag.String("pi-dir", "", "Override Pi agent directory")
	openCodeConfig := flag.String("opencode-config", "", "Override OpenCode config path (default: ~/.config/opencode/opencode.json)")
	autostartDir := flag.String("autostart-dir", "", "Override OS autostart directory")
	noTray := flag.Bool("no-tray", false, "Run without system tray icon (headless mode)")
	noBrowser := flag.Bool("no-browser", false, "Do not auto-open dashboard on startup")
	appWindow := flag.Bool("app-window", true, "Prefer chromeless Chromium --app window when opening dashboard")
	printBootstrap := flag.Bool("print-bootstrap-url", false, "Print a single-use bootstrap dashboard URL to stdout on startup")
	probeInterval := flag.Duration("probe-interval", 15*time.Second, "Background probe interval")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	resolvedVersion, resolvedCommit, resolvedDate := buildinfo.Resolve(version, commit, date)

	if *showVersion {
		fmt.Printf("llmmesh-desktop %s (commit=%s, built=%s, %s, %s/%s)\n",
			resolvedVersion, resolvedCommit, resolvedDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return
	}

	app, err := NewDesktopApp(AppOptions{
		Version:            resolvedVersion,
		LocalListen:        *localListen,
		DataDir:            *dataDir,
		ConfigDir:          *configDir,
		OMPDir:             *ompDir,
		PiDir:              *piDir,
		OpenCodeConfigPath: *openCodeConfig,
		AutostartDir:       *autostartDir,
		ProbeInterval:      *probeInterval,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if err := app.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	printedBootstrap := false
	if *printBootstrap {
		if u, err := app.DashboardBootstrapURL(); err == nil {
			fmt.Println(u)
			printedBootstrap = true
		}
	}

	openOnStart := !*noBrowser
	if *noTray {
		if openOnStart {
			if u, err := app.DashboardBootstrapURL(); err == nil {
				if err := OpenDashboard(u, *appWindow); err != nil && !printedBootstrap {
					fmt.Printf("Dashboard (single-use, valid 120s): %s\n", u)
				}
			}
		} else if !printedBootstrap {
			if u, err := app.DashboardBootstrapURL(); err == nil {
				fmt.Printf("Dashboard (single-use, valid 120s): %s\n", u)
			}
		}
		waitForSignal(app)
		return
	}

	runWithTray(app, openOnStart, *appWindow, printedBootstrap)
}
