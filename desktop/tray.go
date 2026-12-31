package main

import (
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"fyne.io/systray"
)

func hasLinuxTraySession() bool {
	if runtime.GOOS != "linux" {
		return true
	}
	return os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "" &&
		(os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "")
}

func waitForSignal(app *DesktopApp) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	app.Shutdown()
}

func runWithTray(app *DesktopApp, openOnStart bool, appWindow bool, printedBootstrap bool) {
	if !hasLinuxTraySession() {
		app.logger.Warn("no graphical D-Bus tray session detected; running in headless mode")
		if !printedBootstrap {
			if u, err := app.DashboardBootstrapURL(); err == nil {
				fmt.Printf("Dashboard (single-use, valid 120s): %s\n", u)
			}
		}
		waitForSignal(app)
		return
	}

	stopTick := make(chan struct{})
	onReady := func() {
		systray.SetIcon(trayIconPNG)
		systray.SetTooltip("llmmesh — Zero-Proxy LLM Cluster Control Plane")

		mStatus := systray.AddMenuItem(app.StatusSummary(), "Live cluster status")
		mStatus.Disable()
		systray.AddSeparator()

		mOpen := systray.AddMenuItem("Open Dashboard", "Open local auto-authenticated dashboard")
		mProbe := systray.AddMenuItem("Probe Cluster Now", "Trigger an immediate probe of all nodes")
		mInvite := systray.AddMenuItem("Copy Invite Code", "Copy Primary invite code to clipboard")
		mAutostart := systray.AddMenuItemCheckbox("Launch at Login", "Start llmmesh automatically at login", app.AutostartEnabled())
		systray.AddSeparator()
		mQuit := systray.AddMenuItem("Quit", "Stop llmmesh and exit")

		if openOnStart {
			if u, err := app.DashboardBootstrapURL(); err == nil {
				if err := OpenDashboard(u, appWindow); err != nil {
					app.logger.Warn("failed to open dashboard on start", "error", err)
				}
			}
		}

		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stopTick:
					return
				case <-ticker.C:
					mStatus.SetTitle(app.StatusSummary())
					if app.AutostartEnabled() {
						mAutostart.Check()
					} else {
						mAutostart.Uncheck()
					}
				}
			}
		}()

		go func() {
			for {
				select {
				case <-stopTick:
					return
				case <-mOpen.ClickedCh:
					if u, err := app.DashboardBootstrapURL(); err == nil {
						if err := OpenDashboard(u, appWindow); err != nil {
							app.logger.Warn("open dashboard failed", "error", err)
						}
					}
				case <-mProbe.ClickedCh:
					go func() {
						app.ProbeNow()
						mStatus.SetTitle(app.StatusSummary())
					}()
				case <-mInvite.ClickedCh:
					if inv, err := app.BuildInvite(); err == nil {
						if err := CopyToClipboard(inv); err != nil {
							app.logger.Warn("copy invite failed", "error", err)
						}
					}
				case <-mAutostart.ClickedCh:
					want := !mAutostart.Checked()
					if err := app.SetAutostart(want); err == nil {
						if want {
							mAutostart.Check()
						} else {
							mAutostart.Uncheck()
						}
					}
				case <-mQuit.ClickedCh:
					systray.Quit()
					return
				}
			}
		}()
	}

	onExit := func() {
		close(stopTick)
		app.Shutdown()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		systray.Quit()
	}()

	systray.Run(onReady, onExit)
}
