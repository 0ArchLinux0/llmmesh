package main

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

var chromiumBins = []string{
	"google-chrome",
	"chromium",
	"chromium-browser",
	"microsoft-edge",
	"brave-browser",
}

// OpenDashboard opens url in a chromeless Chromium app window when appWindow is true
// and a supported browser is installed; otherwise falls back to the OS default browser.
func OpenDashboard(targetURL string, appWindow bool) error {
	if appWindow {
		for _, bin := range chromiumBins {
			if path, err := exec.LookPath(bin); err == nil {
				cmd := exec.Command(path, "--app="+targetURL, "--new-window")
				if err := cmd.Start(); err == nil {
					go func() { _ = cmd.Wait() }()
					return nil
				}
			}
		}
		if runtime.GOOS == "darwin" {
			for _, app := range []string{"Google Chrome", "Brave Browser", "Microsoft Edge", "Chromium"} {
				cmd := exec.Command("open", "-na", app, "--args", "--app="+targetURL)
				if err := cmd.Start(); err == nil {
					go func() { _ = cmd.Wait() }()
					return nil
				}
			}
		}
	}

	var opener *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		opener = exec.Command("open", targetURL)
	case "windows":
		opener = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		opener = exec.Command("xdg-open", targetURL)
	}
	if err := opener.Start(); err != nil {
		return fmt.Errorf("open dashboard %s: %w", targetURL, err)
	}
	go func() { _ = opener.Wait() }()
	return nil
}

// CopyToClipboard writes text to the OS clipboard using native CLI utilities.
func CopyToClipboard(text string) error {
	type clipCmd struct {
		name string
		args []string
	}
	var candidates []clipCmd
	switch runtime.GOOS {
	case "darwin":
		candidates = []clipCmd{{name: "pbcopy"}}
	default:
		candidates = []clipCmd{
			{name: "wl-copy"},
			{name: "xclip", args: []string{"-selection", "clipboard"}},
			{name: "xsel", args: []string{"--clipboard", "--input"}},
		}
	}
	for _, c := range candidates {
		path, err := exec.LookPath(c.name)
		if err != nil {
			continue
		}
		cmd := exec.Command(path, c.args...)
		cmd.Stdin = strings.NewReader(text)
		if err := cmd.Run(); err == nil {
			return nil
		}
	}
	return fmt.Errorf("no clipboard utility available (tried pbcopy/wl-copy/xclip/xsel)")
}
