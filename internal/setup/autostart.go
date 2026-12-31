package setup

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/0ArchLinux0/llmmesh/internal/exporter"
)

// AutostartConfig configures OS login-item registration for llmmesh-desktop.
type AutostartConfig struct {
	GOOS          string
	HomeDir       string
	XDGConfigHome string
	OverrideDir   string
	Executable    string
	Args          []string
}

func (c AutostartConfig) normalize() AutostartConfig {
	if strings.TrimSpace(c.GOOS) == "" {
		c.GOOS = runtime.GOOS
	}
	if strings.TrimSpace(c.HomeDir) == "" {
		if h, err := os.UserHomeDir(); err == nil {
			c.HomeDir = h
		}
	}
	if strings.TrimSpace(c.XDGConfigHome) == "" {
		c.XDGConfigHome = os.Getenv("XDG_CONFIG_HOME")
	}
	if strings.TrimSpace(c.Executable) == "" {
		if exe, err := os.Executable(); err == nil {
			c.Executable = exe
		} else {
			c.Executable = "llmmesh-desktop"
		}
	}
	return c
}

// AutostartPath returns the OS-specific autostart entry path.
func AutostartPath(cfg AutostartConfig) (string, error) {
	cfg = cfg.normalize()
	switch cfg.GOOS {
	case "darwin":
		dir := strings.TrimSpace(cfg.OverrideDir)
		if dir == "" {
			dir = filepath.Join(cfg.HomeDir, "Library", "LaunchAgents")
		}
		return filepath.Join(dir, "com.llmmesh.desktop.plist"), nil
	case "linux":
		dir := strings.TrimSpace(cfg.OverrideDir)
		if dir == "" {
			cfgBase := strings.TrimSpace(cfg.XDGConfigHome)
			if cfgBase == "" {
				cfgBase = filepath.Join(cfg.HomeDir, ".config")
			}
			dir = filepath.Join(cfgBase, "autostart")
		}
		return filepath.Join(dir, "llmmesh-desktop.desktop"), nil
	default:
		return "", fmt.Errorf("autostart is not supported on %s", cfg.GOOS)
	}
}

func autostartArgs(extra []string) []string {
	out := make([]string, 0, len(extra)+1)
	hasNoBrowser := false
	for _, a := range extra {
		if a == "--no-browser" {
			hasNoBrowser = true
		}
		out = append(out, a)
	}
	if !hasNoBrowser {
		out = append(out, "--no-browser")
	}
	return out
}

// RenderAutostart returns the target path and file contents for login autostart.
// Always includes --no-browser so login/reboot starts quietly in the menu bar / tray.
func RenderAutostart(cfg AutostartConfig) (string, string, error) {
	cfg = cfg.normalize()
	target, err := AutostartPath(cfg)
	if err != nil {
		return "", "", err
	}
	args := autostartArgs(cfg.Args)

	switch cfg.GOOS {
	case "darwin":
		var argLines strings.Builder
		allArgs := append([]string{cfg.Executable}, args...)
		for _, a := range allArgs {
			var esc bytes.Buffer
			_ = xml.EscapeText(&esc, []byte(a))
			argLines.WriteString("    <string>")
			argLines.WriteString(esc.String())
			argLines.WriteString("</string>\n")
		}
		logDir := filepath.Join(cfg.HomeDir, "Library", "Logs")
		var outLog, errLog bytes.Buffer
		_ = xml.EscapeText(&outLog, []byte(filepath.Join(logDir, "llmmesh-desktop.out.log")))
		_ = xml.EscapeText(&errLog, []byte(filepath.Join(logDir, "llmmesh-desktop.err.log")))
		content := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.llmmesh.desktop</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <false/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, argLines.String(), outLog.String(), errLog.String())
		return target, content, nil

	case "linux":
		execParts := quoteDesktopExec(append([]string{cfg.Executable}, args...))
		content := fmt.Sprintf(`[Desktop Entry]
Type=Application
Name=llmmesh
Comment=Zero-proxy local LLM cluster control plane
Exec=%s
Terminal=false
Categories=Development;System;
X-GNOME-Autostart-enabled=true
`, strings.Join(execParts, " "))
		return target, content, nil

	default:
		return "", "", fmt.Errorf("autostart is not supported on %s", cfg.GOOS)
	}
}

func quoteDesktopExec(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t\n\"'\\`><~|&;$*?#()") {
			esc := strings.ReplaceAll(a, `\`, `\\`)
			esc = strings.ReplaceAll(esc, `"`, `\"`)
			esc = strings.ReplaceAll(esc, "$", `\$`)
			esc = strings.ReplaceAll(esc, "`", "\\`")
			out[i] = `"` + esc + `"`
		} else {
			out[i] = a
		}
	}
	return out
}

// AutostartStatus reports whether the login autostart entry currently exists.
func AutostartStatus(cfg AutostartConfig) (bool, string, error) {
	target, err := AutostartPath(cfg)
	if err != nil {
		return false, "", err
	}
	_, err = os.Stat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, target, nil
		}
		return false, target, err
	}
	return true, target, nil
}

// SetAutostart enables or disables login autostart by atomically writing or removing the entry.
func SetAutostart(cfg AutostartConfig, enabled bool) (string, error) {
	target, content, err := RenderAutostart(cfg)
	if err != nil {
		return "", err
	}
	if !enabled {
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return target, fmt.Errorf("remove autostart file %s: %w", target, err)
		}
		return target, nil
	}
	if err := exporter.AtomicWriteFile(target, []byte(content), 0o644); err != nil {
		return target, fmt.Errorf("write autostart file %s: %w", target, err)
	}
	return target, nil
}
