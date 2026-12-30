package setup

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/exporter"
)

// ServiceRole identifies whether the rendered OS service runs a Primary or Follower server.
type ServiceRole string

const (
	ServicePrimary  ServiceRole = "primary"
	ServiceFollower ServiceRole = "follower"
)

// ServiceSpec describes a systemd or launchd service definition for llmmesh serve.
type ServiceSpec struct {
	Role           ServiceRole
	Executable     string
	ListenAddr     string
	DataDir        string
	EnvFile        string
	PrimaryURL     string
	FollowInterval time.Duration
	System         bool
	HomeDir        string
	XDGConfigHome  string
}

func (s ServiceSpec) normalize() ServiceSpec {
	if s.Role == "" {
		s.Role = ServicePrimary
	}
	if s.FollowInterval <= 0 {
		s.FollowInterval = 30 * time.Second
	}
	if s.Executable == "" {
		if exe, err := os.Executable(); err == nil {
			s.Executable = exe
		} else {
			s.Executable = "llmmesh"
		}
	}
	if s.HomeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			s.HomeDir = h
		}
	}
	if s.XDGConfigHome == "" {
		s.XDGConfigHome = os.Getenv("XDG_CONFIG_HOME")
	}
	return s
}

func serveArgs(spec ServiceSpec) []string {
	args := []string{"serve", "--listen", spec.ListenAddr, "--data-dir", spec.DataDir}
	if spec.Role == ServiceFollower && strings.TrimSpace(spec.PrimaryURL) != "" {
		args = append(args, "--follow", strings.TrimRight(spec.PrimaryURL, "/"), "--follow-interval", spec.FollowInterval.String())
	}
	return args
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// RenderService generates the OS-specific service file path and contents without touching disk.
func RenderService(goos string, spec ServiceSpec) (targetPath string, content string, err error) {
	spec = spec.normalize()
	if strings.TrimSpace(spec.ListenAddr) == "" {
		return "", "", fmt.Errorf("service listen address is required")
	}
	if strings.TrimSpace(spec.DataDir) == "" {
		return "", "", fmt.Errorf("service data dir is required")
	}
	if strings.TrimSpace(spec.EnvFile) == "" {
		return "", "", fmt.Errorf("service env file is required")
	}

	switch goos {
	case "linux":
		unitName := "llmmesh.service"
		desc := "llmmesh Zero-Proxy LLM Cluster Control Plane"
		if spec.Role == ServiceFollower {
			unitName = "llmmesh-follower.service"
			desc = "llmmesh Read-Only Follower Control Plane"
		}
		wantedBy := "default.target"
		if spec.System {
			targetPath = filepath.Join("/etc/systemd/system", unitName)
			wantedBy = "multi-user.target"
		} else {
			cfgBase := strings.TrimSpace(spec.XDGConfigHome)
			if cfgBase == "" {
				cfgBase = filepath.Join(spec.HomeDir, ".config")
			}
			targetPath = filepath.Join(cfgBase, "systemd", "user", unitName)
		}

		execParts := append([]string{spec.Executable}, serveArgs(spec)...)
		execStart := strings.Join(quoteSystemdArgs(execParts), " ")
		content = fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=%s
ExecStart=%s
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=%s
`, desc, spec.EnvFile, execStart, wantedBy)
		return targetPath, content, nil

	case "darwin":
		label := "com.llmmesh.agent"
		logBase := "llmmesh"
		if spec.Role == ServiceFollower {
			label = "com.llmmesh.follower"
			logBase = "llmmesh-follower"
		}
		if spec.System {
			targetPath = filepath.Join("/Library/LaunchDaemons", label+".plist")
		} else {
			targetPath = filepath.Join(spec.HomeDir, "Library", "LaunchAgents", label+".plist")
		}

		// Load 0600 credentials inside sh so secrets never appear in plist arguments or ps aux.
		args := serveArgs(spec)
		shScript := `set -a; [ -f "$1" ] && . "$1"; set +a; exe="$2"; shift 2; exec "$exe" "$@"`
		progArgs := []string{"/bin/sh", "-c", shScript, "_", spec.EnvFile, spec.Executable}
		progArgs = append(progArgs, args...)

		var argLines strings.Builder
		for _, a := range progArgs {
			argLines.WriteString("    <string>")
			argLines.WriteString(xmlEscape(a))
			argLines.WriteString("</string>\n")
		}

		logDir := filepath.Join(spec.HomeDir, "Library", "Logs")
		content = fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`,
			xmlEscape(label),
			argLines.String(),
			xmlEscape(filepath.Join(logDir, logBase+".out.log")),
			xmlEscape(filepath.Join(logDir, logBase+".err.log")),
		)
		return targetPath, content, nil

	default:
		return "", "", fmt.Errorf("service installation is not supported on %s", goos)
	}
}

func quoteSystemdArgs(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t\"'\\") {
			esc := strings.ReplaceAll(a, `\`, `\\`)
			esc = strings.ReplaceAll(esc, `"`, `\"`)
			out[i] = `"` + esc + `"`
		} else {
			out[i] = a
		}
	}
	return out
}

// InstallService renders and optionally writes/enables the OS service.
// When dryRun is true, no files are written and neither systemctl nor launchctl is invoked.
func InstallService(spec ServiceSpec, dryRun bool, out io.Writer) error {
	targetPath, content, err := RenderService(runtime.GOOS, spec)
	if err != nil {
		return err
	}

	if dryRun {
		fmt.Fprintf(out, "--- [dry-run] service file: %s ---\n%s--- end service file ---\n", targetPath, content)
		return nil
	}

	if err := exporter.AtomicWriteFile(targetPath, []byte(content), 0o644); err != nil {
		return fmt.Errorf("write service file %s: %w", targetPath, err)
	}
	fmt.Fprintf(out, "wrote service file: %s\n", targetPath)

	switch runtime.GOOS {
	case "linux":
		unitName := filepath.Base(targetPath)
		baseArgs := []string{}
		if !spec.System {
			baseArgs = append(baseArgs, "--user")
		}
		reload := exec.Command("systemctl", append(append([]string(nil), baseArgs...), "daemon-reload")...)
		if outBytes, err := reload.CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl daemon-reload failed: %w (%s)", err, strings.TrimSpace(string(outBytes)))
		}
		enable := exec.Command("systemctl", append(append([]string(nil), baseArgs...), "enable", "--now", unitName)...)
		if outBytes, err := enable.CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl enable --now %s failed: %w (%s)", unitName, err, strings.TrimSpace(string(outBytes)))
		}
		fmt.Fprintf(out, "enabled and started %s\n", unitName)

	case "darwin":
		_ = exec.Command("launchctl", "unload", targetPath).Run()
		cmd := exec.Command("launchctl", "load", "-w", targetPath)
		if outBytes, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("launchctl load failed: %w (%s)", err, strings.TrimSpace(string(outBytes)))
		}
		fmt.Fprintf(out, "loaded launchd service %s\n", targetPath)
	}
	return nil
}
