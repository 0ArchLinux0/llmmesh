package actions

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

var (
	ErrModeControlDisabled = errors.New("mode control is disabled")
	ErrModeNotFound        = errors.New("mode not found on node")
	ErrUnitNotAllowed      = errors.New("systemd unit is not allowlisted")
)

const defaultCommandTimeout = 25 * time.Second

// CommandRunner executes external commands without a shell.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

type execCommandRunner struct{}

func execCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, name, args...)
}

func (execCommandRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := execCommand(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

// ModeResult captures the outcome of an allowlisted SSH systemctl mode switch.
type ModeResult struct {
	NodeID       string     `json:"node_id"`
	Mode         string     `json:"mode"`
	DryRun       bool       `json:"dry_run"`
	StoppedUnits []string   `json:"stopped_units,omitempty"`
	StartedUnits []string   `json:"started_units,omitempty"`
	Commands     [][]string `json:"commands,omitempty"`
	Output       string     `json:"output,omitempty"`
	DurationMs   int64      `json:"duration_ms"`
	ExecutedAt   time.Time  `json:"executed_at"`
}

// Controller manages opt-in allowlisted SSH systemctl stop/start operations.
type Controller struct {
	globalEnabled bool
	timeout       time.Duration
	runner        CommandRunner
	localGOOS     string
	readFileFn    func(string) ([]byte, error)
	getUIDFn      func() int

	mu          sync.Mutex
	nodeLocks   map[string]*sync.Mutex
	activeModes map[string]string
}

// NewController constructs a mode Controller. Mode switching is strictly disabled
// unless globalEnabled is true AND the target node's ModeControl.Enabled is true.
func NewController(globalEnabled bool, runner CommandRunner) *Controller {
	if runner == nil {
		runner = execCommandRunner{}
	}
	return &Controller{
		globalEnabled: globalEnabled,
		timeout:       defaultCommandTimeout,
		runner:        runner,
		nodeLocks:     make(map[string]*sync.Mutex),
		activeModes:   make(map[string]string),
	}
}

// Enabled reports whether global mode control is turned on.
func (c *Controller) Enabled() bool {
	return c.globalEnabled
}

// ActiveMode returns the last successfully applied mode for a node (in-memory only).
func (c *Controller) ActiveMode(nodeID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.activeModes[nodeID]
}

func (c *Controller) lockNode(nodeID string) func() {
	c.mu.Lock()
	l, ok := c.nodeLocks[nodeID]
	if !ok {
		l = &sync.Mutex{}
		c.nodeLocks[nodeID] = l
	}
	c.mu.Unlock()

	l.Lock()
	return l.Unlock
}

// SwitchMode validates the allowlist and applies the requested mode profile on node via SSH.
func (c *Controller) SwitchMode(ctx context.Context, node model.Node, modeName string, dryRun bool) (ModeResult, error) {
	if !c.globalEnabled {
		return ModeResult{}, fmt.Errorf("%w: set LLMMESH_ENABLE_MODE_CONTROL=true or --enable-mode-control", ErrModeControlDisabled)
	}
	if node.ModeControl == nil || !node.ModeControl.Enabled {
		return ModeResult{}, fmt.Errorf("%w on node %q", ErrModeControlDisabled, node.ID)
	}
	if err := model.ValidateModeControl(node.ID, node.ModeControl); err != nil {
		return ModeResult{}, fmt.Errorf("invalid mode_control config: %w", err)
	}

	modeName = strings.TrimSpace(modeName)
	prof, ok := node.ModeControl.Modes[modeName]
	if !ok {
		return ModeResult{}, fmt.Errorf("%w: %q on node %q", ErrModeNotFound, modeName, node.ID)
	}

	allowed := make(map[string]struct{}, len(node.ModeControl.AllowedUnits))
	for _, u := range node.ModeControl.AllowedUnits {
		allowed[u] = struct{}{}
	}
	for _, u := range prof.StopUnits {
		if !model.IsValidSystemdUnit(u) {
			return ModeResult{}, fmt.Errorf("%w: invalid unit syntax %q", ErrUnitNotAllowed, u)
		}
		if _, ok := allowed[u]; !ok {
			return ModeResult{}, fmt.Errorf("%w: stop unit %q not in allowed_units", ErrUnitNotAllowed, u)
		}
	}
	for _, u := range prof.StartUnits {
		if !model.IsValidSystemdUnit(u) {
			return ModeResult{}, fmt.Errorf("%w: invalid unit syntax %q", ErrUnitNotAllowed, u)
		}
		if _, ok := allowed[u]; !ok {
			return ModeResult{}, fmt.Errorf("%w: start unit %q not in allowed_units", ErrUnitNotAllowed, u)
		}
	}

	unlock := c.lockNode(node.ID)
	defer unlock()

	start := time.Now()
	res := ModeResult{
		NodeID:       node.ID,
		Mode:         modeName,
		DryRun:       dryRun,
		StoppedUnits: append([]string(nil), prof.StopUnits...),
		StartedUnits: append([]string(nil), prof.StartUnits...),
		ExecutedAt:   time.Now().UTC(),
	}

	var planned [][]string
	if len(prof.StopUnits) > 0 {
		args, err := buildSSHSystemctlArgs(node, "stop", prof.StopUnits)
		if err != nil {
			return res, err
		}
		planned = append(planned, append([]string{"ssh"}, args...))
	}
	if len(prof.StartUnits) > 0 {
		args, err := buildSSHSystemctlArgs(node, "start", prof.StartUnits)
		if err != nil {
			return res, err
		}
		planned = append(planned, append([]string{"ssh"}, args...))
	}
	res.Commands = planned

	if dryRun {
		res.DurationMs = time.Since(start).Milliseconds()
		return res, nil
	}

	runCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var outputs []string
	for _, cmdArgs := range planned {
		out, err := c.runner.Run(runCtx, cmdArgs[0], cmdArgs[1:]...)
		if out != "" {
			outputs = append(outputs, out)
		}
		if err != nil {
			res.Output = strings.Join(outputs, "\n")
			res.DurationMs = time.Since(start).Milliseconds()
			return res, fmt.Errorf("execute mode %q on node %q: %w (output: %s)", modeName, node.ID, err, res.Output)
		}
	}

	res.Output = strings.Join(outputs, "\n")
	res.DurationMs = time.Since(start).Milliseconds()

	c.mu.Lock()
	c.activeModes[node.ID] = modeName
	c.mu.Unlock()

	return res, nil
}

func buildSSHSystemctlArgs(node model.Node, verb string, units []string) ([]string, error) {
	if verb != "stop" && verb != "start" {
		return nil, fmt.Errorf("unsupported systemctl action %q", verb)
	}
	mc := node.ModeControl
	host := mc.SSHHost
	if host == "" {
		host = node.Address
	}
	if host == "" {
		host = node.TailscaleAddress
	}
	if host == "" {
		return nil, fmt.Errorf("node %q: no ssh_host or address configured", node.ID)
	}

	target := host
	if mc.SSHUser != "" {
		target = mc.SSHUser + "@" + host
	}

	port := mc.SSHPort
	if port == 0 {
		port = 22
	}
	strictKey := mc.StrictHostKey
	if strictKey == "" {
		strictKey = "yes"
	}

	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-o", "StrictHostKeyChecking=" + strictKey,
		"-p", strconv.Itoa(port),
	}
	if strings.TrimSpace(mc.SSHIdentityFile) != "" {
		args = append(args, "-i", strings.TrimSpace(mc.SSHIdentityFile))
	}
	args = append(args, "--", target)

	if mc.UseSudo {
		args = append(args, "sudo", "-n")
	}
	args = append(args, "systemctl", verb, "--")
	args = append(args, units...)
	return args, nil
}
