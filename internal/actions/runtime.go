package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

// ErrRuntimeControlDisabled is returned when context/slot tuning is not enabled globally or on the node.
var ErrRuntimeControlDisabled = errors.New("runtime control is disabled")

// ErrInvalidRuntimeConfig is returned when requested context/slot parameters fail validation.
var ErrInvalidRuntimeConfig = errors.New("invalid runtime config")

// StdinCommandRunner is optionally implemented by CommandRunner implementations that accept stdin.
type StdinCommandRunner interface {
	RunWithStdin(ctx context.Context, stdin string, name string, args ...string) (string, error)
}

func (execCommandRunner) RunWithStdin(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	cmd := execCommand(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (c *Controller) runWithOptionalStdin(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	if sr, ok := c.runner.(StdinCommandRunner); ok {
		return sr.RunWithStdin(ctx, stdin, name, args...)
	}
	return c.runner.Run(ctx, name, args...)
}

// RuntimeTuneRequest requests updating context size and slot/concurrency count for a node.
type RuntimeTuneRequest struct {
	CtxSize int    `json:"ctx_size"`
	Slots   int    `json:"slots"`
	CtxMode string `json:"ctx_mode,omitempty"` // "per_slot" (default) or "total"
	DryRun  bool   `json:"dry_run,omitempty"`
}

// RuntimeStatus summarizes a node's runtime tuning capability and current live context/slots.
type RuntimeStatus struct {
	NodeID              string `json:"node_id"`
	Enabled             bool   `json:"enabled"`
	ServerEnabled       bool   `json:"server_enabled"`
	Driver              string `json:"driver,omitempty"`
	Unit                string `json:"unit,omitempty"`
	CtxSemantics        string `json:"ctx_semantics,omitempty"` // total_shared or per_request
	CurrentTotalCtx     int    `json:"current_total_ctx,omitempty"`
	CurrentPerSlotCtx   int    `json:"current_per_slot_ctx,omitempty"`
	CurrentSlots        int    `json:"current_slots,omitempty"`
	MinCtx              int    `json:"min_ctx,omitempty"`
	MaxCtx              int    `json:"max_ctx,omitempty"`
	MinSlots            int    `json:"min_slots,omitempty"`
	MaxSlots            int    `json:"max_slots,omitempty"`
	RequireConfirmation bool   `json:"require_confirmation,omitempty"`
	WarningNote         string `json:"warning_note,omitempty"`
}

// RuntimeTuneResult captures the outcome (or dry-run plan) of applying context/slots config.
type RuntimeTuneResult struct {
	NodeID            string     `json:"node_id"`
	Driver            string     `json:"driver"`
	Unit              string     `json:"unit"`
	DryRun            bool       `json:"dry_run"`
	AppliedTotalCtx   int        `json:"applied_total_ctx"`
	AppliedPerSlotCtx int        `json:"applied_per_slot_ctx"`
	AppliedSlots      int        `json:"applied_slots"`
	UpdatedFiles      []string   `json:"updated_files,omitempty"`
	Commands          [][]string `json:"commands,omitempty"`
	Output            string     `json:"output,omitempty"`
	DurationMs        int64      `json:"duration_ms"`
	ExecutedAt        time.Time  `json:"executed_at"`
}

// GetRuntimeStatus returns runtime tuning metadata combined with current live telemetry.
func (c *Controller) GetRuntimeStatus(node model.Node, snap *model.ProbeSnapshot) RuntimeStatus {
	st := RuntimeStatus{
		NodeID:        node.ID,
		ServerEnabled: c.globalEnabled,
	}
	if snap != nil {
		st.CurrentPerSlotCtx = snap.DetectedCtx
		st.CurrentTotalCtx = snap.DetectedCtx
		st.CurrentSlots = snap.SlotsTotal
	}
	if node.RuntimeControl == nil || !node.RuntimeControl.Enabled {
		return st
	}
	rc := *node.RuntimeControl
	_ = model.ValidateRuntimeControl(node.ID, &rc)

	st.Enabled = true
	st.Driver = rc.Driver
	st.Unit = rc.Unit
	st.MinCtx = rc.MinCtx
	st.MaxCtx = rc.MaxCtx
	st.MinSlots = rc.MinSlots
	st.MaxSlots = rc.MaxSlots
	st.RequireConfirmation = rc.RequireConfirmation
	st.WarningNote = rc.WarningNote

	switch rc.Driver {
	case "llamacpp_systemd":
		st.CtxSemantics = "total_shared"
		if snap != nil && snap.DetectedCtx > 0 {
			slots := snap.SlotsTotal
			if slots <= 0 {
				slots = 1
			}
			st.CurrentPerSlotCtx = snap.DetectedCtx
			st.CurrentSlots = slots
			st.CurrentTotalCtx = snap.DetectedCtx * slots
		}
	case "omlx_launchd":
		st.CtxSemantics = "per_request"
		if st.CurrentSlots == 0 && rc.StateDir != "" {
			if n := readOMLXMaxConcurrent(filepath.Join(rc.StateDir, "settings.json"), c.readFileFn); n > 0 {
				st.CurrentSlots = n
			}
		}
	}
	return st
}

// ApplyRuntimeConfig validates bounds, writes safe runtime config, and restarts the worker service.
func (c *Controller) ApplyRuntimeConfig(ctx context.Context, node model.Node, localHostname string, snap *model.ProbeSnapshot, req RuntimeTuneRequest) (RuntimeTuneResult, error) {
	if !c.globalEnabled {
		return RuntimeTuneResult{}, fmt.Errorf("%w: set LLMMESH_ENABLE_MODE_CONTROL=true or --enable-mode-control", ErrRuntimeControlDisabled)
	}
	if node.RuntimeControl == nil || !node.RuntimeControl.Enabled {
		return RuntimeTuneResult{}, fmt.Errorf("%w on node %q", ErrRuntimeControlDisabled, node.ID)
	}
	rc := *node.RuntimeControl
	if err := model.ValidateRuntimeControl(node.ID, &rc); err != nil {
		return RuntimeTuneResult{}, fmt.Errorf("%w: %v", ErrInvalidRuntimeConfig, err)
	}
	if req.Slots < rc.MinSlots || req.Slots > rc.MaxSlots {
		return RuntimeTuneResult{}, fmt.Errorf("%w: slots %d out of allowed range [%d..%d]", ErrInvalidRuntimeConfig, req.Slots, rc.MinSlots, rc.MaxSlots)
	}
	if req.CtxSize <= 0 {
		return RuntimeTuneResult{}, fmt.Errorf("%w: ctx_size must be positive", ErrInvalidRuntimeConfig)
	}

	unlock := c.lockNode(node.ID)
	defer unlock()

	start := time.Now()
	isLocal := isSameHost(localHostname, node.Hostname, node.HostAliases)

	switch rc.Driver {
	case "llamacpp_systemd":
		return c.applyLlamaCppSystemd(ctx, node, rc, isLocal, req, start)
	case "omlx_launchd":
		return c.applyOMLXLaunchd(ctx, node, rc, isLocal, snap, req, start)
	default:
		return RuntimeTuneResult{}, fmt.Errorf("%w: unsupported runtime driver %q", ErrInvalidRuntimeConfig, rc.Driver)
	}
}

func (c *Controller) applyLlamaCppSystemd(ctx context.Context, node model.Node, rc model.RuntimeControl, isLocal bool, req RuntimeTuneRequest, start time.Time) (RuntimeTuneResult, error) {
	ctxMode := strings.ToLower(strings.TrimSpace(req.CtxMode))
	if ctxMode == "" {
		ctxMode = "per_slot"
	}
	var totalCtx, perSlotCtx int
	switch ctxMode {
	case "per_slot":
		perSlotCtx = req.CtxSize
		totalCtx = req.CtxSize * req.Slots
	case "total":
		totalCtx = req.CtxSize
		perSlotCtx = req.CtxSize / req.Slots
	default:
		return RuntimeTuneResult{}, fmt.Errorf("%w: ctx_mode must be 'per_slot' or 'total', got %q", ErrInvalidRuntimeConfig, req.CtxMode)
	}
	if totalCtx < rc.MinCtx || totalCtx > rc.MaxCtx {
		return RuntimeTuneResult{}, fmt.Errorf("%w: total ctx_size %d out of allowed range [%d..%d]", ErrInvalidRuntimeConfig, totalCtx, rc.MinCtx, rc.MaxCtx)
	}

	envContent := fmt.Sprintf("# Managed by llmmesh runtime control\n%s=%d\n%s=%d\n", rc.CtxEnvVar, totalCtx, rc.ParallelEnvVar, req.Slots)
	parentDir := filepath.Dir(rc.EnvFile)

	res := RuntimeTuneResult{
		NodeID:            node.ID,
		Driver:            rc.Driver,
		Unit:              rc.Unit,
		DryRun:            req.DryRun,
		AppliedTotalCtx:   totalCtx,
		AppliedPerSlotCtx: perSlotCtx,
		AppliedSlots:      req.Slots,
		UpdatedFiles:      []string{rc.EnvFile},
		ExecutedAt:        time.Now().UTC(),
	}

	if isLocal {
		var mkdirCmd, teeCmd, restartCmd []string
		if rc.UseSudo {
			mkdirCmd = []string{"sudo", "-n", "install", "-d", "-m", "0755", "--", parentDir}
			teeCmd = []string{"sudo", "-n", "tee", "--", rc.EnvFile}
			restartCmd = []string{"sudo", "-n", "systemctl", "restart", "--", rc.Unit}
		} else {
			restartCmd = []string{"systemctl", "restart", "--", rc.Unit}
		}
		if len(mkdirCmd) > 0 {
			res.Commands = append(res.Commands, mkdirCmd)
		}
		if len(teeCmd) > 0 {
			res.Commands = append(res.Commands, teeCmd)
		}
		res.Commands = append(res.Commands, restartCmd)
		if req.DryRun {
			res.DurationMs = time.Since(start).Milliseconds()
			return res, nil
		}

		runCtx, cancel := context.WithTimeout(ctx, c.timeout)
		defer cancel()
		var outputs []string
		if rc.UseSudo {
			if out, err := c.runner.Run(runCtx, mkdirCmd[0], mkdirCmd[1:]...); err != nil {
				res.Output = out
				res.DurationMs = time.Since(start).Milliseconds()
				return res, fmt.Errorf("prepare env dir %q: %w (output: %s)", parentDir, err, out)
			}
			out, err := c.runWithOptionalStdin(runCtx, envContent, teeCmd[0], teeCmd[1:]...)
			if out != "" {
				outputs = append(outputs, "env file updated")
			}
			if err != nil {
				res.Output = out
				res.DurationMs = time.Since(start).Milliseconds()
				return res, fmt.Errorf("write env file %q: %w (output: %s)", rc.EnvFile, err, out)
			}
		} else {
			if err := writeFileAtomic(rc.EnvFile, []byte(envContent), 0o644); err != nil {
				res.DurationMs = time.Since(start).Milliseconds()
				return res, fmt.Errorf("write env file %q: %w", rc.EnvFile, err)
			}
		}
		out, err := c.runner.Run(runCtx, restartCmd[0], restartCmd[1:]...)
		if out != "" {
			outputs = append(outputs, out)
		}
		if err != nil {
			res.Output = strings.Join(outputs, "\n")
			res.DurationMs = time.Since(start).Milliseconds()
			return res, fmt.Errorf("restart unit %q: %w (output: %s)", rc.Unit, err, res.Output)
		}
		res.Output = strings.Join(outputs, "\n")
		res.DurationMs = time.Since(start).Milliseconds()
		return res, nil
	}

	// Remote SSH execution.
	sshCfg, ok := resolveNodeSSH(node, true)
	if !ok {
		return res, fmt.Errorf("%w: no ssh_host or address configured for remote runtime control on node %q", ErrInvalidRuntimeConfig, node.ID)
	}
	sshBase := buildSSHBaseArgs(sshCfg, 10)
	mkdirArgs := append([]string{}, sshBase...)
	teeArgs := append([]string{}, sshBase...)
	restartArgs := append([]string{}, sshBase...)
	if sshCfg.UseSudo || rc.UseSudo {
		mkdirArgs = append(mkdirArgs, "sudo", "-n", "install", "-d", "-m", "0755", "--", parentDir)
		teeArgs = append(teeArgs, "sudo", "-n", "tee", "--", rc.EnvFile)
		restartArgs = append(restartArgs, "sudo", "-n", "systemctl", "restart", "--", rc.Unit)
	} else {
		mkdirArgs = append(mkdirArgs, "install", "-d", "-m", "0755", "--", parentDir)
		teeArgs = append(teeArgs, "tee", "--", rc.EnvFile)
		restartArgs = append(restartArgs, "systemctl", "restart", "--", rc.Unit)
	}
	res.Commands = [][]string{
		append([]string{"ssh"}, mkdirArgs...),
		append([]string{"ssh"}, teeArgs...),
		append([]string{"ssh"}, restartArgs...),
	}
	if req.DryRun {
		res.DurationMs = time.Since(start).Milliseconds()
		return res, nil
	}

	runCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var outputs []string
	if out, err := c.runner.Run(runCtx, "ssh", mkdirArgs...); err != nil {
		res.Output = out
		res.DurationMs = time.Since(start).Milliseconds()
		return res, fmt.Errorf("prepare remote env dir on node %q: %w (output: %s)", node.ID, err, out)
	}
	if out, err := c.runWithOptionalStdin(runCtx, envContent, "ssh", teeArgs...); err != nil {
		res.Output = out
		res.DurationMs = time.Since(start).Milliseconds()
		return res, fmt.Errorf("write remote env file on node %q: %w (output: %s)", node.ID, err, out)
	}
	out, err := c.runner.Run(runCtx, "ssh", restartArgs...)
	if out != "" {
		outputs = append(outputs, out)
	}
	if err != nil {
		res.Output = strings.Join(outputs, "\n")
		res.DurationMs = time.Since(start).Milliseconds()
		return res, fmt.Errorf("restart remote unit %q on node %q: %w (output: %s)", rc.Unit, node.ID, err, res.Output)
	}
	res.Output = strings.Join(outputs, "\n")
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

func (c *Controller) applyOMLXLaunchd(ctx context.Context, node model.Node, rc model.RuntimeControl, isLocal bool, snap *model.ProbeSnapshot, req RuntimeTuneRequest, start time.Time) (RuntimeTuneResult, error) {
	if req.CtxSize < rc.MinCtx || req.CtxSize > rc.MaxCtx {
		return RuntimeTuneResult{}, fmt.Errorf("%w: ctx_size %d out of allowed range [%d..%d]", ErrInvalidRuntimeConfig, req.CtxSize, rc.MinCtx, rc.MaxCtx)
	}

	settingsPath := filepath.Join(rc.StateDir, "settings.json")
	modelSettingsPath := filepath.Join(rc.StateDir, "model_settings.json")

	res := RuntimeTuneResult{
		NodeID:            node.ID,
		Driver:            rc.Driver,
		Unit:              rc.Unit,
		DryRun:            req.DryRun,
		AppliedTotalCtx:   req.CtxSize,
		AppliedPerSlotCtx: req.CtxSize,
		AppliedSlots:      req.Slots,
		UpdatedFiles:      []string{settingsPath, modelSettingsPath},
		ExecutedAt:        time.Now().UTC(),
	}

	if !isLocal {
		return res, fmt.Errorf("%w: omlx_launchd runtime tuning is currently supported on the local host only", ErrInvalidRuntimeConfig)
	}

	uid := c.uid()
	restartCmd := []string{"launchctl", "kickstart", "-k", fmt.Sprintf("gui/%d/%s", uid, rc.Unit)}
	res.Commands = [][]string{restartCmd}

	if req.DryRun {
		res.DurationMs = time.Since(start).Milliseconds()
		return res, nil
	}

	// 1. Non-destructively update settings.json (scheduler.max_concurrent_requests).
	if err := updateOMLXSettingsJSON(settingsPath, req.Slots); err != nil {
		res.DurationMs = time.Since(start).Milliseconds()
		return res, fmt.Errorf("update %s: %w", settingsPath, err)
	}

	// 2. Non-destructively update model_settings.json (models[targetKey].max_context_window).
	if err := updateOMLXModelSettingsJSON(modelSettingsPath, rc.ModelKey, snap, req.CtxSize); err != nil {
		res.DurationMs = time.Since(start).Milliseconds()
		return res, fmt.Errorf("update %s: %w", modelSettingsPath, err)
	}

	// 3. Restart launchd agent cleanly.
	runCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	out, err := c.runner.Run(runCtx, restartCmd[0], restartCmd[1:]...)
	res.Output = out
	res.DurationMs = time.Since(start).Milliseconds()
	if err != nil {
		return res, fmt.Errorf("restart launchd job %q: %w (output: %s)", rc.Unit, err, out)
	}
	return res, nil
}

func (c *Controller) uid() int {
	if c.getUIDFn != nil {
		return c.getUIDFn()
	}
	return os.Getuid()
}

func readOMLXMaxConcurrent(path string, readFn func(string) ([]byte, error)) int {
	if readFn == nil {
		readFn = os.ReadFile
	}
	b, err := readFn(path)
	if err != nil {
		return 0
	}
	var root map[string]any
	if json.Unmarshal(b, &root) != nil {
		return 0
	}
	sched, ok := root["scheduler"].(map[string]any)
	if !ok {
		return 0
	}
	if v, ok := sched["max_concurrent_requests"].(float64); ok && v > 0 {
		return int(v)
	}
	return 0
}

func updateOMLXSettingsJSON(path string, maxConcurrent int) error {
	root := map[string]any{}
	mode := os.FileMode(0o600)
	if b, err := os.ReadFile(path); err == nil {
		if info, statErr := os.Stat(path); statErr == nil {
			mode = info.Mode().Perm()
		}
		if err := json.Unmarshal(b, &root); err != nil {
			return fmt.Errorf("parse JSON: %w", err)
		}
		backupOnce(path, b, mode)
	} else if !os.IsNotExist(err) {
		return err
	}
	sched, ok := root["scheduler"].(map[string]any)
	if !ok {
		sched = map[string]any{}
		root["scheduler"] = sched
	}
	sched["max_concurrent_requests"] = maxConcurrent
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(encoded, '\n'), mode)
}

func updateOMLXModelSettingsJSON(path, configuredKey string, snap *model.ProbeSnapshot, maxCtx int) error {
	root := map[string]any{}
	mode := os.FileMode(0o600)
	if b, err := os.ReadFile(path); err == nil {
		if info, statErr := os.Stat(path); statErr == nil {
			mode = info.Mode().Perm()
		}
		if err := json.Unmarshal(b, &root); err != nil {
			return fmt.Errorf("parse JSON: %w", err)
		}
		backupOnce(path, b, mode)
	} else if !os.IsNotExist(err) {
		return err
	}

	models, ok := root["models"].(map[string]any)
	if !ok {
		models = map[string]any{}
		root["models"] = models
	}

	targetKey := strings.TrimSpace(configuredKey)
	if targetKey == "" && snap != nil {
		targetKey = strings.TrimSpace(snap.ActiveModel)
	}
	if targetKey == "" && len(models) == 1 {
		for k := range models {
			targetKey = k
		}
	}
	if targetKey == "" {
		return fmt.Errorf("cannot determine target model key in model_settings.json; configure runtime_control.model_key")
	}

	entry, ok := models[targetKey].(map[string]any)
	if !ok {
		entry = map[string]any{}
		models[targetKey] = entry
	}
	entry["max_context_window"] = maxCtx

	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(encoded, '\n'), mode)
}

func backupOnce(path string, data []byte, perm os.FileMode) {
	bak := path + ".bak.pre-llmmesh"
	if _, err := os.Stat(bak); err == nil {
		return
	}
	_ = writeFileAtomic(bak, data, perm)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".llmmesh-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}
