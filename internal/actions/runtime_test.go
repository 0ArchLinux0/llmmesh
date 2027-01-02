package actions

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

func TestRuntimeControlLlamaCppSystemd(t *testing.T) {
	node := model.Node{
		ID:               "gpu-01",
		Hostname:         "linux-box",
		TailscaleAddress: "100.64.0.10",
		RuntimeControl: &model.RuntimeControl{
			Enabled:  true,
			Driver:   "llamacpp_systemd",
			Unit:     "llama-worker.service",
			EnvFile:  "/etc/llmmesh/gpu-01-runtime.env",
			MinCtx:   8192,
			MaxCtx:   262144,
			MinSlots: 1,
			MaxSlots: 8,
			SSHUser:  "ops",
			SSHHost:  "100.64.0.10",
			UseSudo:  true,
		},
	}

	// 1. Globally disabled -> ErrRuntimeControlDisabled.
	disabledCtrl := NewController(false, &mockStdinRunner{})
	_, err := disabledCtrl.ApplyRuntimeConfig(context.Background(), node, "mac-ctrl", nil, RuntimeTuneRequest{CtxSize: 65536, Slots: 2})
	if !errors.Is(err, ErrRuntimeControlDisabled) {
		t.Fatalf("expected ErrRuntimeControlDisabled, got %v", err)
	}

	runner := &mockStdinRunner{}
	ctrl := NewController(true, runner)

	// 2. Bounds rejection (65536 * 8 = 524288 > 262144).
	_, err = ctrl.ApplyRuntimeConfig(context.Background(), node, "mac-ctrl", nil, RuntimeTuneRequest{CtxSize: 65536, Slots: 8, CtxMode: "per_slot"})
	if !errors.Is(err, ErrInvalidRuntimeConfig) {
		t.Fatalf("expected ErrInvalidRuntimeConfig for out-of-range total ctx, got %v", err)
	}

	// 3. Dry-run returns planned commands without invoking runner.
	dry, err := ctrl.ApplyRuntimeConfig(context.Background(), node, "mac-ctrl", nil, RuntimeTuneRequest{CtxSize: 65536, Slots: 2, CtxMode: "per_slot", DryRun: true})
	if err != nil {
		t.Fatalf("dry-run error: %v", err)
	}
	if !dry.DryRun || dry.AppliedTotalCtx != 131072 || dry.AppliedPerSlotCtx != 65536 || dry.AppliedSlots != 2 {
		t.Fatalf("unexpected dry-run result: %+v", dry)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("dry-run must not execute commands, got %v", runner.calls)
	}

	// 4. Live apply via SSH passes validated integer env content over stdin and restarts unit.
	res, err := ctrl.ApplyRuntimeConfig(context.Background(), node, "mac-ctrl", nil, RuntimeTuneRequest{CtxSize: 262144, Slots: 4, CtxMode: "total"})
	if err != nil {
		t.Fatalf("apply error: %v", err)
	}
	if res.AppliedTotalCtx != 262144 || res.AppliedPerSlotCtx != 65536 || res.AppliedSlots != 4 {
		t.Fatalf("unexpected apply result: %+v", res)
	}
	if len(runner.calls) != 3 {
		t.Fatalf("expected 3 ssh calls (install -d, tee, systemctl restart), got %d: %v", len(runner.calls), runner.calls)
	}
	if !strings.Contains(runner.stdins[1], "LLAMA_CTX_SIZE=262144\nLLAMA_PARALLEL=4\n") {
		t.Fatalf("unexpected env stdin content: %q", runner.stdins[1])
	}
	if !strings.Contains(strings.Join(runner.calls[2], " "), "sudo -n systemctl restart -- llama-worker.service") {
		t.Fatalf("unexpected restart command: %v", runner.calls[2])
	}

	// 5. GetRuntimeStatus computes total ctx from live per-slot n_ctx * slots_total.
	st := ctrl.GetRuntimeStatus(node, &model.ProbeSnapshot{DetectedCtx: 131072, SlotsTotal: 2})
	if st.CurrentPerSlotCtx != 131072 || st.CurrentSlots != 2 || st.CurrentTotalCtx != 262144 {
		t.Fatalf("unexpected runtime status: %+v", st)
	}
}

func TestRuntimeControlOMLXLaunchdNonDestructive(t *testing.T) {
	stateDir := t.TempDir()
	settingsPath := filepath.Join(stateDir, "settings.json")
	modelSettingsPath := filepath.Join(stateDir, "model_settings.json")

	origSettings := `{
  "version": "1.0",
  "server": {"port": 18765, "api_key": "secret-keep"},
  "scheduler": {"max_concurrent_requests": 8, "decode_fairness": true}
}`
	origModels := `{
  "version": 4,
  "models": {
    "Existing-Model": {
      "max_context_window": 131072,
      "temperature": 1.0,
      "dflash_enabled": true
    }
  }
}`
	if err := os.WriteFile(settingsPath, []byte(origSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(modelSettingsPath, []byte(origModels), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &mockStdinRunner{}
	ctrl := NewController(true, runner)
	ctrl.getUIDFn = func() int { return 501 }

	node := model.Node{
		ID:       "mac-01",
		Hostname: "studio-local",
		RuntimeControl: &model.RuntimeControl{
			Enabled:  true,
			Driver:   "omlx_launchd",
			Unit:     "ai.fleet.sample-omlx",
			StateDir: stateDir,
			MinCtx:   8192,
			MaxCtx:   262144,
			MinSlots: 1,
			MaxSlots: 16,
		},
	}

	// Dry-run must not modify files or invoke launchctl.
	_, err := ctrl.ApplyRuntimeConfig(context.Background(), node, "studio-local", &model.ProbeSnapshot{ActiveModel: "New-Active-Model"}, RuntimeTuneRequest{
		CtxSize: 65536,
		Slots:   4,
		DryRun:  true,
	})
	if err != nil {
		t.Fatalf("dry-run error: %v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("dry-run must not execute launchctl")
	}

	// Apply with a DIFFERENT active model creates its entry without clobbering existing model or server settings.
	res, err := ctrl.ApplyRuntimeConfig(context.Background(), node, "studio-local", &model.ProbeSnapshot{ActiveModel: "New-Active-Model"}, RuntimeTuneRequest{
		CtxSize: 65536,
		Slots:   4,
	})
	if err != nil {
		t.Fatalf("apply error: %v", err)
	}
	if res.AppliedTotalCtx != 65536 || res.AppliedSlots != 4 {
		t.Fatalf("unexpected apply result: %+v", res)
	}
	if len(runner.calls) != 1 || strings.Join(runner.calls[0], " ") != "launchctl kickstart -k gui/501/ai.fleet.sample-omlx" {
		t.Fatalf("unexpected launchctl call: %v", runner.calls)
	}

	// Check settings.json permissions & preserved keys.
	info, err := os.Stat(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on settings.json, got %o", info.Mode().Perm())
	}
	var sMap map[string]any
	b, _ := os.ReadFile(settingsPath)
	if err := json.Unmarshal(b, &sMap); err != nil {
		t.Fatal(err)
	}
	sched := sMap["scheduler"].(map[string]any)
	if int(sched["max_concurrent_requests"].(float64)) != 4 || sched["decode_fairness"] != true {
		t.Fatalf("unexpected scheduler map: %+v", sched)
	}
	if sMap["server"].(map[string]any)["api_key"] != "secret-keep" {
		t.Fatalf("expected server.api_key preserved")
	}

	// Check model_settings.json preserved existing model AND updated active model.
	var mMap map[string]any
	bm, _ := os.ReadFile(modelSettingsPath)
	if err := json.Unmarshal(bm, &mMap); err != nil {
		t.Fatal(err)
	}
	models := mMap["models"].(map[string]any)
	if int(models["Existing-Model"].(map[string]any)["max_context_window"].(float64)) != 131072 {
		t.Fatalf("existing model entry was clobbered: %+v", models)
	}
	if int(models["New-Active-Model"].(map[string]any)["max_context_window"].(float64)) != 65536 {
		t.Fatalf("new active model entry missing/wrong: %+v", models)
	}

	// Verify one-time backup files exist.
	if _, err := os.Stat(settingsPath + ".bak.pre-llmmesh"); err != nil {
		t.Fatalf("expected settings backup file: %v", err)
	}
	if _, err := os.Stat(modelSettingsPath + ".bak.pre-llmmesh"); err != nil {
		t.Fatalf("expected model_settings backup file: %v", err)
	}
}
