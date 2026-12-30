package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

func sampleNode(id, host, addr string, port int) model.Node {
	return model.Node{
		ID:       id,
		Name:     "Node " + id,
		Hostname: host,
		Address:  addr,
		Port:     port,
		Backend:  model.BackendAuto,
		Enabled:  true,
	}
}

func TestStoreAtomicPersistenceAndNoSnapshotsOnDisk(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	if _, err := st.CreateNode(sampleNode("mac-01", "mac-studio", "192.0.2.10", 8080)); err != nil {
		t.Fatalf("CreateNode failed: %v", err)
	}
	if _, err := st.CreateRole(model.Role{
		ID:      "coder",
		Name:    "Primary Coder",
		NodeID:  "mac-01",
		ModelID: "qwen2.5-coder-32b",
		Enabled: true,
	}); err != nil {
		t.Fatalf("CreateRole failed: %v", err)
	}

	// Store live probe snapshot in RAM; must NEVER hit state.json.
	st.SetSnapshot(model.ProbeSnapshot{
		NodeID:          "mac-01",
		Online:          true,
		Status:          "online",
		DetectedBackend: model.BackendOMLX,
		LatencyMs:       12,
		ActiveModel:     "secret-ram-only-telemetry-marker",
		CheckedAt:       time.Now().UTC(),
	})

	// Trigger another disk write to prove snapshots are still excluded from state.json.
	n, err := st.GetNode("mac-01")
	if err != nil {
		t.Fatalf("GetNode failed: %v", err)
	}
	n.Notes = "updated-note"
	if _, err := st.UpdateNode(n); err != nil {
		t.Fatalf("UpdateNode failed: %v", err)
	}

	// Verify no leftover temp files exist.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".state-") {
			t.Fatalf("leftover temp file found: %s", e.Name())
		}
	}

	// Verify raw state.json contains zero probe snapshot content.
	raw, err := os.ReadFile(filepath.Join(dir, StateFilename))
	if err != nil {
		t.Fatalf("ReadFile state.json failed: %v", err)
	}
	rawStr := string(raw)
	for _, forbidden := range []string{"secret-ram-only-telemetry-marker", "probe_snapshots", "latency_ms", "detected_backend"} {
		if strings.Contains(rawStr, forbidden) {
			t.Fatalf("state.json must not contain live probe data %q, got:\n%s", forbidden, rawStr)
		}
	}

	// Re-open from disk and confirm static config survived while RAM snapshots start empty.
	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	if len(reopened.ListNodes()) != 1 || len(reopened.ListRoles()) != 1 {
		t.Fatalf("unexpected reloaded counts: nodes=%d roles=%d", len(reopened.ListNodes()), len(reopened.ListRoles()))
	}
	if _, ok := reopened.GetSnapshot("mac-01"); ok {
		t.Fatalf("expected RAM snapshots to be empty after reload")
	}
}

func TestStoreReferentialIntegrity(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	// Role pointing to missing node must fail.
	_, err = st.CreateRole(model.Role{
		ID:      "orphan-role",
		NodeID:  "nonexistent-node",
		Enabled: true,
	})
	if !errors.Is(err, ErrInvalidReference) {
		t.Fatalf("expected ErrInvalidReference, got %v", err)
	}

	if _, err := st.CreateNode(sampleNode("gpu-01", "gpu-host-1", "192.0.2.20", 8000)); err != nil {
		t.Fatalf("CreateNode gpu-01 failed: %v", err)
	}
	if _, err := st.CreateNode(sampleNode("gpu-02", "gpu-host-2", "192.0.2.21", 8000)); err != nil {
		t.Fatalf("CreateNode gpu-02 failed: %v", err)
	}

	// Fallback pointing to missing node must fail.
	_, err = st.CreateRole(model.Role{
		ID:              "reasoner",
		NodeID:          "gpu-01",
		FallbackNodeIDs: []string{"missing-fallback"},
		Enabled:         true,
	})
	if !errors.Is(err, ErrInvalidReference) {
		t.Fatalf("expected ErrInvalidReference for missing fallback, got %v", err)
	}

	// Valid role with fallback succeeds.
	if _, err := st.CreateRole(model.Role{
		ID:              "reasoner",
		NodeID:          "gpu-01",
		FallbackNodeIDs: []string{"gpu-02"},
		Enabled:         true,
	}); err != nil {
		t.Fatalf("CreateRole valid failed: %v", err)
	}

	// Deleting primary or fallback referenced node must fail with ErrNodeReferenced.
	if err := st.DeleteNode("gpu-01"); !errors.Is(err, ErrNodeReferenced) {
		t.Fatalf("expected ErrNodeReferenced for primary node, got %v", err)
	}
	if err := st.DeleteNode("gpu-02"); !errors.Is(err, ErrNodeReferenced) {
		t.Fatalf("expected ErrNodeReferenced for fallback node, got %v", err)
	}

	// After removing the role, both nodes can be deleted cleanly.
	if err := st.DeleteRole("reasoner"); err != nil {
		t.Fatalf("DeleteRole failed: %v", err)
	}
	if err := st.DeleteNode("gpu-02"); err != nil {
		t.Fatalf("DeleteNode gpu-02 failed: %v", err)
	}
	if err := st.DeleteNode("gpu-01"); err != nil {
		t.Fatalf("DeleteNode gpu-01 failed: %v", err)
	}
}

func TestStoreImportSeedAtomicAndReplace(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	seed := model.SeedFile{
		Version: 1,
		Nodes: []model.Node{
			sampleNode("n1", "host-1", "192.0.2.11", 8080),
			sampleNode("n2", "host-2", "192.0.2.12", 8000),
		},
		Roles: []model.Role{
			{ID: "r1", NodeID: "n1", FallbackNodeIDs: []string{"n2"}, Enabled: true},
		},
	}

	nc, rc, err := st.ImportSeed(seed, false)
	if err != nil {
		t.Fatalf("ImportSeed failed: %v", err)
	}
	if nc != 2 || rc != 1 {
		t.Fatalf("unexpected import counts: %d, %d", nc, rc)
	}

	// Invalid seed must fail atomically without modifying existing state.
	badSeed := model.SeedFile{
		Nodes: []model.Node{sampleNode("n3", "host-3", "192.0.2.13", 11434)},
		Roles: []model.Role{{ID: "bad", NodeID: "does-not-exist", Enabled: true}},
	}
	if _, _, err := st.ImportSeed(badSeed, true); !errors.Is(err, ErrInvalidReference) {
		t.Fatalf("expected ErrInvalidReference, got %v", err)
	}
	if len(st.ListNodes()) != 2 {
		t.Fatalf("expected original nodes preserved after failed replace, got %d", len(st.ListNodes()))
	}
}

func TestStoreConcurrentAccessRace(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if _, err := st.CreateNode(sampleNode("base", "base-host", "192.0.2.1", 8080)); err != nil {
		t.Fatalf("CreateNode failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			id := fmt.Sprintf("node-%d", worker)
			for j := 0; j < 10; j++ {
				_, _ = st.UpsertNode(sampleNode(id, fmt.Sprintf("host-%d", worker), "192.0.2.50", 8000+worker))
				st.SetSnapshot(model.ProbeSnapshot{
					NodeID:    id,
					Online:    true,
					Status:    "online",
					LatencyMs: int64(j),
					CheckedAt: time.Now().UTC(),
				})
				_, _, _ = st.StateSnapshot()
			}
		}(i)
	}
	wg.Wait()

	if got := len(st.ListNodes()); got != 9 {
		t.Fatalf("expected 9 nodes after concurrent upserts, got %d", got)
	}
}

func TestResolveDataDirPriority(t *testing.T) {
	t.Setenv("LLMMESH_DATA_DIR", "/tmp/llmmesh-env-custom")
	t.Setenv("XDG_DATA_HOME", "/tmp/xdg-custom")

	got, err := ResolveDataDir("/tmp/explicit-dir")
	if err != nil || got != "/tmp/explicit-dir" {
		t.Fatalf("explicit override mismatch: %q, %v", got, err)
	}
	got, err = ResolveDataDir("")
	if err != nil || got != "/tmp/llmmesh-env-custom" {
		t.Fatalf("LLMMESH_DATA_DIR mismatch: %q, %v", got, err)
	}
	t.Setenv("LLMMESH_DATA_DIR", "")
	got, err = ResolveDataDir("")
	if err != nil || got != filepath.Join("/tmp/xdg-custom", "llmmesh") {
		t.Fatalf("XDG_DATA_HOME mismatch: %q, %v", got, err)
	}
}
