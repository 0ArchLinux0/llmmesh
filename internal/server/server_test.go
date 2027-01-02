package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/actions"
	"github.com/0ArchLinux0/llmmesh/internal/exporter"
	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/prober"
	"github.com/0ArchLinux0/llmmesh/internal/store"
	"github.com/0ArchLinux0/llmmesh/internal/web"
)

type fakeRunner struct {
	calls [][]string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	cmd := append([]string{name}, args...)
	f.calls = append(f.calls, cmd)
	return "ok", nil
}

func TestServerBearerAuthAndCRUDReferentialIntegrity(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	const secret = "test-control-plane-token-12345"
	srv := New(st, prober.New(prober.Options{LocalHostname: "ctrl-host"}), actions.NewController(false, nil), Config{
		Version:  "0.1.0-test",
		Hostname: "ctrl-host",
		APIToken: secret,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Embedded UI and /healthz should be accessible without auth.
	resp, err := http.Get(ts.URL + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / expected 200, got %v %v", resp, err)
	}
	_ = resp.Body.Close()

	resp, err = http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz expected 200, got %v %v", resp, err)
	}
	_ = resp.Body.Close()

	// POST without Bearer token must return 401.
	nodeBody := `{"id":"mac-01","name":"Mac Studio","hostname":"studio-mac","address":"192.0.2.10","port":8080,"enabled":true}`
	resp, err = http.Post(ts.URL+"/api/v1/nodes", "application/json", strings.NewReader(nodeBody))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d %v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// POST with wrong Bearer token must return 401.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes", strings.NewReader(nodeBody))
	req.Header.Set("Authorization", "Bearer wrong-token")
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d %v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// Helper for authorized requests.
	doAuth := func(method, path, body string) *http.Response {
		t.Helper()
		r, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set("Content-Type", "application/json")
		out, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatalf("Do %s %s: %v", method, path, err)
		}
		return out
	}

	// Create node with valid Bearer token -> 201.
	resp = doAuth(http.MethodPost, "/api/v1/nodes", nodeBody)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating node, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// Create role referencing nonexistent node -> 400.
	resp = doAuth(http.MethodPost, "/api/v1/roles", `{"id":"bad-role","node_id":"missing","enabled":true}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid node reference, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// Create valid role -> 201.
	resp = doAuth(http.MethodPost, "/api/v1/roles", `{"id":"coder","name":"Coder","node_id":"mac-01","model_id":"qwen-coder","enabled":true}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating role, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// Deleting referenced node -> 409 Conflict.
	resp = doAuth(http.MethodDelete, "/api/v1/nodes/mac-01", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 deleting referenced node, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// Host-aware export endpoints: caller=studio-mac via ?host= alias -> 0-hop loopback!
	resp, err = http.Get(ts.URL + "/api/v1/export/json?host=studio-mac")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("export/json failed: %v", err)
	}
	var manifest exporter.JSONSDKManifest
	if err := json.NewDecoder(resp.Body).Decode(&manifest); err != nil {
		t.Fatalf("decode export/json: %v", err)
	}
	_ = resp.Body.Close()
	if got := manifest.Roles["coder"].BaseURL; got != "http://127.0.0.1:8080/v1" {
		t.Fatalf("expected 0-hop loopback URL, got %s", got)
	}

	// Verify explicit HTTP server timeout configuration.
	httpSrv := srv.NewHTTPServer("127.0.0.1:0")
	if httpSrv.ReadHeaderTimeout != 5*time.Second || httpSrv.WriteTimeout != 30*time.Second || httpSrv.IdleTimeout != 60*time.Second {
		t.Fatalf("unexpected HTTP server timeouts: readHeader=%v write=%v idle=%v",
			httpSrv.ReadHeaderTimeout, httpSrv.WriteTimeout, httpSrv.IdleTimeout)
	}

	// Host-aware OMP YAML export: remote caller -> 1-hop LAN!
	resp, err = http.Get(ts.URL + "/api/v1/export/omp?hostname=other-laptop")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("export/omp failed: %v", err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(buf.String(), "baseUrl: http://192.0.2.10:8080/v1") {
		t.Fatalf("expected 1-hop LAN baseUrl in OMP YAML, got:\n%s", buf.String())
	}
}

func TestServerOptInModeControlAllowlistAndSecurity(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	node := model.Node{
		ID:       "gpu-01",
		Hostname: "gpu-box",
		Address:  "192.0.2.20",
		Port:     8000,
		Enabled:  true,
		ModeControl: &model.ModeControl{
			Enabled:      true,
			SSHUser:      "llmops",
			SSHPort:      22,
			UseSudo:      true,
			AllowedUnits: []string{"vllm-coding.service", "vllm-vision.service"},
			Modes: map[string]model.ModeProfile{
				"coding": {
					StopUnits:  []string{"vllm-vision.service"},
					StartUnits: []string{"vllm-coding.service"},
				},
			},
		},
	}
	if _, err := st.CreateNode(node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	// 1. When globally disabled -> 403 Forbidden.
	disabledSrv := New(st, nil, actions.NewController(false, nil), Config{Hostname: "ctrl"})
	tsDisabled := httptest.NewServer(disabledSrv.Handler())
	defer tsDisabled.Close()

	resp, err := http.Post(tsDisabled.URL+"/api/v1/nodes/gpu-01/mode", "application/json", strings.NewReader(`{"mode":"coding"}`))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when mode control globally disabled, got %d %v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// 2. When globally enabled -> dry-run and live execution run exact allowlisted SSH argv.
	runner := &fakeRunner{}
	enabledSrv := New(st, nil, actions.NewController(true, runner), Config{Hostname: "ctrl"})
	tsEnabled := httptest.NewServer(enabledSrv.Handler())
	defer tsEnabled.Close()

	// Dry-run must not invoke runner.
	resp, err = http.Post(tsEnabled.URL+"/api/v1/nodes/gpu-01/mode", "application/json", strings.NewReader(`{"mode":"coding","dry_run":true}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on dry-run, got %d %v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()
	if len(runner.calls) != 0 {
		t.Fatalf("dry-run should not execute commands, got %v", runner.calls)
	}

	// Real mode switch executes stop then start with BatchMode=yes, StrictHostKeyChecking=yes, `--`, sudo -n systemctl.
	resp, err = http.Post(tsEnabled.URL+"/api/v1/nodes/gpu-01/mode", "application/json", strings.NewReader(`{"mode":"coding","dry_run":false}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on mode switch, got %d %v", resp.StatusCode, err)
	}
	var modeRes actions.ModeResult
	if err := json.NewDecoder(resp.Body).Decode(&modeRes); err != nil {
		t.Fatalf("decode mode result: %v", err)
	}
	_ = resp.Body.Close()

	if len(runner.calls) != 2 {
		t.Fatalf("expected 2 ssh calls (stop + start), got %d: %v", len(runner.calls), runner.calls)
	}
	stopCmd := strings.Join(runner.calls[0], " ")
	startCmd := strings.Join(runner.calls[1], " ")
	if !strings.Contains(stopCmd, "sudo -n systemctl stop -- vllm-vision.service") {
		t.Fatalf("unexpected stop command: %s", stopCmd)
	}
	if !strings.Contains(startCmd, "sudo -n systemctl start -- vllm-coding.service") {
		t.Fatalf("unexpected start command: %s", startCmd)
	}

	// 3. Reject shell injection in systemd unit names at validation time.
	badMC := &model.ModeControl{
		Enabled:      true,
		AllowedUnits: []string{"vllm.service; rm -rf /"},
	}
	if err := model.ValidateModeControl("gpu-01", badMC); err == nil {
		t.Fatalf("expected validation error for shell injection in allowed_units")
	}
}

func TestServerBackgroundProberLoopStopsCleanly(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	srv := New(st, prober.New(prober.Options{Timeout: 200 * time.Millisecond}), nil, Config{
		Hostname:      "ctrl",
		ProbeInterval: 50 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	srv.StartProberLoop(ctx)
	time.Sleep(80 * time.Millisecond)
	cancel()
	srv.WaitProberLoop()
}

func TestServerStateExportAuthAndETag304(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if _, err := st.CreateNode(model.Node{
		ID:       "node-1",
		Hostname: "host-1",
		Address:  "192.0.2.10",
		Port:     8080,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	const tok = "ha-state-secret-token"
	srv := New(st, nil, nil, Config{Hostname: "primary", APIToken: tok})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// GET /api/v1/state MUST enforce Bearer auth even when RequireAuthRead is false.
	resp, err := http.Get(ts.URL + "/api/v1/state")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated GET /api/v1/state, got %d %v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// Authorized GET returns 200 with strong quoted SHA-256 ETag.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/state", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authorized GET /api/v1/state, got %d %v", resp.StatusCode, err)
	}
	etag := resp.Header.Get("ETag")
	if !strings.HasPrefix(etag, `"`) || !strings.HasSuffix(etag, `"`) || len(etag) < 16 {
		t.Fatalf("expected strong quoted ETag, got %q", etag)
	}
	var sf model.StateFile
	if err := json.NewDecoder(resp.Body).Decode(&sf); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	_ = resp.Body.Close()
	if len(sf.Nodes) != 1 || sf.Nodes[0].ID != "node-1" {
		t.Fatalf("unexpected exported state nodes: %+v", sf.Nodes)
	}

	// Conditional GET with matching If-None-Match returns 304 Not Modified and empty body.
	req304, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/state", nil)
	req304.Header.Set("Authorization", "Bearer "+tok)
	req304.Header.Set("If-None-Match", etag)
	resp, err = http.DefaultClient.Do(req304)
	if err != nil || resp.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified on matching ETag, got %d %v", resp.StatusCode, err)
	}
	var body bytes.Buffer
	_, _ = body.ReadFrom(resp.Body)
	_ = resp.Body.Close()
	if body.Len() != 0 {
		t.Fatalf("expected empty body on 304, got %d bytes", body.Len())
	}
}

func TestServerReadOnlyRejectsMutationsWith405(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if _, err := st.CreateNode(model.Node{
		ID:       "n1",
		Hostname: "h1",
		Address:  "192.0.2.10",
		Port:     8080,
		Enabled:  false,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	srv := New(st, nil, nil, Config{
		Hostname: "follower",
		ReadOnly: true,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	mutations := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/nodes", `{"id":"n2","hostname":"h2","address":"192.0.2.11","port":8080}`},
		{http.MethodPut, "/api/v1/nodes/n1", `{"id":"n1","hostname":"h1","address":"192.0.2.10","port":8081}`},
		{http.MethodDelete, "/api/v1/nodes/n1", ""},
		{http.MethodPost, "/api/v1/roles", `{"id":"r1","node_id":"n1"}`},
		{http.MethodPut, "/api/v1/roles/r1", `{"id":"r1","node_id":"n1"}`},
		{http.MethodDelete, "/api/v1/roles/r1", ""},
		{http.MethodPost, "/api/v1/import", `version: 1`},
		{http.MethodPost, "/api/v1/import-seed", `version: 1`},
	}

	for _, tc := range mutations {
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, strings.NewReader(tc.body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", tc.method, tc.path, err)
		}
		var errBody map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s expected 405, got %d (%v)", tc.method, tc.path, resp.StatusCode, errBody)
		}
		if errBody["error"] != "server is in read-only follower mode" {
			t.Fatalf("unexpected 405 error body: %v", errBody)
		}
	}

	// Read routes and POST /api/v1/probe MUST stay enabled in read-only mode.
	for _, path := range []string{"/api/v1/status", "/api/v1/export/json", "/api/v1/export/omp", "/api/v1/state"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s in read-only expected 200, got %v %v", path, resp, err)
		}
		_ = resp.Body.Close()
	}
	resp, err := http.Post(ts.URL+"/api/v1/probe", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/probe in read-only expected 200, got %v %v", resp, err)
	}
	_ = resp.Body.Close()
}

func TestFollowerMirrorSurvivesPrimaryShutdownAndProbesIndependently(t *testing.T) {
	// Live mock LLM worker node
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "ha-model-70b", "owned_by": "vllm", "max_model_len": 65536}},
			})
			return
		}
		if r.URL.Path == "/version" {
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.8.0"})
			return
		}
		http.NotFound(w, r)
	}))
	defer worker.Close()

	wHost, wPortStr, _ := net.SplitHostPort(worker.Listener.Addr().String())
	wPort, _ := strconv.Atoi(wPortStr)

	// 1. Start Primary with 1 node + 1 role
	primaryStore, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("primary store.Open: %v", err)
	}
	if _, err := primaryStore.CreateNode(model.Node{
		ID:       "worker-1",
		Hostname: "worker-host-1",
		Address:  wHost,
		Port:     wPort,
		Backend:  model.BackendVLLM,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("primary CreateNode: %v", err)
	}
	if _, err := primaryStore.CreateRole(model.Role{
		ID:      "core",
		Name:    "Core",
		NodeID:  "worker-1",
		ModelID: "ha-model-70b",
		Enabled: true,
	}); err != nil {
		t.Fatalf("primary CreateRole: %v", err)
	}

	const token = "cluster-ha-token"
	primarySrv := New(primaryStore, nil, nil, Config{Hostname: "primary-host", APIToken: token})
	primaryTS := httptest.NewServer(primarySrv.Handler())

	// 2. Start Follower pointing at Primary (--follow forces ReadOnly)
	followerDir := t.TempDir()
	followerStore, err := store.Open(followerDir)
	if err != nil {
		t.Fatalf("follower store.Open: %v", err)
	}
	followerSrv := New(followerStore, prober.New(prober.Options{LocalHostname: "follower-host"}), nil, Config{
		Hostname:       "follower-host",
		FollowPrimary:  primaryTS.URL,
		FollowInterval: 50 * time.Millisecond,
		FollowToken:    token,
	})
	followerTS := httptest.NewServer(followerSrv.Handler())
	defer followerTS.Close()

	// First sync fetches 200 OK, mirrors state.json, and probes worker-1.
	if err := followerSrv.SyncFromPrimaryOnce(context.Background()); err != nil {
		t.Fatalf("first SyncFromPrimaryOnce failed: %v", err)
	}
	stat1, err := os.Stat(followerStore.StatePath())
	if err != nil {
		t.Fatalf("follower state.json missing after sync: %v", err)
	}
	if len(followerStore.ListNodes()) != 1 || len(followerStore.ListRoles()) != 1 {
		t.Fatalf("follower did not mirror primary state")
	}

	// Second sync gets 304 Not Modified and must NOT rewrite state.json on disk.
	time.Sleep(15 * time.Millisecond)
	if err := followerSrv.SyncFromPrimaryOnce(context.Background()); err != nil {
		t.Fatalf("second SyncFromPrimaryOnce (304) failed: %v", err)
	}
	stat2, err := os.Stat(followerStore.StatePath())
	if err != nil {
		t.Fatalf("stat after 304: %v", err)
	}
	if !stat1.ModTime().Equal(stat2.ModTime()) {
		t.Fatalf("expected 304 Not Modified not to touch state.json")
	}

	// 3. Shut down Primary completely!
	primaryTS.Close()

	// Sync now records follow_last_error without crashing or losing mirrored state.
	if err := followerSrv.SyncFromPrimaryOnce(context.Background()); err == nil {
		t.Fatalf("expected error after primary shutdown")
	}

	// Check Follower /api/v1/status reports read_only=true, last sync, and last error.
	resp, err := http.Get(followerTS.URL + "/api/v1/status")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("follower status failed: %v", err)
	}
	var stResp StatusResponse
	_ = json.NewDecoder(resp.Body).Decode(&stResp)
	_ = resp.Body.Close()
	if !stResp.ReadOnly || stResp.FollowLastSync == nil || stResp.FollowLastError == "" {
		t.Fatalf("unexpected follower status after primary outage: %+v", stResp)
	}

	// Follower continues independent live probing and serves healthy JSON SDK export.
	resp, err = http.Post(followerTS.URL+"/api/v1/probe", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("follower probe failed after primary shutdown: %v", err)
	}
	_ = resp.Body.Close()

	resp, err = http.Get(followerTS.URL + "/api/v1/export/json?host=client-laptop")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("follower export/json failed after primary shutdown: %v", err)
	}
	var manifest exporter.JSONSDKManifest
	_ = json.NewDecoder(resp.Body).Decode(&manifest)
	_ = resp.Body.Close()
	if !manifest.Roles["core"].Online || manifest.Roles["core"].Model != "ha-model-70b" {
		t.Fatalf("follower should continue serving live worker telemetry after primary outage: %+v", manifest.Roles["core"])
	}
}

func TestSingleflightProbeCoalescing(t *testing.T) {
	var hits atomic.Int32
	slowWorker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			hits.Add(1)
			time.Sleep(120 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "coalesced-model", "owned_by": "openai"}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer slowWorker.Close()

	host, portStr, _ := net.SplitHostPort(slowWorker.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if _, err := st.CreateNode(model.Node{
		ID:       "slow-1",
		Hostname: "slow-host",
		Address:  host,
		Port:     port,
		Backend:  model.BackendOpenAI,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	srv := New(st, prober.New(prober.Options{LocalHostname: "ctrl"}), nil, Config{Hostname: "ctrl"})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	const concurrent = 10
	var wg sync.WaitGroup
	errs := make(chan error, concurrent)
	for i := 0; i < concurrent; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Post(ts.URL+"/api/v1/probe", "application/json", nil)
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs <- http.ErrHandlerTimeout
				return
			}
			var snaps []model.ProbeSnapshot
			if err := json.NewDecoder(resp.Body).Decode(&snaps); err != nil {
				errs <- err
				return
			}
			if len(snaps) != 1 || !snaps[0].Online {
				errs <- http.ErrNotSupported
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent probe error: %v", err)
	}

	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced worker probe burst for %d concurrent requests, got %d", concurrent, got)
	}
}

func TestAllowSecretExportGuard(t *testing.T) {
	const (
		apiTok    = "ctrl-plane-secret-token"
		workerKey = "sk-worker-live-secret-999"
	)
	t.Setenv("TEST_WORKER_API_KEY", workerKey)

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if _, err := st.CreateNode(model.Node{
		ID:        "auth-node",
		Hostname:  "auth-host",
		Address:   "192.0.2.50",
		Port:      8000,
		AuthMode:  "bearer",
		APIKeyEnv: "TEST_WORKER_API_KEY",
		Enabled:   true,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, err := st.CreateRole(model.Role{
		ID:      "secure-role",
		NodeID:  "auth-node",
		ModelID: "secure-model",
		Enabled: true,
	}); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}

	// 1. Default (AllowSecretExport=false): regular export never contains secret; ?include_secrets=1 -> 403.
	srvDisabled := New(st, nil, nil, Config{Hostname: "ctrl", APIToken: apiTok, AllowSecretExport: false})
	tsDisabled := httptest.NewServer(srvDisabled.Handler())
	defer tsDisabled.Close()

	resp, err := http.Get(tsDisabled.URL + "/api/v1/export/json")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("default export/json expected 200, got %v %v", resp, err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	_ = resp.Body.Close()
	if strings.Contains(buf.String(), workerKey) {
		t.Fatalf("default export/json must NEVER expose worker secret")
	}

	req, _ := http.NewRequest(http.MethodGet, tsDisabled.URL+"/api/v1/export/json?include_secrets=1", nil)
	req.Header.Set("Authorization", "Bearer "+apiTok)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when allow-secret-export is disabled, got %v %v", resp, err)
	}
	_ = resp.Body.Close()

	// 2. Enabled without APIToken -> 403 Forbidden.
	srvNoTok := New(st, nil, nil, Config{Hostname: "ctrl", AllowSecretExport: true})
	tsNoTok := httptest.NewServer(srvNoTok.Handler())
	defer tsNoTok.Close()
	resp, err = http.Get(tsNoTok.URL + "/api/v1/export/json?include_secrets=1")
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when allow-secret-export enabled without API token, got %v %v", resp, err)
	}
	_ = resp.Body.Close()

	// 3. Enabled with APIToken: unauthenticated -> 401; wrong token -> 401; valid token -> 200 with api_key & no-store.
	srvEnabled := New(st, nil, nil, Config{Hostname: "ctrl", APIToken: apiTok, AllowSecretExport: true})
	tsEnabled := httptest.NewServer(srvEnabled.Handler())
	defer tsEnabled.Close()

	resp, err = http.Get(tsEnabled.URL + "/api/v1/export/json?include_secrets=1")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated include_secrets=1, got %v %v", resp, err)
	}
	_ = resp.Body.Close()

	reqBad, _ := http.NewRequest(http.MethodGet, tsEnabled.URL+"/api/v1/export/json?include_secrets=1", nil)
	reqBad.Header.Set("Authorization", "Bearer wrong")
	resp, err = http.DefaultClient.Do(reqBad)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 wrong token include_secrets=1, got %v %v", resp, err)
	}
	_ = resp.Body.Close()

	reqOK, _ := http.NewRequest(http.MethodGet, tsEnabled.URL+"/api/v1/export/json?include_secrets=1", nil)
	reqOK.Header.Set("Authorization", "Bearer "+apiTok)
	resp, err = http.DefaultClient.Do(reqOK)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 authorized include_secrets=1, got %v %v", resp, err)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	var manifest exporter.JSONSDKManifest
	if err := json.NewDecoder(resp.Body).Decode(&manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	_ = resp.Body.Close()
	if manifest.Roles["secure-role"].APIKey != workerKey {
		t.Fatalf("expected resolved role api_key %q, got %q", workerKey, manifest.Roles["secure-role"].APIKey)
	}
	if manifest.Nodes["auth-node"].APIKey != workerKey {
		t.Fatalf("expected resolved node api_key %q, got %q", workerKey, manifest.Nodes["auth-node"].APIKey)
	}
}

func TestEmbeddedUIOfflineAndBadges(t *testing.T) {
	html := string(web.IndexHTML)
	for _, must := range []string{"1-HOP TAILSCALE", "1-HOP LAN", "Copy Direct", "Connect &amp; Join", "llmmesh doctor", "fmtVersion(s.version)"} {
		if !strings.Contains(html, must) {
			t.Fatalf("embedded UI missing %q", must)
		}
	}
	if strings.Contains(html, "`v${s.version}") {
		t.Fatalf("embedded UI still contains double-v template `v${s.version}`")
	}
	for _, forbidden := range []string{"https://", "http://cdn", "googleapis.com", "unpkg.com", "jsdelivr.net"} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("embedded UI must remain 100%% offline, found %q", forbidden)
		}
	}
}

func TestServerResourcesAndRuntimeEndpoints(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	node := model.Node{
		ID:               "gpu-01",
		Hostname:         "linux-box",
		TailscaleAddress: "100.64.0.10",
		Address:          "192.0.2.20",
		Port:             8003,
		Enabled:          true,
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
	if _, err := st.CreateNode(node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	st.SetSnapshot(model.ProbeSnapshot{
		NodeID:          "gpu-01",
		Online:          true,
		Status:          "online",
		DetectedBackend: model.BackendLlamaCpp,
		DetectedCtx:     131072,
		SlotsTotal:      2,
	})

	const secret = "tok-v06-test"
	runner := &fakeRunner{}
	// Primary server with auth & mode control enabled.
	srv := New(st, nil, actions.NewController(true, runner), Config{
		Hostname: "ctrl-host",
		APIToken: secret,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// POST /resources requires Bearer token when auth enabled.
	resp, err := http.Post(ts.URL+"/api/v1/nodes/gpu-01/resources", "application/json", strings.NewReader(`{}`))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated POST /resources, got %v %v", resp, err)
	}
	_ = resp.Body.Close()

	// GET /runtime returns computed total ctx (131072 * 2 = 262144).
	resp, err = http.Get(ts.URL + "/api/v1/nodes/gpu-01/runtime")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /runtime failed: %v %v", resp, err)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on GET /runtime, got %q", cc)
	}
	var rtStatus actions.RuntimeStatus
	if err := json.NewDecoder(resp.Body).Decode(&rtStatus); err != nil {
		t.Fatalf("decode runtime status: %v", err)
	}
	_ = resp.Body.Close()
	if !rtStatus.Enabled || !rtStatus.ServerEnabled || rtStatus.CurrentTotalCtx != 262144 || rtStatus.CurrentPerSlotCtx != 131072 || rtStatus.CurrentSlots != 2 {
		t.Fatalf("unexpected runtime status: %+v", rtStatus)
	}

	// POST /runtime dry_run=true returns 200 without invoking runner.
	reqDry, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/gpu-01/runtime", strings.NewReader(`{"ctx_size":65536,"slots":2,"ctx_mode":"per_slot","dry_run":true}`))
	reqDry.Header.Set("Authorization", "Bearer "+secret)
	reqDry.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(reqDry)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /runtime dry_run expected 200, got %v %v", resp, err)
	}
	_ = resp.Body.Close()
	if len(runner.calls) != 0 {
		t.Fatalf("dry_run must not invoke runner, got %v", runner.calls)
	}

	// POST /runtime out-of-range returns 400.
	reqBad, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/nodes/gpu-01/runtime", strings.NewReader(`{"ctx_size":262144,"slots":4,"ctx_mode":"per_slot"}`))
	reqBad.Header.Set("Authorization", "Bearer "+secret)
	reqBad.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(reqBad)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for out-of-range runtime config, got %v %v", resp, err)
	}
	_ = resp.Body.Close()

	// POST /runtime when server mode control disabled returns 403.
	disabledSrv := New(st, nil, actions.NewController(false, runner), Config{
		Hostname: "ctrl-host",
		APIToken: secret,
	})
	tsDisabled := httptest.NewServer(disabledSrv.Handler())
	defer tsDisabled.Close()
	reqForb, _ := http.NewRequest(http.MethodPost, tsDisabled.URL+"/api/v1/nodes/gpu-01/runtime", strings.NewReader(`{"ctx_size":65536,"slots":2,"dry_run":true}`))
	reqForb.Header.Set("Authorization", "Bearer "+secret)
	reqForb.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(reqForb)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when mode control disabled, got %v %v", resp, err)
	}
	_ = resp.Body.Close()

	// Read-only follower allows POST /resources but rejects POST /runtime with 405.
	roSrv := New(st, nil, actions.NewController(true, runner), Config{
		Hostname: "ctrl-host",
		APIToken: secret,
		ReadOnly: true,
	})
	tsRO := httptest.NewServer(roSrv.Handler())
	defer tsRO.Close()

	reqResRO, _ := http.NewRequest(http.MethodPost, tsRO.URL+"/api/v1/nodes/gpu-01/resources", strings.NewReader(`{}`))
	reqResRO.Header.Set("Authorization", "Bearer "+secret)
	resp, err = http.DefaultClient.Do(reqResRO)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on follower POST /resources, got %v %v", resp, err)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on POST /resources, got %q", cc)
	}
	_ = resp.Body.Close()

	reqRTRO, _ := http.NewRequest(http.MethodPost, tsRO.URL+"/api/v1/nodes/gpu-01/runtime", strings.NewReader(`{"ctx_size":65536,"slots":2,"dry_run":true}`))
	reqRTRO.Header.Set("Authorization", "Bearer "+secret)
	reqRTRO.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(reqRTRO)
	if err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on follower POST /runtime, got %v %v", resp, err)
	}
	_ = resp.Body.Close()
}
