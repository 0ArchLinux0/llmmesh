package server

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	ompextension "github.com/0ArchLinux0/llmmesh/integrations/omp-extension"
	"github.com/0ArchLinux0/llmmesh/internal/prober"
	"github.com/0ArchLinux0/llmmesh/internal/setup"
	"github.com/0ArchLinux0/llmmesh/internal/store"
)

func newTestSetupServer(t *testing.T, enable bool) (*Server, *store.Store, string, string, string, string) {
	t.Helper()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	cfgDir := filepath.Join(tmp, "cfg")
	ompDir := filepath.Join(tmp, "omp")
	autostartDir := filepath.Join(tmp, "autostart")
	if err := os.MkdirAll(ompDir, 0o700); err != nil {
		t.Fatalf("mkdir ompDir: %v", err)
	}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	initFalse := false
	srv := New(st, prober.New(prober.Options{LocalHostname: "setup-host", Timeout: 1000 * time.Millisecond}), nil, Config{
		Version:             "v0.3.0-test",
		Hostname:            "setup-host",
		EnableLocalSetupAPI: enable,
		Initialized:         &initFalse,
		ConfigDir:           cfgDir,
		OMPDir:              ompDir,
		AutostartDir:        autostartDir,
		DesktopExecutable:   "/opt/llmmesh/llmmesh-desktop",
		LocalListenAddr:     "127.0.0.1:19485",
	})
	return srv, st, dataDir, cfgDir, ompDir, autostartDir
}

func TestBootstrapNonceSingleUseAndExpiry(t *testing.T) {
	srv, _, _, _, _, _ := newTestSetupServer(t, true)

	cur := time.Date(2026, 12, 31, 5, 0, 0, 0, time.UTC)
	srv.nowFn = func() time.Time { return cur }

	// 1. Valid nonce succeeds once with Cache-Control: no-store
	nonce, err := srv.IssueLocalBootstrapNonce()
	if err != nil {
		t.Fatalf("IssueLocalBootstrapNonce: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", strings.NewReader(`{"nonce":"`+nonce+`"}`))
	req.RemoteAddr = "127.0.0.1:55555"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("1st bootstrap expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["token"] != srv.APIToken() || out["setup_api_enabled"] != true {
		t.Fatalf("unexpected bootstrap payload: %+v", out)
	}

	// 2. Reusing same nonce returns 401
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", strings.NewReader(`{"nonce":"`+nonce+`"}`))
	req2.RemoteAddr = "127.0.0.1:55555"
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("2nd bootstrap expected 401, got %d", rec2.Code)
	}

	// 3. Expired nonce (>30s) returns 401
	expNonce, _ := srv.IssueLocalBootstrapNonce()
	cur = cur.Add(31 * time.Second)
	req3 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", strings.NewReader(`{"nonce":"`+expNonce+`"}`))
	req3.RemoteAddr = "127.0.0.1:55555"
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusUnauthorized {
		t.Fatalf("expired bootstrap expected 401, got %d", rec3.Code)
	}
}

func TestLocalSetupAPISecurityGuards(t *testing.T) {
	// 1. Disabled -> 403
	srvOff, _, _, _, _, _ := newTestSetupServer(t, false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/setup/state", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	srvOff.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disabled setup API expected 403, got %d", rec.Code)
	}

	srv, _, _, _, _, _ := newTestSetupServer(t, true)

	// 2. Non-loopback RemoteAddr -> 403
	req = httptest.NewRequest(http.MethodGet, "/api/v1/setup/state", nil)
	req.RemoteAddr = "100.64.0.42:12345"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback expected 403, got %d", rec.Code)
	}

	// 3. Cross-site Sec-Fetch-Site -> 403
	req = httptest.NewRequest(http.MethodPost, "/api/v1/setup/scan", strings.NewReader(`{}`))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Authorization", "Bearer "+srv.APIToken())
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site expected 403, got %d", rec.Code)
	}

	// 4. Non-loopback Origin -> 403
	req = httptest.NewRequest(http.MethodPost, "/api/v1/setup/scan", strings.NewReader(`{}`))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Origin", "https://evil.example.com")
	req.Header.Set("Authorization", "Bearer "+srv.APIToken())
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("evil origin expected 403, got %d", rec.Code)
	}

	// 5. Missing Bearer auth on mutation -> 401
	req = httptest.NewRequest(http.MethodPost, "/api/v1/setup/scan", strings.NewReader(`{}`))
	req.RemoteAddr = "127.0.0.1:12345"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated scan expected 401, got %d", rec.Code)
	}
}

func TestSetupEndpointsEndToEnd(t *testing.T) {
	// Mock 200 vLLM backend
	okLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "setup-vllm-8b", "owned_by": "vllm", "max_model_len": 32768}},
			})
		case "/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.9.2"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer okLLM.Close()
	_, okPortStr, _ := net.SplitHostPort(okLLM.Listener.Addr().String())
	okPort, _ := strconv.Atoi(okPortStr)

	// Mock 401 auth-gated backend
	authLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-mock-401" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "secret-model", "owned_by": "omlx", "max_model_len": 65536}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer authLLM.Close()
	_, authPortStr, _ := net.SplitHostPort(authLLM.Listener.Addr().String())
	authPort, _ := strconv.Atoi(authPortStr)

	srv, st, _, cfgDir, _, autostartDir := newTestSetupServer(t, true)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	srv.cfg.LocalListenAddr = strings.TrimPrefix(ts.URL, "http://")

	tok := srv.APIToken()
	doJSON := func(method, path string, body any) *http.Response {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	// 1. State starts uninitialized
	resp := doJSON(http.MethodGet, "/api/v1/setup/state", nil)
	var stBody map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&stBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || stBody["initialized"] != false || stBody["mode"] != "unconfigured" {
		t.Fatalf("unexpected initial setup state: %d %+v", resp.StatusCode, stBody)
	}

	// 2. Scan detects both mock 200 and mock 401 (auth_required: true)
	resp = doJSON(http.MethodPost, "/api/v1/setup/scan", map[string]any{"extra_ports": []int{okPort, authPort}})
	var scanBody struct {
		Candidates []scanCandidateView `json:"candidates"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&scanBody)
	_ = resp.Body.Close()
	var sawOK, sawAuth bool
	for _, c := range scanBody.Candidates {
		if c.Port == okPort && c.Online && !c.AuthRequired {
			sawOK = true
		}
		if c.Port == authPort && c.AuthRequired && !c.DisableLoopback {
			sawAuth = true
		}
	}
	if !sawOK || !sawAuth {
		t.Fatalf("expected scan to detect both 200 and 401 workers, got %+v", scanBody.Candidates)
	}

	// 3. init-primary persists 0600 credentials.env + both nodes (inline key for 401 worker) and probes 2/2 online
	resp = doJSON(http.MethodPost, "/api/v1/setup/init-primary", map[string]any{
		"bind_ip": "loopback",
		"port":    19485,
		"selected_nodes": []map[string]any{
			{"host": "127.0.0.1", "port": okPort, "backend": "vllm", "node_id": "n-ok", "role_alias": "default", "model_id": "setup-vllm-8b", "detected_ctx": 32768},
			{"host": "127.0.0.1", "port": authPort, "backend": "omlx", "auth_mode": "bearer", "api_key": "sk-mock-401", "node_id": "n-auth", "role_alias": "secure"},
		},
		"install_autostart": false,
	})
	var initBody map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&initBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || initBody["initialized"] != true || initBody["nodes_online"] != float64(2) {
		t.Fatalf("unexpected init-primary result: %d %+v", resp.StatusCode, initBody)
	}
	if len(st.ListNodes()) != 2 {
		t.Fatalf("expected 2 stored nodes, got %d", len(st.ListNodes()))
	}

	// 4. invite returns valid llmmesh_inv1_ token with no-store
	resp = doJSON(http.MethodGet, "/api/v1/setup/invite", nil)
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected no-store on invite")
	}
	var invBody map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&invBody)
	_ = resp.Body.Close()
	if !strings.HasPrefix(invBody["invite"], setup.InvitePrefix) {
		t.Fatalf("unexpected invite: %+v", invBody)
	}

	// 5. connect/omp preserves pre-existing node_api_keys and writes embedded index.ts with 0600 config
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	extCfgPath := setup.OMPExtensionConfigPath(cfgDir)
	preSeed := `{"node_api_keys":{"NODE_KEEP_KEY":"super-secret-keep"},"custom_flag":true}`
	if err := os.WriteFile(extCfgPath, []byte(preSeed), 0o600); err != nil {
		t.Fatalf("pre-seed omp-extension.json: %v", err)
	}
	resp = doJSON(http.MethodPost, "/api/v1/setup/connect/omp", map[string]any{"transport": "tailscale"})
	var ompBody setup.ConnectOMPResult
	_ = json.NewDecoder(resp.Body).Decode(&ompBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(ompBody.InstalledPaths) != 1 {
		t.Fatalf("unexpected connect/omp result: %d %+v", resp.StatusCode, ompBody)
	}
	writtenIdx, _ := os.ReadFile(ompBody.InstalledPaths[0])
	if !bytes.Equal(writtenIdx, ompextension.IndexTS) {
		t.Fatalf("written index.ts does not match embedded source")
	}
	cfgInfo, err := os.Stat(extCfgPath)
	if err != nil || cfgInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on omp-extension.json, got %v %v", cfgInfo, err)
	}
	var merged map[string]any
	rawCfg, _ := os.ReadFile(extCfgPath)
	_ = json.Unmarshal(rawCfg, &merged)
	keys, _ := merged["node_api_keys"].(map[string]any)
	if keys["NODE_KEEP_KEY"] != "super-secret-keep" || merged["custom_flag"] != true {
		t.Fatalf("connect/omp lost custom keys: %s", string(rawCfg))
	}

	// 6. autostart toggle creates and removes file strictly inside autostartDir
	resp = doJSON(http.MethodPost, "/api/v1/setup/autostart", map[string]any{"enabled": true})
	var asOn map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&asOn)
	_ = resp.Body.Close()
	asPath, _ := asOn["path"].(string)
	if !strings.HasPrefix(asPath, autostartDir) {
		t.Fatalf("autostart path escaped override dir: %s", asPath)
	}
	if _, err := os.Stat(asPath); err != nil {
		t.Fatalf("autostart file not created: %v", err)
	}
	resp = doJSON(http.MethodPost, "/api/v1/setup/autostart", map[string]any{"enabled": false})
	_ = resp.Body.Close()
	if _, err := os.Stat(asPath); !os.IsNotExist(err) {
		t.Fatalf("autostart file should have been removed")
	}

	// 7. doctor returns structured JSON
	resp = doJSON(http.MethodGet, "/api/v1/setup/doctor", nil)
	var doc setup.DoctorReport
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(doc.Checks) == 0 {
		t.Fatalf("unexpected doctor report: %d %+v", resp.StatusCode, doc)
	}

	// 8. Join endpoint (worker & follower) against a fresh local setup server
	srvJoin, stJoin, _, _, _, _ := newTestSetupServer(t, true)
	tsJoin := httptest.NewServer(srvJoin.Handler())
	defer tsJoin.Close()
	srvJoin.cfg.LocalListenAddr = strings.TrimPrefix(tsJoin.URL, "http://")

	// Update primary credentials.env to point at live httptest URL for join test
	liveInv, _ := setup.EncodeInvite(ts.URL, tok)
	joinPost := func(payload map[string]any) *http.Response {
		b, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, tsJoin.URL+"/api/v1/setup/join", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+srvJoin.APIToken())
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("join POST failed: %v", err)
		}
		return r
	}

	// Worker join registers okLLM onto Primary ts
	resp = joinPost(map[string]any{
		"invite":      liveInv,
		"mode":        "worker",
		"worker_port": okPort,
		"node_id":     "joined-via-gui",
		"role_alias":  "gui-role",
		"bind_ip":     "loopback",
	})
	if resp.StatusCode != http.StatusOK {
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		t.Fatalf("worker join expected 200, got %d: %s", resp.StatusCode, b.String())
	}
	_ = resp.Body.Close()
	if _, err := st.GetNode("joined-via-gui"); err != nil {
		t.Fatalf("joined worker missing from Primary: %v", err)
	}

	// Follower join mirrors state from Primary ts
	srvFollow, stFollow, _, _, _, _ := newTestSetupServer(t, true)
	tsFollow := httptest.NewServer(srvFollow.Handler())
	defer tsFollow.Close()
	b, _ := json.Marshal(map[string]any{
		"invite":  liveInv,
		"mode":    "follower",
		"bind_ip": "loopback",
		"port":    19489,
	})
	reqF, _ := http.NewRequest(http.MethodPost, tsFollow.URL+"/api/v1/setup/join", bytes.NewReader(b))
	reqF.Header.Set("Authorization", "Bearer "+srvFollow.APIToken())
	reqF.Header.Set("Content-Type", "application/json")
	respF, err := http.DefaultClient.Do(reqF)
	if err != nil || respF.StatusCode != http.StatusOK {
		t.Fatalf("follower join failed: %v %v", respF, err)
	}
	_ = respF.Body.Close()
	defer srvFollow.WaitFollowerLoop()
	if !srvFollow.IsReadOnly() || len(stFollow.ListNodes()) != 3 {
		t.Fatalf("expected read-only follower with 3 mirrored nodes, got readOnly=%v nodes=%d", srvFollow.IsReadOnly(), len(stFollow.ListNodes()))
	}
	_ = stJoin
}
