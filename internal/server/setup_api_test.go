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
		PiDir:               filepath.Join(tmp, "pi"),
		OpenCodeConfigPath:  filepath.Join(tmp, "opencode", "opencode.json"),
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

	// 3. Nonce stays valid at +119s, expires at >120s
	expNonce, _ := srv.IssueLocalBootstrapNonce()
	cur = cur.Add(119 * time.Second)
	reqOK := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", strings.NewReader(`{"nonce":"`+expNonce+`"}`))
	reqOK.RemoteAddr = "127.0.0.1:55555"
	recOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("nonce at +119s expected 200, got %d: %s", recOK.Code, recOK.Body.String())
	}

	expNonce2, _ := srv.IssueLocalBootstrapNonce()
	cur = cur.Add(121 * time.Second)
	req3 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", strings.NewReader(`{"nonce":"`+expNonce2+`"}`))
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

	// 1. State starts uninitialized; verify authenticated flag + default_port
	unauthReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/setup/state", nil)
	resp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth setup state: %v", err)
	}
	var unauthState map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&unauthState)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || unauthState["authenticated"] != false {
		t.Fatalf("expected unauthenticated setup state, got %d %+v", resp.StatusCode, unauthState)
	}

	badTokReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/setup/state", nil)
	badTokReq.Header.Set("Authorization", "Bearer wrong-token")
	resp, err = http.DefaultClient.Do(badTokReq)
	if err != nil {
		t.Fatalf("bad token setup state: %v", err)
	}
	var badTokState map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&badTokState)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || badTokState["authenticated"] != false {
		t.Fatalf("expected wrong token setup state authenticated=false, got %d %+v", resp.StatusCode, badTokState)
	}

	resp = doJSON(http.MethodGet, "/api/v1/setup/state", nil)
	var stBody map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&stBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || stBody["initialized"] != false || stBody["mode"] != "unconfigured" || stBody["authenticated"] != true {
		t.Fatalf("unexpected initial setup state: %d %+v", resp.StatusCode, stBody)
	}
	defPort, _ := stBody["default_port"].(float64)
	if defPort <= 0 {
		t.Fatalf("expected positive default_port, got %+v", stBody["default_port"])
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

	// 5b. connect/pi writes strictly to piDir + pi-extension.json and clients status updates independently
	resp = doJSON(http.MethodPost, "/api/v1/setup/connect/pi", map[string]any{"transport": "tailscale"})
	var piBody setup.ConnectPiResult
	_ = json.NewDecoder(resp.Body).Decode(&piBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || piBody.InstalledPath == "" {
		t.Fatalf("unexpected connect/pi result: %d %+v", resp.StatusCode, piBody)
	}
	if _, err := os.Stat(setup.PiExtensionConfigPath(cfgDir)); err != nil {
		t.Fatalf("missing pi-extension.json: %v", err)
	}
	resp = doJSON(http.MethodGet, "/api/v1/setup/clients", nil)
	var clients setup.ClientsStatus
	_ = json.NewDecoder(resp.Body).Decode(&clients)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !clients.OMP.Connected || !clients.Pi.Connected || clients.OpenCode.Connected {
		t.Fatalf("unexpected clients status: %d %+v", resp.StatusCode, clients)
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

func TestSetupCheckPortAndConflict(t *testing.T) {
	srv, _, _, _, _, _ := newTestSetupServer(t, true)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	srv.SetLocalListenAddr(strings.TrimPrefix(ts.URL, "http://"))
	tok := srv.APIToken()

	// Occupy an ephemeral loopback port
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blocker: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(blocker.Addr().String())
	busyPort, _ := strconv.Atoi(portStr)

	postJSON := func(path string, body any) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	code, res := postJSON("/api/v1/setup/check-port", map[string]any{"bind_ip": "127.0.0.1", "port": busyPort})
	if code != http.StatusOK || res["available"] != false {
		t.Fatalf("expected occupied port available=false, got %d %+v", code, res)
	}

	// init-primary against occupied port returns 409 Conflict and stays uninitialized
	code, res = postJSON("/api/v1/setup/init-primary", map[string]any{"bind_ip": "127.0.0.1", "port": busyPort})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on busy port, got %d %+v", code, res)
	}
	if srv.IsInitialized() {
		t.Fatalf("expected server to remain uninitialized after 409 Conflict")
	}

	// Release port -> check-port returns available=true
	_ = blocker.Close()
	code, res = postJSON("/api/v1/setup/check-port", map[string]any{"bind_ip": "127.0.0.1", "port": busyPort})
	if code != http.StatusOK || res["available"] != true {
		t.Fatalf("expected released port available=true, got %d %+v", code, res)
	}
}

func TestAuthSessionZeroManualTokenGuards(t *testing.T) {
	srvLocal, _, _, _, _, _ := newTestSetupServer(t, true)
	srvLocal.SetAPIToken("tok-session-test")

	callSession := func(srv *Server, remoteAddr, host, origin, sfs, uiHdr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/v1/auth/session", nil)
		req.RemoteAddr = remoteAddr
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if sfs != "" {
			req.Header.Set("Sec-Fetch-Site", sfs)
		}
		if uiHdr != "" {
			req.Header.Set("X-LLMMesh-UI", uiHdr)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Missing X-LLMMesh-UI header -> 403
	if rec := callSession(srvLocal, "127.0.0.1:40000", "127.0.0.1:8480", "http://127.0.0.1:8480", "same-origin", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("missing X-LLMMesh-UI expected 403, got %d", rec.Code)
	}

	// 2. Cross-site Sec-Fetch-Site -> 403
	if rec := callSession(srvLocal, "127.0.0.1:40000", "127.0.0.1:8480", "http://127.0.0.1:8480", "cross-site", "1"); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site expected 403, got %d", rec.Code)
	}

	// 3. Mismatched Origin -> 403
	if rec := callSession(srvLocal, "127.0.0.1:40000", "127.0.0.1:8480", "https://evil.example", "same-origin", "1"); rec.Code != http.StatusForbidden {
		t.Fatalf("origin mismatch expected 403, got %d", rec.Code)
	}

	// 4. Valid loopback -> 200 with Cache-Control: no-store and scope=local
	rec := callSession(srvLocal, "127.0.0.1:40000", "127.0.0.1:8480", "http://127.0.0.1:8480", "same-origin", "1")
	if rec.Code != http.StatusOK {
		t.Fatalf("valid loopback expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["token"] != "tok-session-test" || out["scope"] != "local" {
		t.Fatalf("unexpected loopback session payload: %+v", out)
	}

	// 5. Tailscale peer denied when TrustTailscaleUI == false
	if rec := callSession(srvLocal, "100.64.0.42:50000", "100.64.0.10:8480", "http://100.64.0.10:8480", "same-origin", "1"); rec.Code != http.StatusForbidden {
		t.Fatalf("tailscale peer without TrustTailscaleUI expected 403, got %d", rec.Code)
	}

	// 6. Tailscale peer allowed when TrustTailscaleUI == true
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srvTS := New(st, nil, nil, Config{
		Hostname:         "ts-host",
		APIToken:         "tok-ts-test",
		TrustTailscaleUI: true,
	})
	recTS := callSession(srvTS, "100.64.0.42:50000", "100.64.0.10:8480", "http://100.64.0.10:8480", "same-origin", "1")
	if recTS.Code != http.StatusOK {
		t.Fatalf("trusted tailscale peer expected 200, got %d: %s", recTS.Code, recTS.Body.String())
	}
	var outTS map[string]any
	_ = json.Unmarshal(recTS.Body.Bytes(), &outTS)
	if outTS["token"] != "tok-ts-test" || outTS["scope"] != "tailscale" {
		t.Fatalf("unexpected tailscale session payload: %+v", outTS)
	}

	// 7. Public IP ALWAYS denied even when TrustTailscaleUI == true
	if recPub := callSession(srvTS, "203.0.113.10:50000", "100.64.0.10:8480", "http://100.64.0.10:8480", "same-origin", "1"); recPub.Code != http.StatusForbidden {
		t.Fatalf("public IP expected 403, got %d", recPub.Code)
	}
}
