package main

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/setup"
)

func TestTrayIconIsValidPNG(t *testing.T) {
	img, err := png.Decode(bytes.NewReader(trayIconPNG))
	if err != nil {
		t.Fatalf("trayIconPNG failed png.Decode: %v", err)
	}
	b := img.Bounds()
	if b.Dx() != 22 || b.Dy() != 22 {
		t.Fatalf("expected 22x22 icon, got %dx%d", b.Dx(), b.Dy())
	}
}

func TestDesktopAppLifecycleAndBootstrap(t *testing.T) {
	tmp := t.TempDir()
	app, err := NewDesktopApp(AppOptions{
		Version:       "v0.3.0-test",
		LocalListen:   "127.0.0.1:0",
		DataDir:       filepath.Join(tmp, "data"),
		ConfigDir:     filepath.Join(tmp, "cfg"),
		OMPDir:        filepath.Join(tmp, "omp"),
		AutostartDir:  filepath.Join(tmp, "autostart"),
		ProbeInterval: 10 * time.Second,
		Hostname:      "desktop-test",
	})
	if err != nil {
		t.Fatalf("NewDesktopApp: %v", err)
	}
	if err := app.Start(); err != nil {
		t.Fatalf("app.Start: %v", err)
	}
	defer app.Shutdown()

	if got := app.StatusSummary(); got != "llmmesh · Setup Required" {
		t.Fatalf("expected unconfigured status summary, got %q", got)
	}

	bootURL, err := app.DashboardBootstrapURL()
	if err != nil {
		t.Fatalf("DashboardBootstrapURL: %v", err)
	}
	parsed, err := url.Parse(bootURL)
	if err != nil || !strings.HasPrefix(parsed.Fragment, "bootstrap=") {
		t.Fatalf("unexpected bootstrap URL: %s", bootURL)
	}
	nonce := strings.TrimPrefix(parsed.Fragment, "bootstrap=")
	baseURL := "http://" + app.LocalAddr()

	// Exchange nonce -> 200
	resp, err := http.Post(baseURL+"/api/v1/auth/bootstrap", "application/json", strings.NewReader(`{"nonce":"`+nonce+`"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap exchange failed: %v %v", resp, err)
	}
	var bootRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&bootRes)
	_ = resp.Body.Close()
	tok, _ := bootRes["token"].(string)
	if tok == "" {
		t.Fatalf("expected non-empty token from bootstrap")
	}

	// Second exchange -> 401
	resp2, err := http.Post(baseURL+"/api/v1/auth/bootstrap", "application/json", strings.NewReader(`{"nonce":"`+nonce+`"}`))
	if err != nil || resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on reused nonce, got %v %v", resp2, err)
	}
	_ = resp2.Body.Close()

	// Autostart toggle strictly inside temp dir
	if app.AutostartEnabled() {
		t.Fatalf("expected autostart initially disabled")
	}
	if err := app.SetAutostart(true); err != nil {
		t.Fatalf("SetAutostart(true): %v", err)
	}
	if !app.AutostartEnabled() {
		t.Fatalf("expected autostart enabled")
	}
	if err := app.SetAutostart(false); err != nil {
		t.Fatalf("SetAutostart(false): %v", err)
	}
	if app.AutostartEnabled() {
		t.Fatalf("expected autostart disabled")
	}
}

func TestDesktopDynamicClusterListenerAndPortConflict(t *testing.T) {
	tmp := t.TempDir()
	app, err := NewDesktopApp(AppOptions{
		Version:       "v0.3.0-test",
		LocalListen:   "127.0.0.1:0",
		DataDir:       filepath.Join(tmp, "data"),
		ConfigDir:     filepath.Join(tmp, "cfg"),
		OMPDir:        filepath.Join(tmp, "omp"),
		AutostartDir:  filepath.Join(tmp, "autostart"),
		ProbeInterval: 10 * time.Second,
		Hostname:      "desktop-test",
	})
	if err != nil {
		t.Fatalf("NewDesktopApp: %v", err)
	}
	if err := app.Start(); err != nil {
		t.Fatalf("app.Start: %v", err)
	}
	defer app.Shutdown()

	baseURL := "http://" + app.LocalAddr()
	bootURL, _ := app.DashboardBootstrapURL()
	parsed, _ := url.Parse(bootURL)
	nonce := strings.TrimPrefix(parsed.Fragment, "bootstrap=")
	resp, err := http.Post(baseURL+"/api/v1/auth/bootstrap", "application/json", strings.NewReader(`{"nonce":"`+nonce+`"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap failed: %v %v", resp, err)
	}
	var bootRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&bootRes)
	_ = resp.Body.Close()
	tok, _ := bootRes["token"].(string)

	// Hold an occupied port
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blocker: %v", err)
	}
	_, busyPortStr, _ := net.SplitHostPort(blocker.Addr().String())
	busyPort, _ := strconv.Atoi(busyPortStr)

	postJSON := func(path string, body any) int {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		_ = r.Body.Close()
		return r.StatusCode
	}

	if code := postJSON("/api/v1/setup/init-primary", map[string]any{"bind_ip": "127.0.0.1", "port": busyPort}); code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on busy port, got %d", code)
	}
	if app.srv.IsInitialized() || app.ClusterAddr() != "" {
		t.Fatalf("expected uninitialized app with no cluster listener after 409")
	}

	_ = blocker.Close()
	wantClusterAddr := net.JoinHostPort("127.0.0.1", busyPortStr)
	if code := postJSON("/api/v1/setup/init-primary", map[string]any{"bind_ip": "127.0.0.1", "port": busyPort}); code != http.StatusOK {
		t.Fatalf("expected 200 OK on free port, got %d", code)
	}
	if app.ClusterAddr() != wantClusterAddr {
		t.Fatalf("expected ClusterAddr=%s, got %s", wantClusterAddr, app.ClusterAddr())
	}

	stResp, err := http.Get("http://" + wantClusterAddr + "/api/v1/status")
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("live cluster listener status failed: %v %v", stResp, err)
	}
	_ = stResp.Body.Close()
}

func TestDesktopDynamicFollowerJoinAndPortConflict(t *testing.T) {
	const primaryTok = "primary-secret-token"
	mockState := model.StateFile{
		Version: model.StateVersion,
		Nodes: []model.Node{{
			ID:       "p-node-1",
			Name:     "Primary Node 1",
			Hostname: "primary-host",
			Scheme:   "http",
			Address:  "127.0.0.1",
			Port:     19991,
			APIPath:  "/v1",
			Backend:  model.BackendVLLM,
			AuthMode: "none",
			Enabled:  true,
		}},
	}
	mockPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+primaryTok {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "v0.3.0-test", "nodes_total": 1, "nodes_online": 1})
		case "/api/v1/state":
			_ = json.NewEncoder(w).Encode(mockState)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockPrimary.Close()
	inv, err := setup.EncodeInvite(mockPrimary.URL, primaryTok)
	if err != nil {
		t.Fatalf("EncodeInvite: %v", err)
	}

	tmp := t.TempDir()
	app, err := NewDesktopApp(AppOptions{
		Version:       "v0.3.0-test",
		LocalListen:   "127.0.0.1:0",
		DataDir:       filepath.Join(tmp, "data"),
		ConfigDir:     filepath.Join(tmp, "cfg"),
		OMPDir:        filepath.Join(tmp, "omp"),
		AutostartDir:  filepath.Join(tmp, "autostart"),
		ProbeInterval: 10 * time.Second,
		Hostname:      "follower-desktop",
	})
	if err != nil {
		t.Fatalf("NewDesktopApp: %v", err)
	}
	if err := app.Start(); err != nil {
		t.Fatalf("app.Start: %v", err)
	}
	defer app.Shutdown()

	baseURL := "http://" + app.LocalAddr()
	bootURL, _ := app.DashboardBootstrapURL()
	parsed, _ := url.Parse(bootURL)
	nonce := strings.TrimPrefix(parsed.Fragment, "bootstrap=")
	resp, err := http.Post(baseURL+"/api/v1/auth/bootstrap", "application/json", strings.NewReader(`{"nonce":"`+nonce+`"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap failed: %v %v", resp, err)
	}
	var bootRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&bootRes)
	_ = resp.Body.Close()
	tok, _ := bootRes["token"].(string)

	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blocker: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(blocker.Addr().String())
	port, _ := strconv.Atoi(portStr)

	postJoin := func(p int) int {
		b, _ := json.Marshal(map[string]any{
			"invite":  inv,
			"mode":    "follower",
			"bind_ip": "127.0.0.1",
			"port":    p,
		})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/setup/join", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST join: %v", err)
		}
		_ = r.Body.Close()
		return r.StatusCode
	}

	if code := postJoin(port); code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on busy follower port, got %d", code)
	}
	_ = blocker.Close()

	if code := postJoin(port); code != http.StatusOK {
		t.Fatalf("expected 200 OK on free follower port, got %d", code)
	}
	wantAddr := net.JoinHostPort("127.0.0.1", portStr)
	if !app.srv.IsReadOnly() || app.ClusterAddr() != wantAddr {
		t.Fatalf("expected read-only follower on %s, got readOnly=%v addr=%s", wantAddr, app.srv.IsReadOnly(), app.ClusterAddr())
	}

	stResp, err := http.Get("http://" + wantAddr + "/api/v1/status")
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("follower status failed: %v %v", stResp, err)
	}
	var st map[string]any
	_ = json.NewDecoder(stResp.Body).Decode(&st)
	_ = stResp.Body.Close()
	if st["read_only"] != true || st["nodes_total"] != float64(1) {
		t.Fatalf("unexpected follower status payload: %+v", st)
	}
}

func TestDesktopCredentialsEnvInheritance(t *testing.T) {
	restoreEnv := func(key string) {
		orig, had := os.LookupEnv(key)
		_ = os.Unsetenv(key)
		t.Cleanup(func() {
			if had {
				_ = os.Setenv(key, orig)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}
	for _, k := range []string{
		"LLMMESH_ENABLE_MODE_CONTROL",
		"LLMMESH_ALLOW_SECRET_EXPORT",
		"TEST_CUSTOM_WORKER_KEY",
		"LLMMESH_API_TOKEN",
		"TEST_EXISTING_PARENT_VAR",
	} {
		restoreEnv(k)
	}
	// Pre-set parent env var must NOT be overwritten by ApplyEnvDefaults.
	if err := os.Setenv("TEST_EXISTING_PARENT_VAR", "parent-wins"); err != nil {
		t.Fatalf("setenv: %v", err)
	}

	const workerSecret = "sk-custom-worker-test"
	const adminTok = "test-desktop-admin-token"
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+workerSecret {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "protected-model", "owned_by": "omlx", "max_model_len": 65536}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockLLM.Close()
	_, portStr, _ := net.SplitHostPort(mockLLM.Listener.Addr().String())
	llmPort, _ := strconv.Atoi(portStr)

	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	cfgDir := filepath.Join(tmp, "cfg")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfg: %v", err)
	}

	credPath := setup.CredentialsPath(cfgDir)
	if err := setup.WriteEnvFileAtomic(credPath, []string{
		"LLMMESH_API_TOKEN",
		"LLMMESH_PRIMARY_URL",
		"LLMMESH_ENABLE_MODE_CONTROL",
		"LLMMESH_ALLOW_SECRET_EXPORT",
		"TEST_CUSTOM_WORKER_KEY",
		"TEST_EXISTING_PARENT_VAR",
	}, map[string]string{
		"LLMMESH_API_TOKEN":           adminTok,
		"LLMMESH_PRIMARY_URL":         "http://127.0.0.1:18480",
		"LLMMESH_ENABLE_MODE_CONTROL": "true",
		"LLMMESH_ALLOW_SECRET_EXPORT": "true",
		"TEST_CUSTOM_WORKER_KEY":      workerSecret,
		"TEST_EXISTING_PARENT_VAR":    "file-should-lose",
	}); err != nil {
		t.Fatalf("write credentials.env: %v", err)
	}

	stateBytes, err := json.Marshal(model.StateFile{
		Version: model.StateVersion,
		Nodes: []model.Node{{
			ID:        "node-auth-env",
			Name:      "Auth Env Worker",
			Hostname:  "env-test-host",
			Scheme:    "http",
			Address:   "127.0.0.1",
			Port:      llmPort,
			APIPath:   "/v1",
			Backend:   model.BackendOMLX,
			AuthMode:  "bearer",
			APIKeyEnv: "TEST_CUSTOM_WORKER_KEY",
			Enabled:   true,
		}},
	})
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "state.json"), stateBytes, 0o600); err != nil {
		t.Fatalf("write state.json: %v", err)
	}

	app, err := NewDesktopApp(AppOptions{
		Version:       "v0.3.1-test",
		LocalListen:   "127.0.0.1:0",
		DataDir:       dataDir,
		ConfigDir:     cfgDir,
		OMPDir:        filepath.Join(tmp, "omp"),
		AutostartDir:  filepath.Join(tmp, "autostart"),
		ProbeInterval: 10 * time.Second,
		Hostname:      "env-test-host",
	})
	if err != nil {
		t.Fatalf("NewDesktopApp: %v", err)
	}
	if err := app.Start(); err != nil {
		t.Fatalf("app.Start: %v", err)
	}
	defer app.Shutdown()

	if got := os.Getenv("TEST_EXISTING_PARENT_VAR"); got != "parent-wins" {
		t.Fatalf("expected parent env var preserved as parent-wins, got %q", got)
	}

	app.ProbeNow()
	baseURL := "http://" + app.LocalAddr()

	// 1. Verify mode_control_enabled=true and bearer worker probed ONLINE.
	stResp, err := http.Get(baseURL + "/api/v1/status")
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("status request failed: %v %v", stResp, err)
	}
	var st map[string]any
	_ = json.NewDecoder(stResp.Body).Decode(&st)
	_ = stResp.Body.Close()
	if st["mode_control_enabled"] != true || st["nodes_total"] != float64(1) || st["nodes_online"] != float64(1) {
		t.Fatalf("expected mode_control_enabled=true and 1/1 online, got %+v", st)
	}

	// 2. Verify LLMMESH_ALLOW_SECRET_EXPORT=true + inherited TEST_CUSTOM_WORKER_KEY in export/json?include_secrets=1.
	expReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/export/json?include_secrets=1", nil)
	expReq.Header.Set("Authorization", "Bearer "+adminTok)
	expResp, err := http.DefaultClient.Do(expReq)
	if err != nil || expResp.StatusCode != http.StatusOK {
		t.Fatalf("export/json?include_secrets=1 failed: %v %v", expResp, err)
	}
	var expBuf bytes.Buffer
	_, _ = expBuf.ReadFrom(expResp.Body)
	_ = expResp.Body.Close()
	if !strings.Contains(expBuf.String(), workerSecret) {
		t.Fatalf("expected exported JSON to contain inherited worker secret, got: %s", expBuf.String())
	}

	// 3. Verify init-primary updates credentials.env WITHOUT clobbering extra keys.
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	_, freePortStr, _ := net.SplitHostPort(blocker.Addr().String())
	freePort, _ := strconv.Atoi(freePortStr)
	_ = blocker.Close()

	initBody, _ := json.Marshal(map[string]any{"bind_ip": "127.0.0.1", "port": freePort})
	initReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/setup/init-primary", bytes.NewReader(initBody))
	initReq.Header.Set("Authorization", "Bearer "+adminTok)
	initReq.Header.Set("Content-Type", "application/json")
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil || initResp.StatusCode != http.StatusOK {
		t.Fatalf("init-primary failed: %v %v", initResp, err)
	}
	_ = initResp.Body.Close()

	afterEnv, err := setup.ReadEnvFile(credPath)
	if err != nil {
		t.Fatalf("ReadEnvFile after init-primary: %v", err)
	}
	if afterEnv["LLMMESH_ENABLE_MODE_CONTROL"] != "true" || afterEnv["TEST_CUSTOM_WORKER_KEY"] != workerSecret {
		t.Fatalf("init-primary clobbered extra credentials.env keys: %+v", afterEnv)
	}
	if info, err := os.Stat(credPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on credentials.env, got %v %v", info, err)
	}
}

func TestDesktopAppTrustTailscaleUIFromCredentialsEnv(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	_ = os.MkdirAll(cfgDir, 0o700)
	_ = os.MkdirAll(dataDir, 0o700)
	credPath := setup.CredentialsPath(cfgDir)
	if err := setup.WriteEnvFileAtomic(credPath, []string{"LLMMESH_API_TOKEN", "LLMMESH_TRUST_TAILSCALE_UI"}, map[string]string{
		"LLMMESH_API_TOKEN":          "ts-env-tok-123",
		"LLMMESH_TRUST_TAILSCALE_UI": "true",
	}); err != nil {
		t.Fatalf("WriteEnvFileAtomic: %v", err)
	}
	t.Setenv("LLMMESH_TRUST_TAILSCALE_UI", "")

	app, err := NewDesktopApp(AppOptions{
		Version:     "v0.6.1-test",
		LocalListen: "127.0.0.1:0",
		DataDir:     dataDir,
		ConfigDir:   cfgDir,
	})
	if err != nil {
		t.Fatalf("NewDesktopApp: %v", err)
	}
	if err := app.Start(); err != nil {
		t.Fatalf("app.Start: %v", err)
	}
	defer app.Shutdown()

	req := httptest.NewRequest(http.MethodPost, "http://100.64.0.10:8480/api/v1/auth/session", nil)
	req.RemoteAddr = "100.64.0.42:50000"
	req.Host = "100.64.0.10:8480"
	req.Header.Set("Origin", "http://100.64.0.10:8480")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-LLMMesh-UI", "1")
	rec := httptest.NewRecorder()
	app.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for trusted tailscale auto-session, got %d: %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["token"] != "ts-env-tok-123" || out["scope"] != "tailscale" {
		t.Fatalf("unexpected auto-session payload: %+v", out)
	}
}

func TestDesktopTwoInstancePairingAndOpenCode(t *testing.T) {
	const workerKey = "sk-desktop-pair-worker"
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+workerKey {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "glimmer-test", "owned_by": "llamacpp", "max_model_len": 131072}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockLLM.Close()
	_, llmPortStr, _ := net.SplitHostPort(mockLLM.Listener.Addr().String())
	llmPort, _ := strconv.Atoi(llmPortStr)

	tmp := t.TempDir()
	pData := filepath.Join(tmp, "p-data")
	pCfg := filepath.Join(tmp, "p-cfg")
	_ = os.MkdirAll(pData, 0o700)
	_ = os.MkdirAll(pCfg, 0o700)

	_ = setup.WriteEnvFileAtomic(setup.CredentialsPath(pCfg), []string{
		"LLMMESH_API_TOKEN", "TEST_DESKTOP_PAIR_WK",
	}, map[string]string{
		"LLMMESH_API_TOKEN":    "primary-desktop-tok",
		"TEST_DESKTOP_PAIR_WK": workerKey,
	})
	sfBytes, _ := json.Marshal(model.StateFile{
		Version: model.StateVersion,
		Nodes: []model.Node{{
			ID:        "node-max",
			Name:      "Glimmer",
			Hostname:  "primary-host",
			Scheme:    "http",
			Address:   "127.0.0.1",
			Port:      llmPort,
			APIPath:   "/v1",
			Backend:   model.BackendLlamaCpp,
			AuthMode:  "bearer",
			APIKeyEnv: "TEST_DESKTOP_PAIR_WK",
			Enabled:   true,
		}},
		Roles: []model.Role{{
			ID:      "role-vision",
			Name:    "Glimmer Vision",
			NodeID:  "node-max",
			ModelID: "glimmer-test",
			Enabled: true,
		}},
	})
	_ = os.WriteFile(filepath.Join(pData, "state.json"), sfBytes, 0o600)

	primary, err := NewDesktopApp(AppOptions{
		Version:       "v0.4.0-test",
		LocalListen:   "127.0.0.1:0",
		DataDir:       pData,
		ConfigDir:     pCfg,
		OMPDir:        filepath.Join(tmp, "p-omp"),
		AutostartDir:  filepath.Join(tmp, "p-auto"),
		ProbeInterval: 10 * time.Second,
		Hostname:      "primary-host",
	})
	if err != nil {
		t.Fatalf("NewDesktopApp primary: %v", err)
	}
	if err := primary.Start(); err != nil {
		t.Fatalf("primary.Start: %v", err)
	}
	defer primary.Shutdown()
	primary.ProbeNow()

	peerCfg := filepath.Join(tmp, "peer-cfg")
	peerOC := filepath.Join(tmp, "peer-opencode", "opencode.json")
	peerOMP := filepath.Join(tmp, "peer-omp")
	peerPi := filepath.Join(tmp, "peer-pi")
	peer, err := NewDesktopApp(AppOptions{
		Version:            "v0.5.0-test",
		LocalListen:        "127.0.0.1:0",
		DataDir:            filepath.Join(tmp, "peer-data"),
		ConfigDir:          peerCfg,
		OMPDir:             peerOMP,
		PiDir:              peerPi,
		OpenCodeConfigPath: peerOC,
		AutostartDir:       filepath.Join(tmp, "peer-auto"),
		ProbeInterval:      10 * time.Second,
		Hostname:           "peer-host",
	})
	if err != nil {
		t.Fatalf("NewDesktopApp peer: %v", err)
	}
	if err := peer.Start(); err != nil {
		t.Fatalf("peer.Start: %v", err)
	}
	defer peer.Shutdown()

	pBase := "http://" + primary.LocalAddr()
	cBase := "http://" + peer.LocalAddr()

	// Bootstrap Peer local session token
	peerBoot, _ := peer.DashboardBootstrapURL()
	pu, _ := url.Parse(peerBoot)
	nonce := strings.TrimPrefix(pu.Fragment, "bootstrap=")
	bResp, _ := http.Post(cBase+"/api/v1/auth/bootstrap", "application/json", strings.NewReader(`{"nonce":"`+nonce+`"}`))
	var bOut map[string]any
	_ = json.NewDecoder(bResp.Body).Decode(&bOut)
	_ = bResp.Body.Close()
	peerTok, _ := bOut["token"].(string)

	postAuth := func(base, path, tok string, body any) (int, map[string]any) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s%s: %v", base, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 1. Primary starts pairing with share_worker_keys: true
	code, started := postAuth(pBase, "/api/v1/pair/start", "primary-desktop-tok", map[string]any{
		"share_worker_keys": true,
		"primary_url":       pBase,
	})
	if code != http.StatusOK {
		t.Fatalf("pair/start failed: %d %+v", code, started)
	}

	// 2. Peer submits PIN via local setup API
	code, reqOut := postAuth(cBase, "/api/v1/setup/pair-request", peerTok, map[string]any{
		"primary_url":    pBase,
		"pin":            started["pin"],
		"requested_mode": "client",
	})
	if code != http.StatusAccepted {
		t.Fatalf("setup/pair-request failed: %d %+v", code, reqOut)
	}

	// 3. Primary approves request
	code, appOut := postAuth(pBase, "/api/v1/pair/approve", "primary-desktop-tok", map[string]any{
		"request_id": reqOut["request_id"],
	})
	if code != http.StatusOK {
		t.Fatalf("pair/approve failed: %d %+v", code, appOut)
	}

	// 4. Peer completes pairing -> receives api_token + worker_keys in 0600 credentials.env
	code, compOut := postAuth(cBase, "/api/v1/setup/pair-complete", peerTok, map[string]any{
		"primary_url":  pBase,
		"request_id":   reqOut["request_id"],
		"claim_secret": reqOut["claim_secret"],
		"mode":         "client",
	})
	if code != http.StatusOK || compOut["synced_worker_keys"] != float64(1) {
		t.Fatalf("pair-complete failed: %d %+v", code, compOut)
	}
	credMap, err := setup.ReadEnvFile(setup.CredentialsPath(peerCfg))
	if err != nil || credMap["TEST_DESKTOP_PAIR_WK"] != workerKey || credMap["LLMMESH_API_TOKEN"] != "primary-desktop-tok" {
		t.Fatalf("peer credentials.env missing synced keys: err=%v map=%+v", err, credMap)
	}
	info, err := os.Stat(setup.CredentialsPath(peerCfg))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on peer credentials.env, got %v %v", info, err)
	}

	// 5. Peer connects OpenCode via Setup API -> 0600 opencode.json with llmmesh-role-vision
	code, ocRes := postAuth(cBase, "/api/v1/setup/connect/opencode", "primary-desktop-tok", map[string]any{
		"transport":       "auto",
		"include_secrets": true,
	})
	if code != http.StatusOK || ocRes["has_secrets"] != true {
		t.Fatalf("connect/opencode failed: %d %+v", code, ocRes)
	}
	ocInfo, err := os.Stat(peerOC)
	if err != nil || ocInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on opencode.json, got %v %v", ocInfo, err)
	}
	ocRaw, _ := os.ReadFile(peerOC)
	if !strings.Contains(string(ocRaw), "llmmesh-role-vision") || !strings.Contains(string(ocRaw), workerKey) {
		t.Fatalf("unexpected peer opencode.json: %s", string(ocRaw))
	}

	// 6. Peer connects Pi -> isolated to peerPi + pi-extension.json (peerOMP stays empty)
	code, piRes := postAuth(cBase, "/api/v1/setup/connect/pi", "primary-desktop-tok", map[string]any{
		"transport":       "auto",
		"include_secrets": true,
	})
	if code != http.StatusOK || piRes["installed_path"] == "" {
		t.Fatalf("connect/pi failed: %d %+v", code, piRes)
	}
	if _, err := os.Stat(filepath.Join(peerOMP, "extensions", "llmmesh", "index.ts")); !os.IsNotExist(err) {
		t.Fatalf("connect/pi leaked into peerOMP")
	}
	if _, err := os.Stat(filepath.Join(peerPi, "extensions", "llmmesh", "index.ts")); err != nil {
		t.Fatalf("connect/pi missing index.ts in peerPi: %v", err)
	}
}
