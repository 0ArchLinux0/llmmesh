package main

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
