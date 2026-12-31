package main

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
