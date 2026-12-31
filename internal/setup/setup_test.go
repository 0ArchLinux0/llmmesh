package setup

import (
	"bytes"
	"context"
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

	"github.com/0ArchLinux0/llmmesh/internal/store"
)

func TestInviteEncodeDecodeAndPrecedence(t *testing.T) {
	inv, err := EncodeInvite("http://192.0.2.10:8480/", "abcdef123456")
	if err != nil {
		t.Fatalf("EncodeInvite: %v", err)
	}
	if !strings.HasPrefix(inv, InvitePrefix) {
		t.Fatalf("expected prefix %q, got %q", InvitePrefix, inv)
	}
	got, err := DecodeInvite(inv)
	if err != nil {
		t.Fatalf("DecodeInvite: %v", err)
	}
	if got.Primary != "http://192.0.2.10:8480" || got.Token != "abcdef123456" {
		t.Fatalf("unexpected decoded invite: %+v", got)
	}

	// Reject malformed tokens
	for _, bad := range []string{
		"",
		"not-an-invite",
		InvitePrefix,
		InvitePrefix + "!!!invalid-base64!!!",
		InvitePrefix + "e30", // {}
	} {
		if _, err := DecodeInvite(bad); err == nil {
			t.Fatalf("expected DecodeInvite(%q) to fail", bad)
		}
	}

	// Precedence: invite token MUST NOT be overridden by ambient LLMMESH_API_TOKEN
	t.Setenv("LLMMESH_API_TOKEN", "ambient-wrong-token")
	resolved, err := ResolveInvite(inv, "", "", "", "")
	if err != nil {
		t.Fatalf("ResolveInvite positional: %v", err)
	}
	if resolved.Token != "abcdef123456" {
		t.Fatalf("expected invite token, got %q", resolved.Token)
	}

	// --invite-file precedence over env var
	fileInv, _ := EncodeInvite("http://192.0.2.20:8480", "file-token-999")
	invFile := filepath.Join(t.TempDir(), "invite.txt")
	if err := os.WriteFile(invFile, []byte(fileInv+"\n"), 0o600); err != nil {
		t.Fatalf("write invite file: %v", err)
	}
	resolved, err = ResolveInvite("", inv, invFile, "", "")
	if err != nil {
		t.Fatalf("ResolveInvite file: %v", err)
	}
	if resolved.Primary != "http://192.0.2.20:8480" || resolved.Token != "file-token-999" {
		t.Fatalf("unexpected invite file resolution: %+v", resolved)
	}
}

func TestIPClassificationAndBindResolution(t *testing.T) {
	tsCases := []string{"100.64.0.1", "100.100.100.100", "100.127.255.254"}
	for _, ip := range tsCases {
		if !IsTailscaleIP(net.ParseIP(ip)) {
			t.Fatalf("expected %s to be Tailscale CGNAT", ip)
		}
	}
	nonTS := []string{"100.63.255.255", "100.128.0.1", "192.168.1.10", "10.0.0.5", "127.0.0.1"}
	for _, ip := range nonTS {
		if IsTailscaleIP(net.ParseIP(ip)) {
			t.Fatalf("expected %s NOT to be Tailscale CGNAT", ip)
		}
	}
	for _, ip := range []string{"10.0.0.1", "172.16.0.1", "172.31.255.1", "192.168.0.42"} {
		if !IsPrivateLANIP(net.ParseIP(ip)) {
			t.Fatalf("expected %s to be RFC1918 LAN", ip)
		}
	}
	for _, ip := range []string{"172.15.255.255", "172.32.0.1", "100.64.0.1", "127.0.0.1"} {
		if IsPrivateLANIP(net.ParseIP(ip)) {
			t.Fatalf("expected %s NOT to be RFC1918 LAN", ip)
		}
	}

	netBoth := DetectedNetwork{TailscaleIPs: []string{"100.64.0.10"}, LANIPs: []string{"192.168.1.10"}, LoopbackIP: "127.0.0.1"}
	bind, adv, err := ResolveBindAddress("auto", netBoth, false)
	if err != nil || bind != "100.64.0.10" || adv != "100.64.0.10" {
		t.Fatalf("auto should prefer Tailscale: got bind=%s adv=%s err=%v", bind, adv, err)
	}

	netLAN := DetectedNetwork{LANIPs: []string{"192.168.1.10"}, LoopbackIP: "127.0.0.1"}
	bind, adv, err = ResolveBindAddress("auto", netLAN, false)
	if err != nil || bind != "192.168.1.10" || adv != "192.168.1.10" {
		t.Fatalf("auto should fall back to LAN: got bind=%s adv=%s err=%v", bind, adv, err)
	}

	bind, adv, err = ResolveBindAddress("auto", DetectedNetwork{LoopbackIP: "127.0.0.1"}, false)
	if err != nil || bind != "127.0.0.1" || adv != "127.0.0.1" {
		t.Fatalf("auto should fall back to loopback: got bind=%s adv=%s err=%v", bind, adv, err)
	}

	if _, _, err := ResolveBindAddress("0.0.0.0", netBoth, false); err == nil {
		t.Fatalf("expected refusal for 0.0.0.0 without unsafeBindAll")
	}
	bind, adv, err = ResolveBindAddress("0.0.0.0", netBoth, true)
	if err != nil || bind != "0.0.0.0" || adv != "100.64.0.10" {
		t.Fatalf("expected 0.0.0.0 allowed with unsafeBindAll, got bind=%s adv=%s err=%v", bind, adv, err)
	}
}

func TestInitScanCredentialsAndServiceDryRun(t *testing.T) {
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "mock-coder-7b", "owned_by": "vllm", "max_model_len": 32768}},
			})
		case "/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.9.0"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockLLM.Close()

	_, portStr, _ := net.SplitHostPort(mockLLM.Listener.Addr().String())
	llmPort, _ := strconv.Atoi(portStr)

	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")

	var out bytes.Buffer
	if err := RunInit(context.Background(), InitOptions{
		Bind:           "loopback",
		Port:           18480,
		DataDir:        dataDir,
		ConfigDir:      cfgDir,
		Scan:           true,
		ExtraPorts:     portStr,
		InstallService: true,
		DryRun:         true,
		Hostname:       "test-host",
	}, &out, &out); err != nil {
		t.Fatalf("RunInit failed: %v\n%s", err, out.String())
	}

	// Verify credentials.env mode 0600 and 48-hex generated token
	credPath := CredentialsPath(cfgDir)
	info, err := os.Stat(credPath)
	if err != nil {
		t.Fatalf("stat credentials.env: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected credentials.env mode 0600, got %04o", perm)
	}
	envMap, err := ReadEnvFile(credPath)
	if err != nil {
		t.Fatalf("ReadEnvFile: %v", err)
	}
	firstTok := envMap["LLMMESH_API_TOKEN"]
	if len(firstTok) != 48 {
		t.Fatalf("expected 48-hex auto token, got len=%d (%q)", len(firstTok), firstTok)
	}

	// Verify discovered node + default role persisted in state.json
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	nodes := st.ListNodes()
	found := false
	for _, n := range nodes {
		if n.Port == llmPort {
			found = true
			if n.Capabilities.ContextWindow != 32768 {
				t.Fatalf("expected detected context 32768, got %d", n.Capabilities.ContextWindow)
			}
		}
	}
	if !found {
		t.Fatalf("expected mock LLM on port %d to be discovered, got %+v", llmPort, nodes)
	}
	if len(st.ListRoles()) == 0 {
		t.Fatalf("expected default role created for discovered node")
	}

	// Verify dry-run service output rendered exact flags
	if !strings.Contains(out.String(), "[dry-run] service file:") || !strings.Contains(out.String(), "--listen 127.0.0.1:18480") {
		t.Fatalf("expected dry-run service preview in output:\n%s", out.String())
	}

	// Re-run preserves existing token unless --force
	out.Reset()
	if err := RunInit(context.Background(), InitOptions{
		Bind:      "loopback",
		Port:      18480,
		DataDir:   dataDir,
		ConfigDir: cfgDir,
		Scan:      false,
	}, &out, &out); err != nil {
		t.Fatalf("second RunInit failed: %v", err)
	}
	envMap2, _ := ReadEnvFile(credPath)
	if envMap2["LLMMESH_API_TOKEN"] != firstTok {
		t.Fatalf("expected token to be preserved without --force")
	}

	// --force rotates token
	out.Reset()
	if err := RunInit(context.Background(), InitOptions{
		Bind:      "loopback",
		Port:      18480,
		DataDir:   dataDir,
		ConfigDir: cfgDir,
		Scan:      false,
		Force:     true,
	}, &out, &out); err != nil {
		t.Fatalf("force RunInit failed: %v", err)
	}
	envMap3, _ := ReadEnvFile(credPath)
	if envMap3["LLMMESH_API_TOKEN"] == firstTok || len(envMap3["LLMMESH_API_TOKEN"]) != 48 {
		t.Fatalf("expected rotated 48-hex token with --force")
	}

	// Verify macOS launchd rendering uses exact flags and env-file indirection
	plistPath, plistBody, err := RenderService("darwin", ServiceSpec{
		Role:           ServiceFollower,
		Executable:     "/opt/bin/llmmesh",
		ListenAddr:     "100.64.0.20:8480",
		DataDir:        "/tmp/f-data",
		EnvFile:        "/tmp/f-cfg/follower.env",
		PrimaryURL:     "http://100.64.0.10:8480",
		FollowInterval: 30 * time.Second,
		HomeDir:        "/Users/example",
	})
	if err != nil {
		t.Fatalf("RenderService darwin: %v", err)
	}
	if !strings.HasSuffix(plistPath, "Library/LaunchAgents/com.llmmesh.follower.plist") {
		t.Fatalf("unexpected launchd path: %s", plistPath)
	}
	for _, want := range []string{"--follow", "http://100.64.0.10:8480", "--follow-interval", "30s", "/tmp/f-cfg/follower.env"} {
		if !strings.Contains(plistBody, want) {
			t.Fatalf("expected launchd plist to contain %q:\n%s", want, plistBody)
		}
	}
}

func TestFormatVersion(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"v0.2.0", "v0.2.0"},
		{"V0.2.0", "V0.2.0"},
		{"0.2.0", "v0.2.0"},
		{"d2eb72c", "d2eb72c"},
		{"", "dev"},
	}
	for _, tc := range cases {
		if got := formatVersion(tc.in); got != tc.want {
			t.Fatalf("formatVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestAutostartRenderAndToggle(t *testing.T) {
	dir := t.TempDir()
	cfg := AutostartConfig{
		GOOS:        "linux",
		OverrideDir: dir,
		Executable:  "/opt/llmmesh/llmmesh-desktop",
	}
	enabled, path, err := AutostartStatus(cfg)
	if err != nil || enabled || !strings.HasSuffix(path, "llmmesh-desktop.desktop") {
		t.Fatalf("unexpected initial autostart status: enabled=%v path=%s err=%v", enabled, path, err)
	}
	if _, err := SetAutostart(cfg, true); err != nil {
		t.Fatalf("SetAutostart(true): %v", err)
	}
	rawLinux, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read linux desktop file: %v", err)
	}
	if !strings.Contains(string(rawLinux), "Exec=/opt/llmmesh/llmmesh-desktop --no-browser\n") {
		t.Fatalf("expected --no-browser in linux .desktop:\n%s", string(rawLinux))
	}

	// Verify re-enabling overwrites an older entry lacking --no-browser atomically.
	if err := os.WriteFile(path, []byte("[Desktop Entry]\nExec=/opt/llmmesh/llmmesh-desktop\n"), 0o644); err != nil {
		t.Fatalf("write legacy desktop file: %v", err)
	}
	if _, err := SetAutostart(cfg, true); err != nil {
		t.Fatalf("re-enable SetAutostart(true): %v", err)
	}
	rawLinux, _ = os.ReadFile(path)
	if !strings.Contains(string(rawLinux), "Exec=/opt/llmmesh/llmmesh-desktop --no-browser\n") {
		t.Fatalf("expected legacy linux .desktop to be overwritten with --no-browser:\n%s", string(rawLinux))
	}

	// Verify path with spaces is quoted cleanly with --no-browser.
	_, spacedBody, err := RenderAutostart(AutostartConfig{
		GOOS:        "linux",
		OverrideDir: dir,
		Executable:  "/opt/my app/llmmesh-desktop",
	})
	if err != nil {
		t.Fatalf("RenderAutostart spaced linux: %v", err)
	}
	if !strings.Contains(spacedBody, `Exec="/opt/my app/llmmesh-desktop" --no-browser`+"\n") {
		t.Fatalf("expected quoted spaced Exec with --no-browser:\n%s", spacedBody)
	}

	enabled, _, err = AutostartStatus(cfg)
	if err != nil || !enabled {
		t.Fatalf("expected autostart enabled after write: enabled=%v err=%v", enabled, err)
	}
	if _, err := SetAutostart(cfg, false); err != nil {
		t.Fatalf("SetAutostart(false): %v", err)
	}
	enabled, _, err = AutostartStatus(cfg)
	if err != nil || enabled {
		t.Fatalf("expected autostart disabled after remove: enabled=%v err=%v", enabled, err)
	}

	macCfg := AutostartConfig{
		GOOS:        "darwin",
		HomeDir:     "/Users/example",
		OverrideDir: dir,
		Executable:  "/Applications/llmmesh.app/Contents/MacOS/llmmesh-desktop",
	}
	macPath, macBody, err := RenderAutostart(macCfg)
	if err != nil {
		t.Fatalf("RenderAutostart darwin: %v", err)
	}
	if !strings.HasSuffix(macPath, "com.llmmesh.desktop.plist") ||
		!strings.Contains(macBody, "com.llmmesh.desktop") ||
		!strings.Contains(macBody, "<string>/Applications/llmmesh.app/Contents/MacOS/llmmesh-desktop</string>") ||
		!strings.Contains(macBody, "<string>--no-browser</string>") {
		t.Fatalf("unexpected macOS autostart output: %s\n%s", macPath, macBody)
	}
	// Verify re-enabling overwrites an older macOS plist lacking --no-browser atomically.
	if err := os.WriteFile(macPath, []byte("<plist><dict><key>ProgramArguments</key><array><string>/Applications/llmmesh.app/Contents/MacOS/llmmesh-desktop</string></array></dict></plist>"), 0o644); err != nil {
		t.Fatalf("write legacy mac plist: %v", err)
	}
	if _, err := SetAutostart(macCfg, true); err != nil {
		t.Fatalf("SetAutostart darwin overwrite: %v", err)
	}
	rawMac, err := os.ReadFile(macPath)
	if err != nil || !strings.Contains(string(rawMac), "<string>--no-browser</string>") {
		t.Fatalf("expected legacy macOS plist to be overwritten with --no-browser: err=%v\n%s", err, string(rawMac))
	}
	// Default (no OverrideDir) path resolves to Library/LaunchAgents/com.llmmesh.desktop.plist.
	defaultMacPath, _, err := RenderAutostart(AutostartConfig{
		GOOS:       "darwin",
		HomeDir:    "/Users/example",
		Executable: "/Applications/llmmesh.app/Contents/MacOS/llmmesh-desktop",
	})
	if err != nil || !strings.HasSuffix(defaultMacPath, "Library/LaunchAgents/com.llmmesh.desktop.plist") {
		t.Fatalf("unexpected default macOS autostart path: %s err=%v", defaultMacPath, err)
	}
}

func TestMergeWriteEnvFileAtomicPreservesExtraKeys(t *testing.T) {
	dir := t.TempDir()
	credPath := CredentialsPath(dir)
	if err := WriteEnvFileAtomic(credPath, []string{
		"LLMMESH_API_TOKEN",
		"LLMMESH_ENABLE_MODE_CONTROL",
		"NODE_ULTRA_API_KEY",
		"NODE_MAX_API_KEY",
	}, map[string]string{
		"LLMMESH_API_TOKEN":           "tok-original",
		"LLMMESH_ENABLE_MODE_CONTROL": "true",
		"NODE_ULTRA_API_KEY":          "sk-ultra",
		"NODE_MAX_API_KEY":            "sk-max",
	}); err != nil {
		t.Fatalf("seed WriteEnvFileAtomic: %v", err)
	}

	if err := MergeWriteEnvFileAtomic(credPath, []string{
		"LLMMESH_API_TOKEN",
		"LLMMESH_PRIMARY_URL",
		"LLMMESH_SERVERS",
	}, map[string]string{
		"LLMMESH_PRIMARY_URL": "http://127.0.0.1:8480",
		"LLMMESH_SERVERS":     "http://127.0.0.1:8480,http://127.0.0.1:8481",
	}); err != nil {
		t.Fatalf("MergeWriteEnvFileAtomic: %v", err)
	}

	info, err := os.Stat(credPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on %s, got %v %v", credPath, info, err)
	}
	got, err := ReadEnvFile(credPath)
	if err != nil {
		t.Fatalf("ReadEnvFile: %v", err)
	}
	wants := map[string]string{
		"LLMMESH_API_TOKEN":           "tok-original",
		"LLMMESH_PRIMARY_URL":         "http://127.0.0.1:8480",
		"LLMMESH_SERVERS":             "http://127.0.0.1:8480,http://127.0.0.1:8481",
		"LLMMESH_ENABLE_MODE_CONTROL": "true",
		"NODE_ULTRA_API_KEY":          "sk-ultra",
		"NODE_MAX_API_KEY":            "sk-max",
	}
	for k, want := range wants {
		if got[k] != want {
			t.Fatalf("key %s = %q, want %q", k, got[k], want)
		}
	}
}
