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

	ompextension "github.com/0ArchLinux0/llmmesh/integrations/omp-extension"
	"github.com/0ArchLinux0/llmmesh/internal/prober"
	"github.com/0ArchLinux0/llmmesh/internal/server"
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

func TestJoinFollowerWorkerAndAuthRejection(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef"

	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "worker-model-32b", "owned_by": "vllm", "max_model_len": 65536}},
			})
		case "/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.9.1"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockLLM.Close()
	_, wPortStr, _ := net.SplitHostPort(mockLLM.Listener.Addr().String())
	wPort, _ := strconv.Atoi(wPortStr)

	pStore, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open primary: %v", err)
	}
	pSrv := server.New(pStore, prober.New(prober.Options{LocalHostname: "primary-host", Timeout: 1500 * time.Millisecond}), nil, server.Config{
		Version:  "0.2.0-test",
		Hostname: "primary-host",
		APIToken: token,
	})
	pTS := httptest.NewServer(pSrv.Handler())
	defer pTS.Close()

	// 1. Bad token -> fast 401 failure
	badInv, _ := EncodeInvite(pTS.URL, "wrong-token")
	var out bytes.Buffer
	if err := RunJoin(context.Background(), JoinOptions{
		InviteArg: badInv,
		Mode:      "follower",
		ConfigDir: filepath.Join(t.TempDir(), "bad-cfg"),
		DataDir:   filepath.Join(t.TempDir(), "bad-data"),
		Bind:      "loopback",
		Port:      18481,
	}, &out, &out); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected HTTP 401 rejection, got %v", err)
	}

	// 2. Valid worker join registers node + binds role + probes detected_ctx=65536
	goodInv, _ := EncodeInvite(pTS.URL, token)
	out.Reset()
	if err := RunJoin(context.Background(), JoinOptions{
		InviteArg:  goodInv,
		Mode:       "worker",
		Bind:       "loopback",
		WorkerPort: wPort,
		NodeID:     "unit-worker",
		Role:       "unit-coder",
		Hostname:   "worker-host",
	}, &out, &out); err != nil {
		t.Fatalf("RunJoin worker failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "detected_ctx:     65536") {
		t.Fatalf("expected detected_ctx=65536 in output:\n%s", out.String())
	}
	if _, err := pStore.GetNode("unit-worker"); err != nil {
		t.Fatalf("worker node not persisted on primary: %v", err)
	}
	if _, err := pStore.GetRole("unit-coder"); err != nil {
		t.Fatalf("worker role not persisted on primary: %v", err)
	}

	// 3. Valid follower join writes 0600 follower.env & credentials.env and mirrors state.json
	fTmp := t.TempDir()
	fCfg := filepath.Join(fTmp, "f-cfg")
	fData := filepath.Join(fTmp, "f-data")
	out.Reset()
	if err := RunJoin(context.Background(), JoinOptions{
		InviteArg:      goodInv,
		Mode:           "follower",
		ConfigDir:      fCfg,
		DataDir:        fData,
		Bind:           "loopback",
		Port:           18481,
		InstallService: true,
		DryRun:         true,
	}, &out, &out); err != nil {
		t.Fatalf("RunJoin follower failed: %v\n%s", err, out.String())
	}
	for _, path := range []string{FollowerEnvPath(fCfg), CredentialsPath(fCfg)} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 on %s, got %04o", path, perm)
		}
	}
	fStore, err := store.Open(fData)
	if err != nil {
		t.Fatalf("open follower store: %v", err)
	}
	if len(fStore.ListNodes()) != 1 || len(fStore.ListRoles()) != 1 {
		t.Fatalf("expected follower to mirror 1 node and 1 role")
	}
	if !strings.Contains(out.String(), "--follow "+pTS.URL) {
		t.Fatalf("expected --follow flag in dry-run follower service:\n%s", out.String())
	}
}

func TestConnectOMPAndDoctor(t *testing.T) {
	const token = "secret-doctor-token-abcdef123456"
	pStore, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	pSrv := server.New(pStore, prober.New(prober.Options{LocalHostname: "doc-host"}), nil, server.Config{
		Version:  "0.2.0-test",
		Hostname: "doc-host",
		APIToken: token,
	})
	pTS := httptest.NewServer(pSrv.Handler())
	defer pTS.Close()

	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	ompDir := filepath.Join(tmp, "omp")
	if err := os.MkdirAll(ompDir, 0o700); err != nil {
		t.Fatalf("mkdir ompDir: %v", err)
	}
	// Seed conflicting static llmmesh-* provider in models.yml
	modelsYML := "providers:\n  llmmesh-old-static:\n    baseUrl: http://127.0.0.1:9999/v1\n"
	if err := os.WriteFile(filepath.Join(ompDir, "models.yml"), []byte(modelsYML), 0o600); err != nil {
		t.Fatalf("write models.yml: %v", err)
	}

	credPath := CredentialsPath(cfgDir)
	if err := WriteEnvFileAtomic(credPath, []string{"LLMMESH_API_TOKEN", "LLMMESH_PRIMARY_URL", "LLMMESH_SERVERS"}, map[string]string{
		"LLMMESH_API_TOKEN":   token,
		"LLMMESH_PRIMARY_URL": pTS.URL,
		"LLMMESH_SERVERS":     pTS.URL,
	}); err != nil {
		t.Fatalf("WriteEnvFileAtomic: %v", err)
	}

	// 1. Dry-run masks token and writes nothing
	var stdout, stderr bytes.Buffer
	if err := RunConnect(ConnectOptions{
		Target:    "omp",
		ConfigDir: cfgDir,
		OMPDir:    ompDir,
		Transport: "tailscale",
		DryRun:    true,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("RunConnect dry-run failed: %v", err)
	}
	if strings.Contains(stdout.String(), token) {
		t.Fatalf("dry-run output leaked raw token:\n%s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "llmmesh-old-static") {
		t.Fatalf("expected warning about static llmmesh-old-static provider, got %q", stderr.String())
	}
	if _, err := os.Stat(filepath.Join(ompDir, "extensions", "llmmesh", "index.ts")); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not write index.ts")
	}

	// 2. Real connect writes embedded index.ts and 0600 omp-extension.json
	stdout.Reset()
	stderr.Reset()
	if err := RunConnect(ConnectOptions{
		Target:    "omp",
		ConfigDir: cfgDir,
		OMPDir:    ompDir,
		Transport: "tailscale",
	}, &stdout, &stderr); err != nil {
		t.Fatalf("RunConnect omp failed: %v", err)
	}
	gotIndex, err := os.ReadFile(filepath.Join(ompDir, "extensions", "llmmesh", "index.ts"))
	if err != nil {
		t.Fatalf("read written index.ts: %v", err)
	}
	if !bytes.Equal(gotIndex, ompextension.IndexTS) {
		t.Fatalf("written index.ts does not match embedded ompextension.IndexTS")
	}
	extCfgPath := OMPExtensionConfigPath(cfgDir)
	info, err := os.Stat(extCfgPath)
	if err != nil {
		t.Fatalf("stat omp-extension.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 on omp-extension.json, got %04o", perm)
	}

	// 3. Env (fish/bash), python, curl snippets
	stdout.Reset()
	if err := RunConnect(ConnectOptions{Target: "env", Shell: "fish", ConfigDir: cfgDir}, &stdout, &stderr); err != nil {
		t.Fatalf("connect env fish: %v", err)
	}
	if !strings.Contains(stdout.String(), "set -gx LLMMESH_SERVERS") {
		t.Fatalf("unexpected fish env output: %s", stdout.String())
	}
	stdout.Reset()
	if err := RunConnect(ConnectOptions{Target: "python", ConfigDir: cfgDir}, &stdout, &stderr); err != nil {
		t.Fatalf("connect python: %v", err)
	}
	if !strings.Contains(stdout.String(), "from openai import OpenAI") {
		t.Fatalf("unexpected python snippet: %s", stdout.String())
	}
	stdout.Reset()
	if err := RunConnect(ConnectOptions{Target: "curl", ConfigDir: cfgDir}, &stdout, &stderr); err != nil {
		t.Fatalf("connect curl: %v", err)
	}
	if !strings.Contains(stdout.String(), "/api/v1/export/json") {
		t.Fatalf("unexpected curl snippet: %s", stdout.String())
	}

	// 4. Doctor passes with healthy server and 0600 creds, warns on models.yml duplicate
	stdout.Reset()
	if err := RunDoctor(context.Background(), DoctorOptions{
		ConfigDir: cfgDir,
		OMPDir:    ompDir,
	}, &stdout); err != nil {
		t.Fatalf("RunDoctor expected pass, got %v\n%s", err, stdout.String())
	}
	if !strings.Contains(stdout.String(), "[WARN] models.yml:") {
		t.Fatalf("expected doctor warning on models.yml collision:\n%s", stdout.String())
	}

	// 5. Doctor fails on insecure 0644 credentials.env
	if err := os.Chmod(credPath, 0o644); err != nil {
		t.Fatalf("chmod credPath: %v", err)
	}
	stdout.Reset()
	if err := RunDoctor(context.Background(), DoctorOptions{
		ConfigDir: cfgDir,
		OMPDir:    ompDir,
	}, &stdout); err == nil {
		t.Fatalf("expected RunDoctor to fail on 0644 credentials.env:\n%s", stdout.String())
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

func TestJoinWorkerBearerAuth(t *testing.T) {
	const (
		ctrlToken = "ctrl-bearer-join-token-abcdef0123456789abcdef012"
		envKey    = "sk-env-worker-secret-401"
		inlineKey = "sk-inline-worker-secret-401"
	)
	t.Setenv("TEST_JOIN_WORKER_KEY", envKey)

	makeAuthWorker := func(expectedToken string, ctxLen int, modelID string) (*httptest.Server, int) {
		t.Helper()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+expectedToken {
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/v1/models":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"object": "list",
					"data":   []map[string]any{{"id": modelID, "owned_by": "omlx", "max_model_len": ctxLen}},
				})
			case "/health":
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "engine": "omlx"})
			default:
				http.NotFound(w, r)
			}
		}))
		_, portStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
		port, _ := strconv.Atoi(portStr)
		return ts, port
	}

	envWorker, envPort := makeAuthWorker(envKey, 65536, "env-auth-model")
	defer envWorker.Close()

	inlineWorker, inlinePort := makeAuthWorker(inlineKey, 131072, "inline-auth-model")
	defer inlineWorker.Close()

	pStore, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	pSrv := server.New(pStore, prober.New(prober.Options{LocalHostname: "primary-auth", Timeout: 1500 * time.Millisecond}), nil, server.Config{
		Version:           "v0.2.0",
		Hostname:          "primary-auth",
		APIToken:          ctrlToken,
		AllowSecretExport: true,
	})
	pTS := httptest.NewServer(pSrv.Handler())
	defer pTS.Close()

	inv, _ := EncodeInvite(pTS.URL, ctrlToken)

	// (a) --api-key-env on HTTP 401 loopback worker keeps disable_loopback=false and probes ONLINE.
	var out bytes.Buffer
	if err := RunJoin(context.Background(), JoinOptions{
		InviteArg:  inv,
		Mode:       "worker",
		Bind:       "loopback",
		WorkerPort: envPort,
		NodeID:     "env-worker",
		Backend:    "omlx",
		APIKeyEnv:  "TEST_JOIN_WORKER_KEY",
		Hostname:   "worker-env-host",
	}, &out, &out); err != nil {
		t.Fatalf("RunJoin env worker failed: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "vv0.2.0") {
		t.Fatalf("unexpected double-v version in output:\n%s", out.String())
	}
	nEnv, err := pStore.GetNode("env-worker")
	if err != nil {
		t.Fatalf("GetNode env-worker: %v", err)
	}
	if nEnv.AuthMode != "bearer" || nEnv.APIKeyEnv != "TEST_JOIN_WORKER_KEY" || nEnv.APIKey != "" || nEnv.DisableLoopback {
		t.Fatalf("unexpected env-worker node: %+v", nEnv)
	}
	if !strings.Contains(out.String(), "detected_ctx:     65536") || !strings.Contains(out.String(), "Status:           ONLINE") {
		t.Fatalf("expected ONLINE with detected_ctx=65536, got:\n%s", out.String())
	}

	// (b) LLMMESH_WORKER_API_KEY inline secret (no env var on Primary) works and never leaks in logs/dry-run/public API.
	t.Setenv("LLMMESH_WORKER_API_KEY", inlineKey)

	out.Reset()
	if err := RunJoin(context.Background(), JoinOptions{
		InviteArg:  inv,
		Mode:       "worker",
		Bind:       "loopback",
		WorkerPort: inlinePort,
		NodeID:     "inline-worker",
		Role:       "inline-role",
		Backend:    "omlx",
		DryRun:     true,
		Hostname:   "worker-inline-host",
	}, &out, &out); err != nil {
		t.Fatalf("RunJoin inline worker dry-run failed: %v", err)
	}
	if strings.Contains(out.String(), inlineKey) {
		t.Fatalf("dry-run output leaked inline worker API key:\n%s", out.String())
	}

	out.Reset()
	if err := RunJoin(context.Background(), JoinOptions{
		InviteArg:  inv,
		Mode:       "worker",
		Bind:       "loopback",
		WorkerPort: inlinePort,
		NodeID:     "inline-worker",
		Role:       "inline-role",
		Backend:    "omlx",
		Hostname:   "worker-inline-host",
	}, &out, &out); err != nil {
		t.Fatalf("RunJoin inline worker failed: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), inlineKey) {
		t.Fatalf("live join output leaked inline worker API key:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "detected_ctx:     131072") || !strings.Contains(out.String(), "Status:           ONLINE") {
		t.Fatalf("expected ONLINE with detected_ctx=131072, got:\n%s", out.String())
	}
	nInline, err := pStore.GetNode("inline-worker")
	if err != nil {
		t.Fatalf("GetNode inline-worker: %v", err)
	}
	if nInline.AuthMode != "bearer" || nInline.APIKey != inlineKey || nInline.DisableLoopback {
		t.Fatalf("unexpected inline-worker stored node: auth=%s disable_loopback=%v hasKey=%v",
			nInline.AuthMode, nInline.DisableLoopback, nInline.APIKey == inlineKey)
	}

	// Verify /api/v1/nodes and default /api/v1/export/json redact inline api_key.
	for _, path := range []string{"/api/v1/nodes", "/api/v1/export/json"} {
		resp, err := http.Get(pTS.URL + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		_ = resp.Body.Close()
		if strings.Contains(b.String(), inlineKey) {
			t.Fatalf("GET %s leaked inline api_key", path)
		}
	}

	// Verify authenticated /api/v1/export/json?include_secrets=1 resolves inline api_key.
	req, _ := http.NewRequest(http.MethodGet, pTS.URL+"/api/v1/export/json?include_secrets=1", nil)
	req.Header.Set("Authorization", "Bearer "+ctrlToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET include_secrets=1 failed: %v", err)
	}
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(b.String(), inlineKey) {
		t.Fatalf("expected authenticated include_secrets=1 export to contain inline api_key")
	}
}
