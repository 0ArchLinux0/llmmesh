package setup_test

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
	"github.com/0ArchLinux0/llmmesh/internal/setup"
	"github.com/0ArchLinux0/llmmesh/internal/store"
)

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
	badInv, _ := setup.EncodeInvite(pTS.URL, "wrong-token")
	var out bytes.Buffer
	if err := setup.RunJoin(context.Background(), setup.JoinOptions{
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
	goodInv, _ := setup.EncodeInvite(pTS.URL, token)
	out.Reset()
	if err := setup.RunJoin(context.Background(), setup.JoinOptions{
		InviteArg:  goodInv,
		Mode:       "worker",
		Bind:       "loopback",
		WorkerPort: wPort,
		NodeID:     "unit-worker",
		Role:       "unit-coder",
		Hostname:   "worker-host",
	}, &out, &out); err != nil {
		t.Fatalf("setup.RunJoin worker failed: %v\n%s", err, out.String())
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
	if err := setup.RunJoin(context.Background(), setup.JoinOptions{
		InviteArg:      goodInv,
		Mode:           "follower",
		ConfigDir:      fCfg,
		DataDir:        fData,
		Bind:           "loopback",
		Port:           18481,
		InstallService: true,
		DryRun:         true,
	}, &out, &out); err != nil {
		t.Fatalf("setup.RunJoin follower failed: %v\n%s", err, out.String())
	}
	for _, path := range []string{setup.FollowerEnvPath(fCfg), setup.CredentialsPath(fCfg)} {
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

	credPath := setup.CredentialsPath(cfgDir)
	if err := setup.WriteEnvFileAtomic(credPath, []string{"LLMMESH_API_TOKEN", "LLMMESH_PRIMARY_URL", "LLMMESH_SERVERS"}, map[string]string{
		"LLMMESH_API_TOKEN":   token,
		"LLMMESH_PRIMARY_URL": pTS.URL,
		"LLMMESH_SERVERS":     pTS.URL,
	}); err != nil {
		t.Fatalf("setup.WriteEnvFileAtomic: %v", err)
	}

	// 1. Dry-run masks token and writes nothing
	var stdout, stderr bytes.Buffer
	if err := setup.RunConnect(setup.ConnectOptions{
		Target:    "omp",
		ConfigDir: cfgDir,
		OMPDir:    ompDir,
		Transport: "tailscale",
		DryRun:    true,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("setup.RunConnect dry-run failed: %v", err)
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
	if err := setup.RunConnect(setup.ConnectOptions{
		Target:    "omp",
		ConfigDir: cfgDir,
		OMPDir:    ompDir,
		Transport: "tailscale",
	}, &stdout, &stderr); err != nil {
		t.Fatalf("setup.RunConnect omp failed: %v", err)
	}
	gotIndex, err := os.ReadFile(filepath.Join(ompDir, "extensions", "llmmesh", "index.ts"))
	if err != nil {
		t.Fatalf("read written index.ts: %v", err)
	}
	if !bytes.Equal(gotIndex, ompextension.IndexTS) {
		t.Fatalf("written index.ts does not match embedded ompextension.IndexTS")
	}
	extCfgPath := setup.OMPExtensionConfigPath(cfgDir)
	info, err := os.Stat(extCfgPath)
	if err != nil {
		t.Fatalf("stat omp-extension.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 on omp-extension.json, got %04o", perm)
	}

	// 3. Env (fish/bash), python, curl snippets
	stdout.Reset()
	if err := setup.RunConnect(setup.ConnectOptions{Target: "env", Shell: "fish", ConfigDir: cfgDir}, &stdout, &stderr); err != nil {
		t.Fatalf("connect env fish: %v", err)
	}
	if !strings.Contains(stdout.String(), "set -gx LLMMESH_SERVERS") {
		t.Fatalf("unexpected fish env output: %s", stdout.String())
	}
	stdout.Reset()
	if err := setup.RunConnect(setup.ConnectOptions{Target: "python", ConfigDir: cfgDir}, &stdout, &stderr); err != nil {
		t.Fatalf("connect python: %v", err)
	}
	if !strings.Contains(stdout.String(), "from openai import OpenAI") {
		t.Fatalf("unexpected python snippet: %s", stdout.String())
	}
	stdout.Reset()
	if err := setup.RunConnect(setup.ConnectOptions{Target: "curl", ConfigDir: cfgDir}, &stdout, &stderr); err != nil {
		t.Fatalf("connect curl: %v", err)
	}
	if !strings.Contains(stdout.String(), "/api/v1/export/json") {
		t.Fatalf("unexpected curl snippet: %s", stdout.String())
	}

	// 4. Doctor passes with healthy server and 0600 creds, warns on models.yml duplicate
	stdout.Reset()
	if err := setup.RunDoctor(context.Background(), setup.DoctorOptions{
		ConfigDir: cfgDir,
		OMPDir:    ompDir,
	}, &stdout); err != nil {
		t.Fatalf("setup.RunDoctor expected pass, got %v\n%s", err, stdout.String())
	}
	if !strings.Contains(stdout.String(), "[WARN] omp-models.yml:") {
		t.Fatalf("expected doctor warning on omp-models.yml collision:\n%s", stdout.String())
	}

	// 5. Doctor fails on insecure 0644 credentials.env
	if err := os.Chmod(credPath, 0o644); err != nil {
		t.Fatalf("chmod credPath: %v", err)
	}
	stdout.Reset()
	if err := setup.RunDoctor(context.Background(), setup.DoctorOptions{
		ConfigDir: cfgDir,
		OMPDir:    ompDir,
	}, &stdout); err == nil {
		t.Fatalf("expected setup.RunDoctor to fail on 0644 credentials.env:\n%s", stdout.String())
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

	inv, _ := setup.EncodeInvite(pTS.URL, ctrlToken)

	// (a) --api-key-env on HTTP 401 loopback worker keeps disable_loopback=false and probes ONLINE.
	var out bytes.Buffer
	if err := setup.RunJoin(context.Background(), setup.JoinOptions{
		InviteArg:  inv,
		Mode:       "worker",
		Bind:       "loopback",
		WorkerPort: envPort,
		NodeID:     "env-worker",
		Backend:    "omlx",
		APIKeyEnv:  "TEST_JOIN_WORKER_KEY",
		Hostname:   "worker-env-host",
	}, &out, &out); err != nil {
		t.Fatalf("setup.RunJoin env worker failed: %v\n%s", err, out.String())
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
	if err := setup.RunJoin(context.Background(), setup.JoinOptions{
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
		t.Fatalf("setup.RunJoin inline worker dry-run failed: %v", err)
	}
	if strings.Contains(out.String(), inlineKey) {
		t.Fatalf("dry-run output leaked inline worker API key:\n%s", out.String())
	}

	out.Reset()
	if err := setup.RunJoin(context.Background(), setup.JoinOptions{
		InviteArg:  inv,
		Mode:       "worker",
		Bind:       "loopback",
		WorkerPort: inlinePort,
		NodeID:     "inline-worker",
		Role:       "inline-role",
		Backend:    "omlx",
		Hostname:   "worker-inline-host",
	}, &out, &out); err != nil {
		t.Fatalf("setup.RunJoin inline worker failed: %v\n%s", err, out.String())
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
