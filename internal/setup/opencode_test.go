package setup

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0ArchLinux0/llmmesh/internal/exporter"
)

func TestConnectOpenCodeV2MergeAndSecrets(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/export/json" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("include_secrets") == "1" {
			http.Error(w, `{"error":"secret export disabled"}`, http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(exporter.JSONSDKManifest{
			SchemaVersion: exporter.JSONSDKSchemaVersion,
			Roles: map[string]exporter.JSONSDKRole{
				"role-vision": {
					RoleID:       "role-vision",
					Name:         "Glimmer Vision",
					ProviderName: "llmmesh-role-vision",
					BaseURL:      "http://127.0.0.1:18765/v1",
					Model:        "muse-glimmer-15-30b-q8-dflash-local",
					AuthMode:     "bearer",
					APIKeyEnv:    "NODE_VISION_API_KEY",
					Capabilities: exporter.JSONSDKRole{}.Capabilities,
				},
				"role-audit": {
					RoleID:       "role-audit",
					Name:         "Local Audit",
					ProviderName: "llmmesh-role-audit",
					BaseURL:      "http://100.64.0.10:8003/v1",
					Model:        "qwen4-local",
					AuthMode:     "none",
				},
			},
		})
	}))
	defer mock.Close()

	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	ocPath := filepath.Join(tmp, "opencode", "opencode.json")
	if err := os.MkdirAll(filepath.Dir(ocPath), 0o700); err != nil {
		t.Fatalf("mkdir opencode: %v", err)
	}
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfg: %v", err)
	}

	// Seed credentials.env with NODE_VISION_API_KEY
	if err := WriteEnvFileAtomic(CredentialsPath(cfgDir), []string{
		"LLMMESH_API_TOKEN", "LLMMESH_PRIMARY_URL", "NODE_VISION_API_KEY",
	}, map[string]string{
		"LLMMESH_API_TOKEN":   "tok-abc",
		"LLMMESH_PRIMARY_URL": mock.URL,
		"NODE_VISION_API_KEY": "sk-vision-local",
	}); err != nil {
		t.Fatalf("seed credentials.env: %v", err)
	}

	// Pre-seed existing user opencode.json with unmanaged provider + stale llmmesh-old + top-level keys
	seedOC := `{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {"keep": true},
  "providers": {
    "openrouter": {"settings": {"apiKey": "keep-or"}},
    "llmmesh-stale": {"name": "stale"}
  }
}`
	if err := os.WriteFile(ocPath, []byte(seedOC), 0o600); err != nil {
		t.Fatalf("seed opencode.json: %v", err)
	}

	// 1. Dry-run must NOT modify disk
	dryRes, err := ConnectOpenCode(context.Background(), ConnectOptions{
		Target:         "opencode",
		Server:         mock.URL,
		ConfigDir:      cfgDir,
		OpenCodeConfig: ocPath,
		IncludeSecrets: true,
		DryRun:         true,
	})
	if err != nil {
		t.Fatalf("dry-run ConnectOpenCode: %v", err)
	}
	if !dryRes.HasSecrets || len(dryRes.PrunedProviders) != 1 || dryRes.PrunedProviders[0] != "llmmesh-stale" {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	afterDry, _ := os.ReadFile(ocPath)
	if !strings.Contains(string(afterDry), "llmmesh-stale") {
		t.Fatalf("dry-run modified opencode.json")
	}

	// 2. Real merge with IncludeSecrets=true falls back on 403 export and resolves from credentials.env (0600)
	res, err := ConnectOpenCode(context.Background(), ConnectOptions{
		Target:         "opencode",
		Server:         mock.URL,
		ConfigDir:      cfgDir,
		OpenCodeConfig: ocPath,
		IncludeSecrets: true,
	})
	if err != nil {
		t.Fatalf("ConnectOpenCode: %v", err)
	}
	if res.SchemaFormat != "v2" || !res.HasSecrets {
		t.Fatalf("unexpected result: %+v", res)
	}
	info, err := os.Stat(ocPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on opencode.json with secrets, got %v %v", info, err)
	}
	var doc map[string]any
	raw, _ := os.ReadFile(ocPath)
	_ = json.Unmarshal(raw, &doc)
	if doc["mcp"] == nil {
		t.Fatalf("lost top-level mcp key: %s", string(raw))
	}
	provs := doc["providers"].(map[string]any)
	if provs["openrouter"] == nil || provs["llmmesh-stale"] != nil {
		t.Fatalf("bad provider merge/prune: %s", string(raw))
	}
	vis := provs["llmmesh-role-vision"].(map[string]any)
	if vis["package"] != openCodeV2CompatPackage {
		t.Fatalf("unexpected package: %v", vis["package"])
	}
	settings := vis["settings"].(map[string]any)
	if settings["apiKey"] != "sk-vision-local" || settings["baseURL"] != "http://127.0.0.1:18765/v1" {
		t.Fatalf("unexpected vision settings: %+v", settings)
	}
	aud := provs["llmmesh-role-audit"].(map[string]any)
	if aud["settings"].(map[string]any)["apiKey"] != "not-needed" {
		t.Fatalf("expected not-needed for auth_mode=none")
	}

	// 3. IncludeSecrets=false writes {env:NODE_VISION_API_KEY}
	resEnv, err := ConnectOpenCode(context.Background(), ConnectOptions{
		Target:         "opencode",
		Server:         mock.URL,
		ConfigDir:      cfgDir,
		OpenCodeConfig: ocPath,
		IncludeSecrets: false,
	})
	if err != nil || resEnv.HasSecrets {
		t.Fatalf("env_ref ConnectOpenCode failed: %v %+v", err, resEnv)
	}
	raw2, _ := os.ReadFile(ocPath)
	var doc2 map[string]any
	_ = json.Unmarshal(raw2, &doc2)
	visSettings := doc2["providers"].(map[string]any)["llmmesh-role-vision"].(map[string]any)["settings"].(map[string]any)
	if visSettings["apiKey"] != "{env:NODE_VISION_API_KEY}" {
		t.Fatalf("expected {env:NODE_VISION_API_KEY}, got %v", visSettings["apiKey"])
	}
}

func TestConnectOpenCodeV1Preservation(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(exporter.JSONSDKManifest{
			SchemaVersion: exporter.JSONSDKSchemaVersion,
			Roles: map[string]exporter.JSONSDKRole{
				"core": {RoleID: "core", BaseURL: "http://127.0.0.1:8080/v1", Model: "m1", AuthMode: "none"},
			},
		})
	}))
	defer mock.Close()

	tmp := t.TempDir()
	ocPath := filepath.Join(tmp, "opencode.json")
	_ = os.WriteFile(ocPath, []byte(`{"provider":{"custom":{"name":"keep"}}}`), 0o600)

	res, err := ConnectOpenCode(context.Background(), ConnectOptions{
		Target:         "opencode",
		Server:         mock.URL,
		ConfigDir:      filepath.Join(tmp, "cfg"),
		OpenCodeConfig: ocPath,
	})
	if err != nil || res.SchemaFormat != "v1" {
		t.Fatalf("expected v1 preservation, got %v %+v", err, res)
	}
	raw, _ := os.ReadFile(ocPath)
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	provs := doc["provider"].(map[string]any)
	if provs["custom"] == nil || provs["llmmesh-core"] == nil {
		t.Fatalf("expected both custom and llmmesh-core in v1 provider map: %s", string(raw))
	}
}

func TestConnectOMPFillsMissingNodeAPIKeysFromCredentials(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	ompDir := filepath.Join(tmp, "omp")
	_ = os.MkdirAll(cfgDir, 0o700)
	_ = os.MkdirAll(ompDir, 0o700)

	if err := WriteEnvFileAtomic(CredentialsPath(cfgDir), []string{
		"LLMMESH_API_TOKEN", "LLMMESH_PRIMARY_URL", "NODE_MAX_API_KEY", "NODE_ULTRA_API_KEY",
	}, map[string]string{
		"LLMMESH_API_TOKEN":   "tok-xyz",
		"LLMMESH_PRIMARY_URL": "http://127.0.0.1:8480",
		"NODE_MAX_API_KEY":    "sk-max-from-cred",
		"NODE_ULTRA_API_KEY":  "sk-ultra-from-cred",
	}); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	// Pre-seed one key in omp-extension.json that MUST win over credentials.env.
	_ = os.WriteFile(OMPExtensionConfigPath(cfgDir), []byte(`{"node_api_keys":{"NODE_MAX_API_KEY":"sk-max-existing"}}`), 0o600)

	if _, err := ConnectOMP(ConnectOptions{Target: "omp", ConfigDir: cfgDir, OMPDir: ompDir}); err != nil {
		t.Fatalf("ConnectOMP: %v", err)
	}
	raw, _ := os.ReadFile(OMPExtensionConfigPath(cfgDir))
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	nak := doc["node_api_keys"].(map[string]any)
	if nak["NODE_MAX_API_KEY"] != "sk-max-existing" || nak["NODE_ULTRA_API_KEY"] != "sk-ultra-from-cred" {
		t.Fatalf("unexpected merged node_api_keys: %+v", nak)
	}
}
