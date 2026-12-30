package exporter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

func boolPtr(v bool) *bool { return &v }

func TestHostAwareLoopbackResolver(t *testing.T) {
	node := model.Node{
		ID:               "mac-01",
		Hostname:         "studio-mac-01",
		HostAliases:      []string{"studio-mac-01.lan"},
		Scheme:           "http",
		Address:          "192.0.2.10",
		TailscaleAddress: "100.64.0.10",
		Port:             8080,
		APIPath:          "/v1",
		Enabled:          true,
	}

	// Same host (exact) -> 0-hop loopback
	ep := ResolveNodeEndpoint(node, ResolveOptions{CallerHostname: "studio-mac-01"})
	if !ep.IsLoopback || ep.Hops != 0 || ep.BaseURL != "http://127.0.0.1:8080/v1" || ep.TransportUsed != "loopback" {
		t.Fatalf("expected 0-hop loopback, got %+v", ep)
	}

	// Same host (.local suffix) -> 0-hop loopback
	ep = ResolveNodeEndpoint(node, ResolveOptions{CallerHostname: "STUDIO-MAC-01.local"})
	if !ep.IsLoopback || ep.Hops != 0 || ep.BaseURL != "http://127.0.0.1:8080/v1" {
		t.Fatalf("expected 0-hop loopback for .local hostname, got %+v", ep)
	}

	// Remote caller, auto/lan transport -> 1-hop LAN
	ep = ResolveNodeEndpoint(node, ResolveOptions{CallerHostname: "gpu-worker-01", Transport: model.TransportAuto})
	if ep.IsLoopback || ep.Hops != 1 || ep.BaseURL != "http://192.0.2.10:8080/v1" || ep.TransportUsed != "lan" {
		t.Fatalf("expected 1-hop LAN, got %+v", ep)
	}

	// Remote caller, tailscale transport -> 1-hop Tailscale
	ep = ResolveNodeEndpoint(node, ResolveOptions{CallerHostname: "gpu-worker-01", Transport: model.TransportTailscale})
	if ep.IsLoopback || ep.Hops != 1 || ep.BaseURL != "http://100.64.0.10:8080/v1" || ep.TransportUsed != "tailscale" {
		t.Fatalf("expected 1-hop Tailscale, got %+v", ep)
	}

	// IPv6 host bracket formatting
	ipv6Node := node
	ipv6Node.Address = "2001:db8::10"
	ep = ResolveNodeEndpoint(ipv6Node, ResolveOptions{CallerHostname: "other-host"})
	if ep.BaseURL != "http://[2001:db8::10]:8080/v1" {
		t.Fatalf("expected bracketed IPv6 URL, got %s", ep.BaseURL)
	}

	// disable_loopback: true on Tailscale-only bound node MUST NOT rewrite to 127.0.0.1
	// even when caller hostname matches node.Hostname!
	tsOnlyNode := model.Node{
		ID:               "ts-bound-node",
		Hostname:         "gpu-worker-01",
		Scheme:           "http",
		Address:          "100.64.0.39",
		TailscaleAddress: "100.64.0.39",
		Port:             8003,
		APIPath:          "/v1",
		DisableLoopback:  true,
		Enabled:          true,
	}
	ep = ResolveNodeEndpoint(tsOnlyNode, ResolveOptions{CallerHostname: "gpu-worker-01", Transport: model.TransportTailscale})
	if ep.IsLoopback || ep.Hops != 1 || ep.BaseURL != "http://100.64.0.39:8003/v1" {
		t.Fatalf("disable_loopback=true must NOT rewrite to 127.0.0.1, got %+v", ep)
	}

	// Custom loopback_host rewrites local match to that specific IP instead of 127.0.0.1.
	customLoNode := node
	customLoNode.LoopbackHost = "127.0.0.2"
	ep = ResolveNodeEndpoint(customLoNode, ResolveOptions{CallerHostname: "studio-mac-01"})
	if !ep.IsLoopback || ep.Hops != 0 || ep.BaseURL != "http://127.0.0.2:8080/v1" || ep.Host != "127.0.0.2" {
		t.Fatalf("expected custom loopback_host 127.0.0.2, got %+v", ep)
	}
}

func TestOMPNonDestructiveMergePreservesUserConfigAndPrunesStale(t *testing.T) {
	existing := `# Top-level personal comment that must stay intact
defaults:
  temperature: 0.2

providers:
  # User's manual cloud provider
  my-cloud-api:
    baseUrl: https://api.example.com/v1
    api: openai-completions
    apiKey: CLOUD_API_KEY
    _notes: "Do not touch this provider"
    models:
      - id: cloud-flagship-1
        name: Cloud Flagship
        contextWindow: 200000

  llmmesh-stale-role: # managed-by: llmmesh
    baseUrl: http://192.0.2.99:8080/v1
    api: openai-completions
    auth: none
    models:
      - id: old-model
`

	nodes := []model.Node{
		{
			ID:       "mac-01",
			Name:     "Mac Studio",
			Hostname: "studio-mac-01",
			Address:  "192.0.2.10",
			Port:     8080,
			APIPath:  "/v1",
			Backend:  model.BackendOMLX,
			AuthMode: "none",
			Enabled:  true,
		},
		{
			ID:        "gpu-01",
			Name:      "Linux GPU Box",
			Hostname:  "gpu-worker-01",
			Address:   "192.0.2.20",
			Port:      8000,
			APIPath:   "/v1",
			Backend:   model.BackendVLLM,
			AuthMode:  "bearer",
			APIKeyEnv: "VLLM_LOCAL_KEY",
			Enabled:   true,
		},
	}

	roles := []model.Role{
		{
			ID:      "coder",
			Name:    "Primary Coder",
			NodeID:  "mac-01",
			ModelID: "qwen3-coder-30b",
			API:     "openai-completions",
			Capabilities: model.ModelCapabilities{
				ContextWindow: 131072,
				MaxTokens:     16384,
				Reasoning:     boolPtr(false),
				SupportsTools: boolPtr(true),
				Input:         []string{"text"},
			},
			Enabled: true,
		},
		{
			ID:     "reasoner",
			Name:   "Deep Reasoner",
			NodeID: "gpu-01",
			API:    "openai-completions",
			Capabilities: model.ModelCapabilities{
				Reasoning:     boolPtr(true),
				SupportsTools: boolPtr(true),
				Compat: map[string]any{
					"supportsReasoningEffort": true,
				},
			},
			Enabled: true,
		},
	}

	snaps := map[string]model.ProbeSnapshot{
		"mac-01": {
			NodeID:          "mac-01",
			Online:          true,
			Status:          "online",
			DetectedBackend: model.BackendOMLX,
			Models:          []model.ProbedModel{{ID: "qwen3-coder-30b", ContextWindow: 131072}},
		},
		"gpu-01": {
			NodeID:          "gpu-01",
			Online:          true,
			Status:          "online",
			DetectedBackend: model.BackendVLLM,
			Models:          []model.ProbedModel{{ID: "deepseek-r1-70b", ContextWindow: 65536}},
		},
	}

	tmpPath := filepath.Join(t.TempDir(), "models.yml")
	if err := os.WriteFile(tmpPath, []byte(existing), 0o600); err != nil {
		t.Fatalf("write seed models.yml: %v", err)
	}

	omp := NewOMPExporter()
	in := Input{
		CallerHostname: "studio-mac-01", // local to mac-01 (0-hop), remote to gpu-01 (1-hop)
		Nodes:          nodes,
		Roles:          roles,
		Snapshots:      snaps,
		GeneratedAt:    time.Now().UTC(),
	}

	res, out, err := omp.Sync(in, tmpPath, false)
	if err != nil {
		t.Fatalf("OMP Sync failed: %v", err)
	}
	if !res.Changed {
		t.Fatalf("expected Changed=true on first sync")
	}
	if res.ProvidersWritten != 2 || res.ProvidersRemoved != 1 || res.ProvidersPreserved != 1 {
		t.Fatalf("unexpected sync counts: %+v", res)
	}

	yamlStr := string(out)
	// Verify comments, unrelated top-level keys, and unmanaged providers preserved verbatim.
	for _, mustContain := range []string{
		"# Top-level personal comment that must stay intact",
		"temperature: 0.2",
		"# User's manual cloud provider",
		"my-cloud-api:",
		`Do not touch this provider`,
		"llmmesh-coder: # managed-by: llmmesh",
		"baseUrl: http://127.0.0.1:8080/v1", // 0-hop loopback for local mac-01!
		"llmmesh-reasoner: # managed-by: llmmesh",
		"baseUrl: http://192.0.2.20:8000/v1", // 1-hop LAN for remote gpu-01!
		"apiKey: VLLM_LOCAL_KEY",
		"id: deepseek-r1-70b",
		"contextWindow: 65536",
		"supportsReasoningEffort: true",
	} {
		if !strings.Contains(yamlStr, mustContain) {
			t.Fatalf("expected merged YAML to contain %q, got:\n%s", mustContain, yamlStr)
		}
	}
	if strings.Contains(yamlStr, "llmmesh-stale-role") {
		t.Fatalf("stale managed provider should have been pruned:\n%s", yamlStr)
	}

	// Verify second sync is strictly idempotent.
	res2, _, err := omp.Sync(in, tmpPath, false)
	if err != nil {
		t.Fatalf("second OMP Sync failed: %v", err)
	}
	if res2.Changed {
		t.Fatalf("expected Changed=false on idempotent second sync")
	}
}

func TestJSONSDKExporter(t *testing.T) {
	in := Input{
		CallerHostname: "gpu-worker-01",
		Transport:      model.TransportAuto,
		GeneratedAt:    time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC),
		Nodes: []model.Node{
			{
				ID:       "gpu-01",
				Name:     "GPU Worker",
				Hostname: "gpu-worker-01",
				Address:  "192.0.2.20",
				Port:     8000,
				APIPath:  "/v1",
				Backend:  model.BackendVLLM,
				AuthMode: "none",
				Enabled:  true,
			},
			{
				ID:       "mac-01",
				Name:     "Mac Studio",
				Hostname: "studio-mac-01",
				Address:  "192.0.2.10",
				Port:     8080,
				APIPath:  "/v1",
				Backend:  model.BackendOMLX,
				AuthMode: "none",
				Enabled:  true,
			},
		},
		Roles: []model.Role{
			{
				ID:              "reasoner",
				Name:            "Reasoner",
				NodeID:          "gpu-01",
				FallbackNodeIDs: []string{"mac-01"},
				ModelID:         "deepseek-r1-70b",
				Capabilities: model.ModelCapabilities{
					ContextWindow: 131072,
					MaxTokens:     8192,
					SamplingPreset: map[string]any{
						"temperature": 1.0,
						"top_p":       0.95,
						"top_k":       20,
					},
				},
				Enabled: true,
			},
		},
		Snapshots: map[string]model.ProbeSnapshot{
			"gpu-01": {NodeID: "gpu-01", Online: true, Status: "online", DetectedBackend: model.BackendVLLM, LatencyMs: 5},
			"mac-01": {NodeID: "mac-01", Online: true, Status: "online", DetectedBackend: model.BackendOMLX, LatencyMs: 14},
		},
	}

	exp := NewJSONSDKExporter()
	raw, err := exp.Export(in)
	if err != nil {
		t.Fatalf("JSON Export failed: %v", err)
	}

	var parsed JSONSDKManifest
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal exported JSON: %v", err)
	}
	if parsed.SchemaVersion != JSONSDKSchemaVersion {
		t.Fatalf("unexpected schema version: %s", parsed.SchemaVersion)
	}
	role, ok := parsed.Roles["reasoner"]
	if !ok {
		t.Fatalf("missing reasoner role in manifest")
	}
	if !role.IsLoopback || role.Hops != 0 || role.BaseURL != "http://127.0.0.1:8000/v1" {
		t.Fatalf("expected 0-hop loopback for gpu-01, got %+v", role)
	}
	if len(role.Fallbacks) != 1 || role.Fallbacks[0].IsLoopback || role.Fallbacks[0].BaseURL != "http://192.0.2.10:8080/v1" {
		t.Fatalf("expected 1-hop fallback for mac-01, got %+v", role.Fallbacks)
	}
	if role.SamplingPreset["temperature"] != 1.0 || role.SamplingPreset["top_p"] != 0.95 {
		t.Fatalf("expected sampling_preset in JSON SDK role, got %+v", role.SamplingPreset)
	}
}
