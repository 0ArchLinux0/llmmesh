package prober

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

func nodeFromServer(id string, srv *httptest.Server, backend model.BackendType) model.Node {
	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return model.Node{
		ID:       id,
		Name:     id,
		Hostname: "remote-" + id,
		Address:  host,
		Port:     port,
		Scheme:   "http",
		APIPath:  "/v1",
		Backend:  backend,
		Enabled:  true,
	}
}

func TestProbeAutoDetectAllBackendsConcurrently(t *testing.T) {
	// 1. Mock llama.cpp server
	llamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "llama.cpp")
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data": []map[string]any{
					{"id": "qwen2.5-coder-32b-q4_k_m.gguf", "owned_by": "llamacpp"},
				},
			})
		case "/props":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"default_generation_settings": map[string]any{"n_ctx": 65536},
				"total_slots":                 4,
				"model_alias":                 "qwen2.5-coder-32b",
				"build_info":                  "b4512-abcdef",
			})
		case "/slots":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 0, "is_processing": true, "n_ctx": 65536},
				{"id": 1, "is_processing": false, "n_ctx": 65536},
				{"id": 2, "is_processing": true, "n_ctx": 65536},
				{"id": 3, "is_processing": false, "n_ctx": 65536},
			})
		case "/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer llamaSrv.Close()

	// 2. Mock vLLM server
	vllmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "uvicorn")
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data": []map[string]any{
					{"id": "deepseek-r1-distill-70b", "owned_by": "vllm", "max_model_len": 131072},
				},
			})
		case "/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.7.3"})
		case "/health":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer vllmSrv.Close()

	// 3. Mock oMLX server
	omlxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "oMLX/0.4.1")
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data": []map[string]any{
					{"id": "mlx-community/Qwen3-Coder-30B-4bit", "owned_by": "omlx", "context_length": 131072},
				},
			})
		case "/v1/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server":        "omlx",
				"version":       "0.4.1",
				"loaded_models": []string{"mlx-community/Qwen3-Coder-30B-4bit"},
				"memory":        map[string]any{"used_mb": 19456, "total_mb": 131072},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer omlxSrv.Close()

	// 4. Mock Ollama server
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data": []map[string]any{
					{"id": "llama3.3:70b", "owned_by": "library"},
					{"id": "qwen2.5:14b", "owned_by": "library"},
				},
			})
		case "/api/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.6.2"})
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{
					{
						"name": "llama3.3:70b",
						"details": map[string]any{
							"format":             "gguf",
							"parameter_size":     "70B",
							"quantization_level": "Q4_K_M",
						},
					},
					{
						"name": "qwen2.5:14b",
						"details": map[string]any{
							"format":             "gguf",
							"parameter_size":     "14B",
							"quantization_level": "Q4_K_M",
						},
					},
				},
			})
		case "/api/ps":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{
					{"name": "qwen2.5:14b", "size_vram": 10 * 1024 * 1024 * 1024},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ollamaSrv.Close()

	// 5. Offline / 500 server
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}))
	defer errSrv.Close()

	// 6. Disabled node
	disabledNode := model.Node{
		ID:       "disabled-1",
		Hostname: "off-host",
		Address:  "192.0.2.99",
		Port:     8080,
		Enabled:  false,
	}

	nodes := []model.Node{
		nodeFromServer("llama-1", llamaSrv, model.BackendAuto),
		nodeFromServer("vllm-1", vllmSrv, model.BackendAuto),
		nodeFromServer("omlx-1", omlxSrv, model.BackendAuto),
		nodeFromServer("ollama-1", ollamaSrv, model.BackendAuto),
		nodeFromServer("broken-1", errSrv, model.BackendAuto),
		disabledNode,
	}

	p := New(Options{
		Timeout:        2 * time.Second,
		MaxConcurrency: 6,
		LocalHostname:  "controller-box",
	})

	snaps := p.ProbeAll(context.Background(), nodes)
	if len(snaps) != len(nodes) {
		t.Fatalf("expected %d snapshots, got %d", len(nodes), len(snaps))
	}

	byID := make(map[string]model.ProbeSnapshot, len(snaps))
	for _, s := range snaps {
		byID[s.NodeID] = s
	}

	// Verify llama.cpp
	ls := byID["llama-1"]
	if !ls.Online || ls.DetectedBackend != model.BackendLlamaCpp {
		t.Fatalf("llama-1 mismatch: %+v", ls)
	}
	if ls.DetectedCtx != 65536 {
		t.Fatalf("llama-1 detected_ctx mismatch: %d", ls.DetectedCtx)
	}
	if ls.SlotsTotal != 4 || ls.SlotsBusy != 2 {
		t.Fatalf("llama-1 slots mismatch: total=%d busy=%d", ls.SlotsTotal, ls.SlotsBusy)
	}
	if len(ls.Models) != 1 || ls.Models[0].ContextWindow != 65536 {
		t.Fatalf("llama-1 models/ctx mismatch: %+v", ls.Models)
	}

	// Verify vLLM
	vs := byID["vllm-1"]
	if !vs.Online || vs.DetectedBackend != model.BackendVLLM || vs.ServerVersion != "0.7.3" {
		t.Fatalf("vllm-1 mismatch: %+v", vs)
	}
	if len(vs.Models) != 1 || vs.Models[0].ContextWindow != 131072 {
		t.Fatalf("vllm-1 context window mismatch: %+v", vs.Models)
	}

	// Verify oMLX
	osnap := byID["omlx-1"]
	if !osnap.Online || osnap.DetectedBackend != model.BackendOMLX || osnap.ServerVersion != "0.4.1" {
		t.Fatalf("omlx-1 mismatch: %+v", osnap)
	}
	if osnap.VRAMUsedMB != 19456 || osnap.VRAMTotalMB != 131072 {
		t.Fatalf("omlx-1 memory mismatch: used=%d total=%d", osnap.VRAMUsedMB, osnap.VRAMTotalMB)
	}

	// Verify Ollama
	ol := byID["ollama-1"]
	if !ol.Online || ol.DetectedBackend != model.BackendOllama || ol.ServerVersion != "0.6.2" {
		t.Fatalf("ollama-1 mismatch: %+v", ol)
	}
	if ol.ActiveModel != "qwen2.5:14b" || ol.VRAMUsedMB != 10240 {
		t.Fatalf("ollama-1 active model / VRAM mismatch: active=%s vram=%d", ol.ActiveModel, ol.VRAMUsedMB)
	}
	if len(ol.Models) != 2 || !ol.Models[0].Loaded || ol.Models[0].ID != "qwen2.5:14b" {
		t.Fatalf("ollama-1 expected loaded model sorted first: %+v", ol.Models)
	}

	// Verify broken node
	br := byID["broken-1"]
	if br.Online || br.Status != "offline" || br.Error == "" {
		t.Fatalf("broken-1 expected offline with error: %+v", br)
	}

	// Verify disabled node
	dis := byID["disabled-1"]
	if dis.Online || dis.Status != "disabled" {
		t.Fatalf("disabled-1 mismatch: %+v", dis)
	}
}

func TestProbeLoopbackSelectionWhenLocalHostMatches(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"object": "list",
			"data":   []map[string]any{{"id": "local-model"}},
		})
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	// Give unreachable LAN address, but matching Hostname so prober MUST use 127.0.0.1!
	node := model.Node{
		ID:       "local-node",
		Hostname: "my-workstation",
		Address:  "192.0.2.254",
		Port:     port,
		Backend:  model.BackendAuto,
		Enabled:  true,
	}

	p := New(Options{
		Timeout:       2 * time.Second,
		LocalHostname: "my-workstation.local",
	})
	snap := p.ProbeNode(context.Background(), node)
	if !snap.Online {
		t.Fatalf("expected loopback probe to succeed, got %+v", snap)
	}
	expectedEndpoint := "http://127.0.0.1:" + portStr + "/v1"
	if snap.Endpoint != expectedEndpoint {
		t.Fatalf("expected loopback endpoint %s, got %s", expectedEndpoint, snap.Endpoint)
	}
}

func TestProbeDisableLoopbackAndCustomLoopbackHost(t *testing.T) {
	// 1. Tailscale-only bound node with disable_loopback: true MUST NOT rewrite to 127.0.0.1
	// even when LocalHostname matches node.Hostname.
	p := New(Options{
		Timeout:       2 * time.Second,
		LocalHostname: "gpu-worker-host",
		Transport:     model.TransportTailscale,
	})
	tsOnlyNode := model.Node{
		ID:               "ts-only",
		Hostname:         "gpu-worker-host",
		Address:          "100.64.0.39",
		TailscaleAddress: "100.64.0.39",
		Port:             8003,
		APIPath:          "/v1",
		DisableLoopback:  true,
		Enabled:          true,
	}
	rootURL, apiURL := p.resolveProbeURLs(tsOnlyNode)
	if rootURL != "http://100.64.0.39:8003" || apiURL != "http://100.64.0.39:8003/v1" {
		t.Fatalf("disable_loopback=true must keep direct Tailscale URL, got root=%s api=%s", rootURL, apiURL)
	}

	// 2. Custom loopback_host rewrites local match to that specific IP instead of 127.0.0.1.
	customLoopNode := model.Node{
		ID:           "custom-lo",
		Hostname:     "gpu-worker-host",
		Address:      "192.0.2.50",
		Port:         8080,
		APIPath:      "/v1",
		LoopbackHost: "127.0.0.2",
		Enabled:      true,
	}
	rootURL, apiURL = p.resolveProbeURLs(customLoopNode)
	if rootURL != "http://127.0.0.2:8080" || apiURL != "http://127.0.0.2:8080/v1" {
		t.Fatalf("expected custom loopback_host 127.0.0.2, got root=%s api=%s", rootURL, apiURL)
	}

	// 3. Default (disable_loopback: false, loopback_host: "") rewrites local match to 127.0.0.1.
	defaultNode := model.Node{
		ID:       "default-lo",
		Hostname: "gpu-worker-host",
		Address:  "192.0.2.51",
		Port:     8081,
		APIPath:  "/v1",
		Enabled:  true,
	}
	rootURL, apiURL = p.resolveProbeURLs(defaultNode)
	if rootURL != "http://127.0.0.1:8081" || apiURL != "http://127.0.0.1:8081/v1" {
		t.Fatalf("expected default loopback 127.0.0.1, got root=%s api=%s", rootURL, apiURL)
	}

	// 4. Verify live llama.cpp meta.n_ctx (131072) takes precedence over meta.n_ctx_train (1048576).
	llamaCtxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data": []map[string]any{
					{
						"id":       "qwen-model.gguf",
						"owned_by": "llamacpp",
						"meta":     map[string]any{"n_ctx": 131072, "n_ctx_train": 1048576},
					},
				},
			})
		case "/props":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"default_generation_settings": map[string]any{"n_ctx": 131072},
				"total_slots":                 1,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer llamaCtxSrv.Close()

	ctxNode := nodeFromServer("llama-ctx", llamaCtxSrv, model.BackendLlamaCpp)
	snap := p.ProbeNode(context.Background(), ctxNode)
	if !snap.Online || snap.DetectedCtx != 131072 {
		t.Fatalf("expected online with detected_ctx=131072, got %+v", snap)
	}
	if len(snap.Models) != 1 || snap.Models[0].ContextWindow != 131072 {
		t.Fatalf("expected model context_window=131072 (not n_ctx_train), got %+v", snap.Models)
	}

	// 5. Verify oMLX 0.8+ /health engine_pool memory + /v1/models max_model_len extraction.
	omlxPoolSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data": []map[string]any{
					{"id": "deepseek-v4-mlx", "owned_by": "omlx", "max_model_len": 131072},
				},
			})
		case "/health":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":        "healthy",
				"default_model": "deepseek-v4-mlx",
				"engine_pool": map[string]any{
					"model_count":          1,
					"loaded_count":         1,
					"final_ceiling":        256 * 1024 * 1024 * 1024,
					"current_model_memory": 220 * 1024 * 1024 * 1024,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer omlxPoolSrv.Close()

	omlxNode := nodeFromServer("omlx-pool", omlxPoolSrv, model.BackendAuto)
	omlxSnap := p.ProbeNode(context.Background(), omlxNode)
	if !omlxSnap.Online || omlxSnap.DetectedBackend != model.BackendOMLX || omlxSnap.DetectedCtx != 131072 {
		t.Fatalf("expected online omlx with detected_ctx=131072, got %+v", omlxSnap)
	}
	if omlxSnap.VRAMUsedMB != 220*1024 || omlxSnap.VRAMTotalMB != 256*1024 {
		t.Fatalf("expected engine_pool memory 225280/262144 MB, got %d/%d", omlxSnap.VRAMUsedMB, omlxSnap.VRAMTotalMB)
	}
}
