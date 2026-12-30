package prober

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

const (
	defaultTimeout        = 2500 * time.Millisecond
	maxProbeTimeout       = 2500 * time.Millisecond
	defaultMaxConcurrency = 16
	maxResponseBytes      = 2 << 20 // 2 MiB safety cap per probe response
	maxDrainBytes         = 64 << 10
)

var (
	sharedTransportOnce sync.Once
	sharedTransport     *http.Transport
)

func getSharedTransport() *http.Transport {
	sharedTransportOnce.Do(func() {
		sharedTransport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   defaultTimeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       30 * time.Second,
			DisableCompression:    false,
			TLSHandshakeTimeout:   defaultTimeout,
			ResponseHeaderTimeout: defaultTimeout,
		}
	})
	return sharedTransport
}

// Options configures a Prober instance.
type Options struct {
	Timeout        time.Duration
	MaxConcurrency int
	LocalHostname  string
	Transport      model.TransportMode
	HTTPClient     *http.Client
}

// Prober concurrently probes cluster inference nodes and auto-detects backends
// (llama.cpp, vLLM, oMLX, Ollama, and generic OpenAI-compatible servers).
type Prober struct {
	timeout        time.Duration
	maxConcurrency int
	localHostname  string
	transport      model.TransportMode
	client         *http.Client
}

// New creates a Prober with safe defaults and bounded per-node probe timeout (<= 2.5s).
func New(opts Options) *Prober {
	timeout := opts.Timeout
	if timeout <= 0 || timeout > maxProbeTimeout {
		timeout = defaultTimeout
	}
	maxConc := opts.MaxConcurrency
	if maxConc <= 0 {
		maxConc = defaultMaxConcurrency
	}
	localHost := strings.TrimSpace(opts.LocalHostname)
	if localHost == "" {
		if h, err := os.Hostname(); err == nil {
			localHost = h
		}
	}
	transport := opts.Transport
	if transport == "" {
		transport = model.TransportAuto
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout:   timeout,
			Transport: getSharedTransport(),
		}
	}
	return &Prober{
		timeout:        timeout,
		maxConcurrency: maxConc,
		localHostname:  localHost,
		transport:      transport,
		client:         client,
	}
}

// ProbeAll probes all provided nodes concurrently with bounded parallelism.
func (p *Prober) ProbeAll(ctx context.Context, nodes []model.Node) []model.ProbeSnapshot {
	results := make([]model.ProbeSnapshot, len(nodes))
	if len(nodes) == 0 {
		return results
	}

	sem := make(chan struct{}, p.maxConcurrency)
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(idx int, node model.Node) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = model.ProbeSnapshot{
					NodeID:          node.ID,
					Online:          false,
					Status:          "offline",
					DetectedBackend: fallbackBackend(node.Backend),
					Error:           ctx.Err().Error(),
					CheckedAt:       time.Now().UTC(),
				}
				return
			}
			results[idx] = p.ProbeNode(ctx, node)
		}(i, n)
	}
	wg.Wait()
	return results
}

// ProbeNode probes a single node, auto-detects its backend, and returns a RAM-only ProbeSnapshot.
func (p *Prober) ProbeNode(ctx context.Context, node model.Node) model.ProbeSnapshot {
	now := time.Now().UTC()
	rootURL, apiURL := p.resolveProbeURLs(node)
	snap := model.ProbeSnapshot{
		NodeID:          node.ID,
		DetectedBackend: fallbackBackend(node.Backend),
		Endpoint:        apiURL,
		CheckedAt:       now,
	}

	if !node.Enabled {
		snap.Online = false
		snap.Status = "disabled"
		return snap
	}

	nodeCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	bearer := resolveBearer(node)

	// Step 1: Primary probe against OpenAI-compatible /models endpoint.
	start := time.Now()
	modelsResp, modelsHeader, modelsStatus, modelsErr := p.getJSON(nodeCtx, apiURL+"/models", bearer)
	latency := time.Since(start).Milliseconds()

	var openaiModels []model.ProbedModel
	var ownedByHints []string
	openaiOK := false
	if modelsErr == nil && modelsStatus >= 200 && modelsStatus < 300 {
		if parsed, owned, ok := parseOpenAIModels(modelsResp); ok {
			openaiModels = parsed
			ownedByHints = owned
			openaiOK = true
			snap.LatencyMs = latency
		}
	}

	serverHeader := strings.ToLower(strings.TrimSpace(modelsHeader.Get("Server")))

	// Step 2: Check Ollama native endpoints (/api/version, /api/tags, /api/ps).
	// Ollama can be running even if /v1/models fails or returns empty.
	if node.Backend == model.BackendOllama || node.Backend == model.BackendAuto || !openaiOK {
		if ollamaSnap, ok := p.probeOllama(nodeCtx, rootURL, bearer, openaiModels); ok {
			snap.Online = true
			snap.Status = "online"
			snap.DetectedBackend = model.BackendOllama
			snap.ServerVersion = ollamaSnap.version
			if snap.LatencyMs == 0 {
				snap.LatencyMs = ollamaSnap.latencyMs
			}
			snap.Models = ollamaSnap.models
			snap.ActiveModel = ollamaSnap.activeModel
			snap.VRAMUsedMB = ollamaSnap.vramUsedMB
			snap.CheckedAt = time.Now().UTC()
			return snap
		}
	}

	// If neither OpenAI /models nor Ollama succeeded, try lightweight /health check to distinguish degraded vs offline.
	if !openaiOK {
		healthBody, _, healthCode, healthErr := p.getJSON(nodeCtx, rootURL+"/health", bearer)
		if healthErr == nil && (healthCode == http.StatusServiceUnavailable || healthCode == http.StatusOK) {
			var hm map[string]any
			if json.Unmarshal(healthBody, &hm) == nil {
				if st, _ := hm["status"].(string); strings.Contains(strings.ToLower(st), "loading") {
					snap.Online = false
					snap.Status = "degraded"
					snap.DetectedBackend = model.BackendLlamaCpp
					snap.Error = "model loading"
					snap.CheckedAt = time.Now().UTC()
					return snap
				}
			}
		}
		snap.Online = false
		snap.Status = "offline"
		if modelsErr != nil {
			snap.Error = modelsErr.Error()
		} else {
			snap.Error = fmt.Sprintf("HTTP %d from %s/models", modelsStatus, apiURL)
		}
		snap.CheckedAt = time.Now().UTC()
		return snap
	}

	// OpenAI /models succeeded: node is online. Now fingerprint backend specifics!
	snap.Online = true
	snap.Status = "online"
	snap.Models = openaiModels
	if len(snap.Models) > 0 {
		snap.ActiveModel = snap.Models[0].ID
	}

	detected := detectFromHints(serverHeader, ownedByHints, node.Backend)

	// Step 3: Probe llama.cpp specific endpoints (/props, /slots, /health).
	if detected == model.BackendLlamaCpp || detected == model.BackendAuto || detected == model.BackendUnknown {
		if llamaInfo, ok := p.probeLlamaCpp(nodeCtx, rootURL, bearer); ok {
			detected = model.BackendLlamaCpp
			if llamaInfo.version != "" {
				snap.ServerVersion = llamaInfo.version
			}
			snap.SlotsTotal = llamaInfo.slotsTotal
			snap.SlotsBusy = llamaInfo.slotsBusy
			if llamaInfo.loading {
				snap.Status = "degraded"
			}
			if llamaInfo.ctxLen > 0 {
				snap.DetectedCtx = llamaInfo.ctxLen
				for i := range snap.Models {
					// /props default_generation_settings.n_ctx is the authoritative active KV context.
					snap.Models[i].ContextWindow = llamaInfo.ctxLen
				}
			}
			if snap.ActiveModel == "" && llamaInfo.modelAlias != "" {
				snap.ActiveModel = llamaInfo.modelAlias
			}
		}
	}

	// Step 4: Probe vLLM specific endpoint (/version).
	if detected == model.BackendVLLM || detected == model.BackendAuto || detected == model.BackendUnknown {
		if ver, ok := p.probeVLLMVersion(nodeCtx, rootURL, bearer); ok {
			// vLLM exposes /version with {"version":"..."} and typically owned_by=="vllm".
			if detected == model.BackendVLLM || hasHint(ownedByHints, "vllm") || strings.Contains(serverHeader, "uvicorn") {
				detected = model.BackendVLLM
				snap.ServerVersion = ver
			} else if snap.ServerVersion == "" {
				snap.ServerVersion = ver
			}
		}
	}

	// Step 5: Probe oMLX specific endpoints (/health, /v1/status, /api/status).
	if detected == model.BackendOMLX || detected == model.BackendAuto || detected == model.BackendUnknown {
		if omlxInfo, ok := p.probeOMLX(nodeCtx, rootURL, apiURL, bearer); ok {
			detected = model.BackendOMLX
			if omlxInfo.version != "" {
				snap.ServerVersion = omlxInfo.version
			}
			if omlxInfo.vramUsedMB > 0 {
				snap.VRAMUsedMB = omlxInfo.vramUsedMB
			}
			if omlxInfo.vramTotalMB > 0 {
				snap.VRAMTotalMB = omlxInfo.vramTotalMB
			}
		}
	}

	// Final classification fallback.
	if detected == model.BackendAuto || detected == model.BackendUnknown || detected == "" {
		if node.Backend != "" && node.Backend != model.BackendAuto {
			detected = node.Backend
		} else {
			detected = model.BackendOpenAI
		}
	}

	if snap.DetectedCtx == 0 {
		for _, m := range snap.Models {
			if m.ContextWindow > snap.DetectedCtx {
				snap.DetectedCtx = m.ContextWindow
			}
		}
	}

	snap.DetectedBackend = detected
	snap.CheckedAt = time.Now().UTC()
	return snap
}

func (p *Prober) resolveProbeURLs(node model.Node) (rootURL string, apiURL string) {
	scheme := node.Scheme
	if scheme == "" {
		scheme = "http"
	}
	apiPath := node.APIPath
	if apiPath == "" {
		apiPath = "/v1"
	}

	host := ""
	if !node.DisableLoopback && isSameHost(p.localHostname, node.Hostname, node.HostAliases) {
		host = strings.TrimSpace(node.LoopbackHost)
		if host == "" {
			host = "127.0.0.1"
		}
	} else if p.transport == model.TransportTailscale && node.TailscaleAddress != "" {
		host = node.TailscaleAddress
	} else if node.Address != "" {
		host = node.Address
	} else {
		host = node.TailscaleAddress
	}

	hostPort := net.JoinHostPort(host, strconv.Itoa(node.Port))
	rootURL = fmt.Sprintf("%s://%s", scheme, hostPort)
	apiURL = rootURL + apiPath
	return rootURL, apiURL
}

func (p *Prober) getJSON(ctx context.Context, url string, bearer string) ([]byte, http.Header, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "llmmesh-prober/1.0")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, resp.Header, resp.StatusCode, err
	}
	return body, resp.Header, resp.StatusCode, nil
}

type openAIModelsPayload struct {
	Object string `json:"object"`
	Data   []struct {
		ID          string `json:"id"`
		OwnedBy     string `json:"owned_by"`
		MaxModelLen int    `json:"max_model_len"`
		ContextLen  int    `json:"context_length"`
		Meta        struct {
			NCtx      int `json:"n_ctx"`
			NCtxTrain int `json:"n_ctx_train"`
		} `json:"meta"`
	} `json:"data"`
}

func parseOpenAIModels(body []byte) ([]model.ProbedModel, []string, bool) {
	var payload openAIModelsPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, nil, false
	}
	// Accept valid {"data":[...]} responses (even empty list) when data key exists.
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(body, &rawMap); err != nil {
		return nil, nil, false
	}
	if _, hasData := rawMap["data"]; !hasData {
		return nil, nil, false
	}

	models := make([]model.ProbedModel, 0, len(payload.Data))
	owned := make([]string, 0, len(payload.Data))
	for _, item := range payload.Data {
		if strings.TrimSpace(item.ID) == "" {
			continue
		}
		ctxWin := item.MaxModelLen
		if ctxWin == 0 {
			ctxWin = item.ContextLen
		}
		if ctxWin == 0 {
			ctxWin = item.Meta.NCtx
		}
		if ctxWin == 0 {
			ctxWin = item.Meta.NCtxTrain
		}
		models = append(models, model.ProbedModel{
			ID:            item.ID,
			Name:          item.ID,
			OwnedBy:       item.OwnedBy,
			ContextWindow: ctxWin,
			Loaded:        true,
		})
		if item.OwnedBy != "" {
			owned = append(owned, strings.ToLower(item.OwnedBy))
		}
	}
	return models, owned, true
}

type ollamaResult struct {
	version     string
	latencyMs   int64
	models      []model.ProbedModel
	activeModel string
	vramUsedMB  int64
}

func (p *Prober) probeOllama(ctx context.Context, rootURL, bearer string, fallbackModels []model.ProbedModel) (ollamaResult, bool) {
	start := time.Now()
	verBody, _, verCode, verErr := p.getJSON(ctx, rootURL+"/api/version", bearer)
	latency := time.Since(start).Milliseconds()

	var verPayload struct {
		Version string `json:"version"`
	}
	versionOK := verErr == nil && verCode == http.StatusOK && json.Unmarshal(verBody, &verPayload) == nil && verPayload.Version != ""

	tagsBody, _, tagsCode, tagsErr := p.getJSON(ctx, rootURL+"/api/tags", bearer)
	var tagsPayload struct {
		Models []struct {
			Name    string `json:"name"`
			Model   string `json:"model"`
			Details struct {
				Format            string `json:"format"`
				ParameterSize     string `json:"parameter_size"`
				QuantizationLevel string `json:"quantization_level"`
			} `json:"details"`
		} `json:"models"`
	}
	tagsOK := tagsErr == nil && tagsCode == http.StatusOK && json.Unmarshal(tagsBody, &tagsPayload) == nil

	if !versionOK && !tagsOK {
		return ollamaResult{}, false
	}

	// Check /api/ps to determine currently loaded models and VRAM usage.
	loadedMap := make(map[string]bool)
	var totalVRAMBytes int64
	var activeModel string
	psBody, _, psCode, psErr := p.getJSON(ctx, rootURL+"/api/ps", bearer)
	if psErr == nil && psCode == http.StatusOK {
		var psPayload struct {
			Models []struct {
				Name     string `json:"name"`
				Model    string `json:"model"`
				SizeVRAM int64  `json:"size_vram"`
			} `json:"models"`
		}
		if json.Unmarshal(psBody, &psPayload) == nil {
			for _, m := range psPayload.Models {
				id := m.Name
				if id == "" {
					id = m.Model
				}
				if id != "" {
					loadedMap[id] = true
					if activeModel == "" {
						activeModel = id
					}
				}
				totalVRAMBytes += m.SizeVRAM
			}
		}
	}

	models := make([]model.ProbedModel, 0, len(tagsPayload.Models))
	if tagsOK {
		for _, m := range tagsPayload.Models {
			id := m.Name
			if id == "" {
				id = m.Model
			}
			if id == "" {
				continue
			}
			models = append(models, model.ProbedModel{
				ID:            id,
				Name:          id,
				OwnedBy:       "ollama",
				Format:        m.Details.Format,
				ParameterSize: m.Details.ParameterSize,
				Quantization:  m.Details.QuantizationLevel,
				Loaded:        loadedMap[id],
			})
		}
		// Place loaded models first for deterministic active model preference.
		sort.SliceStable(models, func(i, j int) bool {
			if models[i].Loaded != models[j].Loaded {
				return models[i].Loaded
			}
			return models[i].ID < models[j].ID
		})
	} else {
		models = fallbackModels
	}
	if activeModel == "" && len(models) > 0 {
		activeModel = models[0].ID
	}

	return ollamaResult{
		version:     verPayload.Version,
		latencyMs:   latency,
		models:      models,
		activeModel: activeModel,
		vramUsedMB:  totalVRAMBytes / (1024 * 1024),
	}, true
}

type llamaResult struct {
	version    string
	ctxLen     int
	slotsTotal int
	slotsBusy  int
	modelAlias string
	loading    bool
}

func (p *Prober) probeLlamaCpp(ctx context.Context, rootURL, bearer string) (llamaResult, bool) {
	var res llamaResult
	matched := false

	propsBody, hdr, propsCode, propsErr := p.getJSON(ctx, rootURL+"/props", bearer)
	if propsErr == nil && propsCode == http.StatusOK {
		var props struct {
			DefaultGenerationSettings struct {
				NCtx int `json:"n_ctx"`
			} `json:"default_generation_settings"`
			TotalSlots int    `json:"total_slots"`
			ModelAlias string `json:"model_alias"`
			BuildInfo  string `json:"build_info"`
		}
		if json.Unmarshal(propsBody, &props) == nil {
			if props.TotalSlots > 0 || props.DefaultGenerationSettings.NCtx > 0 || props.BuildInfo != "" || strings.Contains(strings.ToLower(hdr.Get("Server")), "llama.cpp") {
				matched = true
				res.ctxLen = props.DefaultGenerationSettings.NCtx
				res.slotsTotal = props.TotalSlots
				res.modelAlias = props.ModelAlias
				res.version = props.BuildInfo
			}
		}
	}

	if matched {
		slotsBody, _, slotsCode, slotsErr := p.getJSON(ctx, rootURL+"/slots", bearer)
		if slotsErr == nil && slotsCode == http.StatusOK {
			var slots []struct {
				IsProcessing bool `json:"is_processing"`
				NCtx         int  `json:"n_ctx"`
			}
			if json.Unmarshal(slotsBody, &slots) == nil && len(slots) > 0 {
				res.slotsTotal = len(slots)
				busy := 0
				for _, sl := range slots {
					if sl.IsProcessing {
						busy++
					}
					if res.ctxLen == 0 && sl.NCtx > 0 {
						res.ctxLen = sl.NCtx
					}
				}
				res.slotsBusy = busy
			}
		}

		healthBody, _, healthCode, healthErr := p.getJSON(ctx, rootURL+"/health", bearer)
		if healthErr == nil && (healthCode == http.StatusOK || healthCode == http.StatusServiceUnavailable) {
			var h struct {
				Status string `json:"status"`
			}
			if json.Unmarshal(healthBody, &h) == nil && strings.Contains(strings.ToLower(h.Status), "loading") {
				res.loading = true
			}
		}
	}

	return res, matched
}

func (p *Prober) probeVLLMVersion(ctx context.Context, rootURL, bearer string) (string, bool) {
	body, _, code, err := p.getJSON(ctx, rootURL+"/version", bearer)
	if err != nil || code != http.StatusOK {
		return "", false
	}
	var payload struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Version == "" {
		return "", false
	}
	return payload.Version, true
}

type omlxResult struct {
	version     string
	vramUsedMB  int64
	vramTotalMB int64
}

func (p *Prober) probeOMLX(ctx context.Context, rootURL, apiURL, bearer string) (omlxResult, bool) {
	candidates := []string{
		apiURL + "/status",
		rootURL + "/health",
		rootURL + "/api/status",
	}
	for _, u := range candidates {
		body, hdr, code, err := p.getJSON(ctx, u, bearer)
		if err != nil || code != http.StatusOK {
			continue
		}
		serverHdr := strings.ToLower(hdr.Get("Server"))
		var m map[string]any
		if json.Unmarshal(body, &m) != nil {
			if strings.Contains(serverHdr, "omlx") || strings.Contains(serverHdr, "mlx") {
				return omlxResult{}, true
			}
			continue
		}
		if matchesOMLXMap(m) || strings.Contains(serverHdr, "omlx") || strings.Contains(serverHdr, "mlx") {
			res := omlxResult{}
			if v, ok := m["version"].(string); ok {
				res.version = v
			}
			if mem, ok := m["memory"].(map[string]any); ok {
				if used, ok := toInt64(mem["used_mb"]); ok {
					res.vramUsedMB = used
				} else if usedBytes, ok := toInt64(mem["active_bytes"]); ok {
					res.vramUsedMB = usedBytes / (1024 * 1024)
				}
				if total, ok := toInt64(mem["total_mb"]); ok {
					res.vramTotalMB = total
				} else if totalBytes, ok := toInt64(mem["total_bytes"]); ok {
					res.vramTotalMB = totalBytes / (1024 * 1024)
				}
			}
			if pool, ok := m["engine_pool"].(map[string]any); ok {
				if res.vramUsedMB == 0 {
					if usedBytes, ok := toInt64(pool["current_model_memory"]); ok && usedBytes > 0 {
						res.vramUsedMB = usedBytes / (1024 * 1024)
					}
				}
				if res.vramTotalMB == 0 {
					if ceilBytes, ok := toInt64(pool["final_ceiling"]); ok && ceilBytes > 0 {
						res.vramTotalMB = ceilBytes / (1024 * 1024)
					}
				}
			}
			return res, true
		}
	}
	return omlxResult{}, false
}

func matchesOMLXMap(m map[string]any) bool {
	for _, key := range []string{"server", "engine", "backend", "runtime", "service"} {
		if s, ok := m[key].(string); ok {
			ls := strings.ToLower(s)
			if strings.Contains(ls, "omlx") || ls == "mlx" || strings.Contains(ls, "mlx-lm") {
				return true
			}
		}
	}
	if _, hasLoaded := m["loaded_models"]; hasLoaded {
		if _, hasMem := m["memory"]; hasMem {
			return true
		}
	}
	if pool, ok := m["engine_pool"].(map[string]any); ok {
		if _, hasMem := pool["current_model_memory"]; hasMem {
			return true
		}
	}
	return false
}

func detectFromHints(serverHeader string, ownedBy []string, configured model.BackendType) model.BackendType {
	if strings.Contains(serverHeader, "llama.cpp") || hasHint(ownedBy, "llamacpp") || hasHint(ownedBy, "llama.cpp") {
		return model.BackendLlamaCpp
	}
	if hasHint(ownedBy, "vllm") {
		return model.BackendVLLM
	}
	if strings.Contains(serverHeader, "omlx") || strings.Contains(serverHeader, "mlx") || hasHint(ownedBy, "omlx") || hasHint(ownedBy, "mlx") {
		return model.BackendOMLX
	}
	if hasHint(ownedBy, "ollama") || hasHint(ownedBy, "library") {
		return model.BackendOllama
	}
	if configured != "" && configured != model.BackendAuto {
		return configured
	}
	return model.BackendAuto
}

func hasHint(values []string, substr string) bool {
	for _, v := range values {
		if strings.Contains(v, substr) {
			return true
		}
	}
	return false
}

func fallbackBackend(configured model.BackendType) model.BackendType {
	if configured != "" && configured != model.BackendAuto {
		return configured
	}
	return model.BackendUnknown
}

func resolveBearer(node model.Node) string {
	if node.AuthMode != "bearer" {
		return ""
	}
	if node.APIKeyEnv != "" {
		if v := strings.TrimSpace(os.Getenv(node.APIKeyEnv)); v != "" {
			return v
		}
	}
	return strings.TrimSpace(node.APIKey)
}

func normalizeHostname(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	return strings.TrimSuffix(h, ".")
}

func shortHostname(h string) string {
	h = normalizeHostname(h)
	if idx := strings.IndexByte(h, '.'); idx > 0 {
		return h[:idx]
	}
	return h
}

func isSameHost(caller, target string, aliases []string) bool {
	cFull := normalizeHostname(caller)
	if cFull == "" {
		return false
	}
	cShort := shortHostname(cFull)
	check := func(candidate string) bool {
		tFull := normalizeHostname(candidate)
		if tFull == "" {
			return false
		}
		return cFull == tFull || cShort == shortHostname(tFull)
	}
	if check(target) {
		return true
	}
	for _, a := range aliases {
		if check(a) {
			return true
		}
	}
	return false
}

func toInt64(v any) (int64, bool) {
	switch tv := v.(type) {
	case float64:
		return int64(tv), true
	case int64:
		return tv, true
	case int:
		return int64(tv), true
	default:
		return 0, false
	}
}
