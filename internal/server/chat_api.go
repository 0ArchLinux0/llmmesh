package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/exporter"
	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/setup"
)

// Loopback-only desktop Web Chat completions endpoint.
//
// IMPORTANT ARCHITECTURE NOTE:
// All external clients (omp, pi, opencode, Python SDK, curl) remain 100%
// zero-proxy direct to worker nodes. This endpoint exists strictly behind the
// 4-layer local desktop security boundary (EnableLocalSetupAPI, loopback peer,
// anti-CSRF Sec-Fetch-Site/Origin, constant-time Bearer auth) to serve the
// built-in offline GUI Web Chat tab without browser CORS errors or exposing
// worker Bearer API keys to browser JavaScript.

const (
	maxChatRequestBodyBytes = 16 << 20 // 16 MiB (supports inline base64 images)
	maxChatErrorBodyBytes   = 8 << 10  // 8 KiB
)

var chatHTTPClient = &http.Client{
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	},
}

type chatCompletionsRequest struct {
	TargetType  string          `json:"target_type"` // role | node
	TargetID    string          `json:"target_id"`
	Model       string          `json:"model,omitempty"`
	Messages    json.RawMessage `json:"messages"`
	Stream      *bool           `json:"stream,omitempty"`
	Temperature *float64        `json:"temperature,omitempty"`
	MaxTokens   *int            `json:"max_tokens,omitempty"`
}

func (s *Server) resolveChatTarget(targetType, targetID, modelOverride string) (model.Node, exporter.ResolvedEndpoint, string, int, string) {
	nodes, roles, snaps := s.store.StateSnapshot()
	transport := s.cfg.Transport
	if transport == "" {
		transport = model.TransportAuto
	}
	resolveOpts := exporter.ResolveOptions{
		CallerHostname: s.cfg.Hostname,
		Transport:      transport,
	}

	switch targetType {
	case "role":
		resolvedRoles, _ := exporter.ResolveRoles(exporter.Input{
			CallerHostname: s.cfg.Hostname,
			Transport:      transport,
			Nodes:          nodes,
			Roles:          roles,
			Snapshots:      snaps,
		})
		for _, rr := range resolvedRoles {
			if rr.Role.ID != targetID {
				continue
			}
			chosenNode := rr.Node
			chosenEP := rr.Endpoint
			if !rr.Online {
				for _, fb := range rr.Fallbacks {
					if !fb.Online {
						continue
					}
					if fbNode, err := s.store.GetNode(fb.NodeID); err == nil {
						chosenNode = fbNode
						chosenEP = fb.Endpoint
						break
					}
				}
			}
			modelID := strings.TrimSpace(modelOverride)
			if modelID == "" {
				modelID = strings.TrimSpace(rr.PrimaryModel)
			}
			if modelID == "" {
				snap := snaps[chosenNode.ID]
				if snap.ActiveModel != "" {
					modelID = snap.ActiveModel
				} else if len(snap.Models) > 0 {
					modelID = snap.Models[0].ID
				}
			}
			if modelID == "" {
				return chosenNode, chosenEP, "", http.StatusBadRequest, fmt.Sprintf("role %q has no active or pinned model", targetID)
			}
			return chosenNode, chosenEP, modelID, 0, ""
		}
		return model.Node{}, exporter.ResolvedEndpoint{}, "", http.StatusNotFound, fmt.Sprintf("role %q not found", targetID)

	case "node":
		node, err := s.store.GetNode(targetID)
		if err != nil {
			return model.Node{}, exporter.ResolvedEndpoint{}, "", http.StatusNotFound, fmt.Sprintf("node %q not found", targetID)
		}
		ep := exporter.ResolveNodeEndpoint(node, resolveOpts)
		snap := snaps[node.ID]
		modelID := strings.TrimSpace(modelOverride)
		if modelID == "" {
			if snap.ActiveModel != "" {
				modelID = snap.ActiveModel
			} else if len(snap.Models) > 0 {
				modelID = snap.Models[0].ID
			}
		}
		if modelID == "" {
			return node, ep, "", http.StatusBadRequest, fmt.Sprintf("node %q has no discovered model; specify model explicitly", targetID)
		}
		return node, ep, modelID, 0, ""

	default:
		return model.Node{}, exporter.ResolvedEndpoint{}, "", http.StatusBadRequest, "target_type must be \"role\" or \"node\""
	}
}

func (s *Server) resolveWorkerBearerKey(node model.Node) string {
	if !strings.EqualFold(strings.TrimSpace(node.AuthMode), "bearer") {
		return ""
	}
	if v := strings.TrimSpace(node.APIKey); v != "" {
		return v
	}
	envName := strings.TrimSpace(node.APIKeyEnv)
	if envName == "" {
		return ""
	}
	if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
		return v
	}
	cfgDir, err := s.effectiveConfigDir()
	if err != nil {
		return ""
	}
	if credEnv, err := setup.ReadEnvFile(setup.CredentialsPath(cfgDir)); err == nil {
		if v := strings.TrimSpace(credEnv[envName]); v != "" {
			return v
		}
	}
	for _, cfgPath := range []string{setup.OMPExtensionConfigPath(cfgDir), setup.PiExtensionConfigPath(cfgDir)} {
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			continue
		}
		var doc map[string]any
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		if nak, ok := doc["node_api_keys"].(map[string]any); ok {
			if v, ok := nak[envName].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func scrubSecrets(s string, secrets []string) string {
	out := s
	for _, sec := range secrets {
		if sec != "" && strings.Contains(out, sec) {
			out = strings.ReplaceAll(out, sec, "<REDACTED>")
		}
	}
	return out
}

func scrubSecretBytes(b []byte, secrets []string) []byte {
	out := b
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		sb := []byte(sec)
		if bytes.Contains(out, sb) {
			out = bytes.ReplaceAll(out, sb, []byte("<REDACTED>"))
		}
	}
	return out
}

func (s *Server) handleSetupChatCompletions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxChatRequestBodyBytes)

	var req chatCompletionsRequest
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "chat request body exceeds 16 MiB limit")
			return
		}
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid chat request JSON: %v", err))
		return
	}

	targetType := strings.ToLower(strings.TrimSpace(req.TargetType))
	if targetType == "" {
		targetType = "role"
	}
	targetID := strings.TrimSpace(req.TargetID)
	if targetID == "" {
		writeError(w, http.StatusBadRequest, "target_id is required")
		return
	}

	trimmedMsgs := bytes.TrimSpace(req.Messages)
	if len(trimmedMsgs) == 0 || trimmedMsgs[0] != '[' {
		writeError(w, http.StatusBadRequest, "messages must be a non-empty JSON array")
		return
	}
	var msgCheck []json.RawMessage
	if err := json.Unmarshal(trimmedMsgs, &msgCheck); err != nil || len(msgCheck) == 0 {
		writeError(w, http.StatusBadRequest, "messages must be a non-empty JSON array")
		return
	}

	stream := true
	if req.Stream != nil {
		stream = *req.Stream
	}

	node, ep, modelID, errCode, errMsg := s.resolveChatTarget(targetType, targetID, req.Model)
	if errCode != 0 {
		writeError(w, errCode, errMsg)
		return
	}
	baseURL := strings.TrimRight(strings.TrimSpace(ep.BaseURL), "/")
	if baseURL == "" {
		writeError(w, http.StatusBadGateway, "resolved target has empty base_url")
		return
	}

	workerKey := s.resolveWorkerBearerKey(node)
	secrets := []string{workerKey, s.APIToken()}

	upstreamPayload := map[string]any{
		"model":    modelID,
		"messages": req.Messages,
		"stream":   stream,
	}
	if req.Temperature != nil {
		upstreamPayload["temperature"] = *req.Temperature
	}
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		upstreamPayload["max_tokens"] = *req.MaxTokens
	}
	bodyBytes, err := json.Marshal(upstreamPayload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encode upstream chat request")
		return
	}

	// Disable http.Server WriteTimeout for this request so long streaming SSE
	// responses are never killed at 30s; client disconnect cancels r.Context().
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	upstreamURL := baseURL + "/chat/completions"
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstreamURL, bytes.NewReader(bodyBytes))
	if err != nil {
		writeError(w, http.StatusBadGateway, scrubSecrets(fmt.Sprintf("invalid upstream request: %v", err), secrets))
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	if stream {
		upReq.Header.Set("Accept", "text/event-stream")
	} else {
		upReq.Header.Set("Accept", "application/json")
	}
	if workerKey != "" {
		upReq.Header.Set("Authorization", "Bearer "+workerKey)
	}

	resp, err := chatHTTPClient.Do(upReq)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		writeError(w, http.StatusBadGateway, scrubSecrets(fmt.Sprintf("upstream request failed: %v", err), secrets))
		return
	}
	defer resp.Body.Close()

	hopLabel := "1-hop"
	if ep.IsLoopback {
		hopLabel = "0-hop"
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxChatErrorBodyBytes))
		cleanMsg := scrubSecrets(strings.TrimSpace(string(errBody)), secrets)
		if cleanMsg == "" {
			cleanMsg = http.StatusText(resp.StatusCode)
		}
		status := resp.StatusCode
		if status < 400 || status > 599 {
			status = http.StatusBadGateway
		}
		writeError(w, status, fmt.Sprintf("upstream HTTP %d: %s", resp.StatusCode, cleanMsg))
		return
	}

	w.Header().Set("X-LLMMesh-Target-Model", modelID)
	w.Header().Set("X-LLMMesh-Target-Hop", hopLabel)
	w.Header().Set("X-LLMMesh-Target-Node", node.ID)

	if !stream {
		rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxChatRequestBodyBytes))
		if err != nil {
			writeError(w, http.StatusBadGateway, scrubSecrets(fmt.Sprintf("read upstream response: %v", err), secrets))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(scrubSecretBytes(rawResp, secrets))
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, canFlush := w.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}

	br := bufio.NewReaderSize(resp.Body, 32<<10)
	for {
		line, readErr := br.ReadBytes('\n')
		if len(line) > 0 {
			_, writeErr := w.Write(scrubSecretBytes(line, secrets))
			if writeErr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if readErr != nil {
			return
		}
		if r.Context().Err() != nil {
			return
		}
	}
}
