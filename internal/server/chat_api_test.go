package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/setup"
)

func TestChatCompletionsSecurityGuards(t *testing.T) {
	// 1. Disabled EnableLocalSetupAPI -> 403
	srvOff, _, _, _, _, _ := newTestSetupServer(t, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/setup/chat/completions", strings.NewReader(`{"target_type":"role","target_id":"r","messages":[{"role":"user","content":"hi"}]}`))
	req.RemoteAddr = "127.0.0.1:50000"
	rec := httptest.NewRecorder()
	srvOff.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disabled setup API expected 403, got %d", rec.Code)
	}

	srv, _, _, _, _, _ := newTestSetupServer(t, true)

	// 2. Non-loopback RemoteAddr -> 403
	req = httptest.NewRequest(http.MethodPost, "/api/v1/setup/chat/completions", strings.NewReader(`{}`))
	req.RemoteAddr = "100.64.0.99:50000"
	req.Header.Set("Authorization", "Bearer "+srv.APIToken())
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback expected 403, got %d", rec.Code)
	}

	// 3. Cross-site Sec-Fetch-Site -> 403
	req = httptest.NewRequest(http.MethodPost, "/api/v1/setup/chat/completions", strings.NewReader(`{}`))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Authorization", "Bearer "+srv.APIToken())
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site expected 403, got %d", rec.Code)
	}

	// 4. Non-loopback Origin -> 403
	req = httptest.NewRequest(http.MethodPost, "/api/v1/setup/chat/completions", strings.NewReader(`{}`))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Authorization", "Bearer "+srv.APIToken())
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad Origin expected 403, got %d", rec.Code)
	}

	// 5. Missing/wrong Bearer token -> 401 with Cache-Control: no-store
	for _, hdr := range []string{"", "Bearer wrong-token"} {
		req = httptest.NewRequest(http.MethodPost, "/api/v1/setup/chat/completions", strings.NewReader(`{}`))
		req.RemoteAddr = "127.0.0.1:50000"
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth hdr %q expected 401, got %d", hdr, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("expected Cache-Control: no-store, got %q", cc)
		}
	}
}

func TestChatCompletionsStreamingMultimodalAndSecretRedaction(t *testing.T) {
	const workerSecret = "sk-chat-super-secret-987654"
	var gotAuth string
	var gotBody map[string]any
	forceError := false

	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			if r.Header.Get("Authorization") != "Bearer "+workerSecret {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "mock-vision-model", "owned_by": "llamacpp", "max_model_len": 131072}},
			})
		case "/v1/chat/completions":
			gotAuth = r.Header.Get("Authorization")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &gotBody)
			if gotAuth != "Bearer "+workerSecret {
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			if forceError {
				http.Error(w, "upstream failure echoing "+workerSecret, http.StatusBadGateway)
				return
			}
			isStream, _ := gotBody["stream"].(bool)
			if !isStream {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":      "cmpl-1",
					"object":  "chat.completion",
					"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": "NONSTREAM_OK"}}},
				})
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)
			chunks := []string{
				`{"id":"c1","choices":[{"index":0,"delta":{"reasoning_content":"think..."}}]}`,
				`{"id":"c1","choices":[{"index":0,"delta":{"content":"HELLO "}}]}`,
				`{"id":"c1","choices":[{"index":0,"delta":{"content":"WORLD"}}]}`,
			}
			for _, ch := range chunks {
				_, _ = fmt.Fprintf(w, "data: %s\n\n", ch)
				if fl != nil {
					fl.Flush()
				}
				time.Sleep(10 * time.Millisecond)
			}
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			if fl != nil {
				fl.Flush()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockLLM.Close()
	_, portStr, _ := net.SplitHostPort(mockLLM.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	srv, st, _, cfgDir, _, _ := newTestSetupServer(t, true)
	if err := setup.WriteEnvFileAtomic(setup.CredentialsPath(cfgDir), []string{
		"LLMMESH_API_TOKEN", "CHAT_TEST_WORKER_KEY",
	}, map[string]string{
		"LLMMESH_API_TOKEN":    srv.APIToken(),
		"CHAT_TEST_WORKER_KEY": workerSecret,
	}); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if _, err := st.CreateNode(model.Node{
		ID:        "chat-node",
		Name:      "Chat Node",
		Hostname:  "setup-host",
		Scheme:    "http",
		Address:   "127.0.0.1",
		Port:      port,
		APIPath:   "/v1",
		Backend:   model.BackendLlamaCpp,
		AuthMode:  "bearer",
		APIKeyEnv: "CHAT_TEST_WORKER_KEY",
		Enabled:   true,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, err := st.CreateRole(model.Role{
		ID:      "role-vision",
		Name:    "Vision",
		NodeID:  "chat-node",
		ModelID: "mock-vision-model",
		Enabled: true,
	}); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Streaming multimodal image_url request
	const dataURI = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
	payload := map[string]any{
		"target_type": "role",
		"target_id":   "role-vision",
		"stream":      true,
		"temperature": 0.2,
		"max_tokens":  64,
		"messages": []map[string]any{{
			"role": "user",
			"content": []map[string]any{
				{"type": "text", "text": "describe"},
				{"type": "image_url", "image_url": map[string]any{"url": dataURI}},
			},
		}},
	}
	raw, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/setup/chat/completions", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+srv.APIToken())
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("stream request failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	body := string(bodyBytes)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 stream, got %d: %s", resp.StatusCode, body)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("missing SSE headers: cc=%q xab=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("X-Accel-Buffering"))
	}
	if gotAuth != "Bearer "+workerSecret {
		t.Fatalf("upstream did not receive server-resolved Bearer key, got %q", gotAuth)
	}
	if !strings.Contains(body, "think...") || !strings.Contains(body, "HELLO ") || !strings.Contains(body, "WORLD") || !strings.Contains(body, "[DONE]") {
		t.Fatalf("missing expected SSE chunks in body:\n%s", body)
	}
	if strings.Contains(body, workerSecret) {
		t.Fatalf("SSE response leaked workerSecret!")
	}
	// Verify multimodal image_url passed through verbatim
	msgs, _ := gotBody["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message forwarded, got %+v", gotBody)
	}
	msgBytes, _ := json.Marshal(msgs[0])
	if !strings.Contains(string(msgBytes), dataURI) {
		t.Fatalf("image_url data URI was not forwarded verbatim: %s", string(msgBytes))
	}

	// 2. Non-streaming node request
	nonStreamRaw, _ := json.Marshal(map[string]any{
		"target_type": "node",
		"target_id":   "chat-node",
		"model":       "mock-vision-model",
		"stream":      false,
		"messages":    []map[string]any{{"role": "user", "content": "ping"}},
	})
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/setup/chat/completions", bytes.NewReader(nonStreamRaw))
	req2.Header.Set("Authorization", "Bearer "+srv.APIToken())
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("non-stream request failed: %v", err)
	}
	b2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(b2), "NONSTREAM_OK") {
		t.Fatalf("unexpected non-stream response: %d %s", resp2.StatusCode, string(b2))
	}

	// 3. Upstream error echoing secret MUST be scrubbed to <REDACTED>
	forceError = true
	req3, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/setup/chat/completions", bytes.NewReader(nonStreamRaw))
	req3.Header.Set("Authorization", "Bearer "+srv.APIToken())
	req3.Header.Set("Content-Type", "application/json")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("error test request failed: %v", err)
	}
	b3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream failure, got %d", resp3.StatusCode)
	}
	var errJSON struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(b3, &errJSON); err != nil {
		t.Fatalf("decode error JSON: %v (%s)", err, string(b3))
	}
	if strings.Contains(string(b3), workerSecret) || !strings.Contains(errJSON.Error, "<REDACTED>") {
		t.Fatalf("expected secret scrubbed to <REDACTED>, got: %s", string(b3))
	}
}
