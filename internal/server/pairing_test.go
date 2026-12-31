package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/prober"
	"github.com/0ArchLinux0/llmmesh/internal/store"
)

func newTestPairingServer(t *testing.T, readOnly bool) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if !readOnly {
		if _, err := st.CreateNode(model.Node{
			ID:        "node-secret",
			Name:      "Protected Worker",
			Hostname:  "worker-host",
			Scheme:    "http",
			Address:   "100.64.0.10",
			Port:      18765,
			APIPath:   "/v1",
			Backend:   model.BackendLlamaCpp,
			AuthMode:  "bearer",
			APIKeyEnv: "TEST_PAIR_WORKER_KEY",
			Enabled:   true,
		}); err != nil {
			t.Fatalf("CreateNode: %v", err)
		}
	}
	t.Setenv("TEST_PAIR_WORKER_KEY", "sk-pair-secret-value")
	srv := New(st, prober.New(prober.Options{LocalHostname: "primary-host"}), nil, Config{
		Version:  "v0.4.0-test",
		Hostname: "primary-host",
		APIToken: "admin-pair-token",
		ReadOnly: readOnly,
	})
	return srv, st
}

func doPairReq(srv *Server, method, path, remoteAddr, bearer string, headers map[string]string, body any) *httptest.ResponseRecorder {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.RemoteAddr = remoteAddr
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestPairingHappyPathAndOneTimeClaim(t *testing.T) {
	srv, _ := newTestPairingServer(t, false)
	const tok = "admin-pair-token"

	// 1. Start pairing session
	rec := doPairReq(srv, http.MethodPost, "/api/v1/pair/start", "127.0.0.1:40000", tok, nil, map[string]any{
		"share_worker_keys": true,
		"primary_url":       "http://100.64.0.1:8480",
	})
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("pair/start failed: %d cc=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	var started map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &started)
	pin, _ := started["pin"].(string)
	if len(pin) != 7 || pin[3] != '-' {
		t.Fatalf("expected XXX-XXX PIN, got %q", pin)
	}

	// 2. Unauthenticated status must return 401
	if r := doPairReq(srv, http.MethodGet, "/api/v1/pair/status", "100.64.0.42:40001", "", nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth pair/status, got %d", r.Code)
	}

	// 3. Peer requests pairing over Tailscale IP
	rec = doPairReq(srv, http.MethodPost, "/api/v1/pair/request", "100.64.0.42:40001", "", nil, map[string]any{
		"pin":            strings.ReplaceAll(pin, "-", ""),
		"device_name":    "laptop-peer",
		"requested_mode": "client",
	})
	if rec.Code != http.StatusAccepted || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("pair/request expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	var pr map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &pr)
	reqID, _ := pr["request_id"].(string)
	claimSecret, _ := pr["claim_secret"].(string)
	if pr["transport"] != "tailscale" || pr["encrypted_transport"] != true || reqID == "" || len(claimSecret) != 64 {
		t.Fatalf("unexpected pair/request response: %+v", pr)
	}
	if _, leaked := pr["api_token"]; leaked {
		t.Fatalf("pair/request must never leak api_token")
	}

	// 4. Status exposes pending request WITHOUT claim_secret
	rec = doPairReq(srv, http.MethodGet, "/api/v1/pair/status", "127.0.0.1:40000", tok, nil, nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), claimSecret) {
		t.Fatalf("pair/status invalid or leaked claim_secret: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Claim before approval -> 202 pending
	rec = doPairReq(srv, http.MethodPost, "/api/v1/pair/claim", "100.64.0.42:40002", "", nil, map[string]any{
		"request_id":   reqID,
		"claim_secret": claimSecret,
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 while pending, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. Wrong claim_secret -> 401
	rec = doPairReq(srv, http.MethodPost, "/api/v1/pair/claim", "100.64.0.42:40002", "", nil, map[string]any{
		"request_id":   reqID,
		"claim_secret": strings.Repeat("0", 64),
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong claim_secret, got %d", rec.Code)
	}

	// 7. Approve request with worker keys
	rec = doPairReq(srv, http.MethodPost, "/api/v1/pair/approve", "127.0.0.1:40000", tok, nil, map[string]any{
		"request_id": reqID,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve failed: %d %s", rec.Code, rec.Body.String())
	}
	var appRes map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &appRes)
	if appRes["worker_key_count"] != float64(1) {
		t.Fatalf("expected worker_key_count=1, got %+v", appRes)
	}

	// 8. Claim succeeds once -> returns api_token + worker_keys
	rec = doPairReq(srv, http.MethodPost, "/api/v1/pair/claim", "100.64.0.42:40003", "", nil, map[string]any{
		"request_id":   reqID,
		"claim_secret": claimSecret,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("claim expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var claimed map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &claimed)
	wk, _ := claimed["worker_keys"].(map[string]any)
	if claimed["api_token"] != tok || wk["TEST_PAIR_WORKER_KEY"] != "sk-pair-secret-value" {
		t.Fatalf("unexpected claimed payload: %+v", claimed)
	}

	// 9. Second claim MUST return 410 Gone
	rec = doPairReq(srv, http.MethodPost, "/api/v1/pair/claim", "100.64.0.42:40003", "", nil, map[string]any{
		"request_id":   reqID,
		"claim_secret": claimSecret,
	})
	if rec.Code != http.StatusGone {
		t.Fatalf("2nd claim expected 410 Gone, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestPairingSecurityAndRevocation(t *testing.T) {
	srv, _ := newTestPairingServer(t, false)
	const tok = "admin-pair-token"
	cur := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	srv.nowFn = func() time.Time { return cur }

	// 1. 5 wrong PIN attempts -> instant 429 revocation
	rec := doPairReq(srv, http.MethodPost, "/api/v1/pair/start", "127.0.0.1:40000", tok, nil, map[string]any{})
	var s1 map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &s1)
	pin, _ := s1["pin"].(string)
	wrongPIN := "000-000"
	if pin == wrongPIN {
		wrongPIN = "111-111"
	}
	for i := 1; i <= 4; i++ {
		r := doPairReq(srv, http.MethodPost, "/api/v1/pair/request", "100.64.0.50:1234", "", nil, map[string]any{"pin": wrongPIN})
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i, r.Code)
		}
	}
	r5 := doPairReq(srv, http.MethodPost, "/api/v1/pair/request", "100.64.0.50:1234", "", nil, map[string]any{"pin": wrongPIN})
	if r5.Code != http.StatusTooManyRequests {
		t.Fatalf("5th wrong attempt expected 429 revocation, got %d", r5.Code)
	}
	// Session must now be gone even with the right PIN
	rAfter := doPairReq(srv, http.MethodPost, "/api/v1/pair/request", "100.64.0.50:1234", "", nil, map[string]any{"pin": pin})
	if rAfter.Code != http.StatusGone {
		t.Fatalf("expected 410 after revocation, got %d", rAfter.Code)
	}

	// 2. Expired PIN rejected with 410
	rec = doPairReq(srv, http.MethodPost, "/api/v1/pair/start", "127.0.0.1:40000", tok, nil, map[string]any{})
	var s2 map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &s2)
	cur = cur.Add(121 * time.Second)
	rExp := doPairReq(srv, http.MethodPost, "/api/v1/pair/request", "100.64.0.51:1234", "", nil, map[string]any{"pin": s2["pin"]})
	if rExp.Code != http.StatusGone {
		t.Fatalf("expired PIN expected 410, got %d", rExp.Code)
	}

	// 3. Deny -> claim returns 403
	rec = doPairReq(srv, http.MethodPost, "/api/v1/pair/start", "127.0.0.1:40000", tok, nil, map[string]any{})
	var s3 map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &s3)
	reqRec := doPairReq(srv, http.MethodPost, "/api/v1/pair/request", "100.64.0.52:1234", "", nil, map[string]any{"pin": s3["pin"]})
	var pr map[string]any
	_ = json.Unmarshal(reqRec.Body.Bytes(), &pr)
	denyRec := doPairReq(srv, http.MethodPost, "/api/v1/pair/deny", "127.0.0.1:40000", tok, nil, map[string]any{"request_id": pr["request_id"]})
	if denyRec.Code != http.StatusOK {
		t.Fatalf("deny failed: %d", denyRec.Code)
	}
	claimRec := doPairReq(srv, http.MethodPost, "/api/v1/pair/claim", "100.64.0.52:1234", "", nil, map[string]any{
		"request_id":   pr["request_id"],
		"claim_secret": pr["claim_secret"],
	})
	if claimRec.Code != http.StatusForbidden {
		t.Fatalf("denied claim expected 403, got %d", claimRec.Code)
	}

	// 4. Read-only Follower returns 405 on all pairing endpoints
	followerSrv, _ := newTestPairingServer(t, true)
	for _, ep := range []struct{ m, p string }{
		{http.MethodPost, "/api/v1/pair/start"},
		{http.MethodPost, "/api/v1/pair/request"},
		{http.MethodGet, "/api/v1/pair/status"},
		{http.MethodPost, "/api/v1/pair/approve"},
		{http.MethodPost, "/api/v1/pair/deny"},
		{http.MethodPost, "/api/v1/pair/cancel"},
		{http.MethodPost, "/api/v1/pair/claim"},
	} {
		rf := doPairReq(followerSrv, ep.m, ep.p, "127.0.0.1:40000", tok, nil, map[string]any{})
		if rf.Code != http.StatusMethodNotAllowed {
			t.Fatalf("follower %s %s expected 405, got %d", ep.m, ep.p, rf.Code)
		}
	}
}

func TestPairingTransportSecurityGuard(t *testing.T) {
	cases := []struct {
		name              string
		remoteAddr        string
		headers           map[string]string
		shareWorkerKeys   bool
		wantTransport     string
		wantEncrypted     bool
		wantApproveStatus int
		wantPublicWarn    bool
	}{
		{"loopback", "127.0.0.1:5001", nil, true, "loopback", true, http.StatusOK, false},
		{"tailscale-ipv4", "100.64.0.42:5001", nil, true, "tailscale", true, http.StatusOK, false},
		{"tailscale-ipv6", "[fd7a:115c:a1e0::1]:5001", nil, true, "tailscale", true, http.StatusOK, false},
		{"https-proxy", "127.0.0.1:5001", map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.9"}, true, "https", true, http.StatusOK, false},
		{"lan-plaintext-with-keys-blocked", "192.168.1.50:5001", nil, true, "lan_plaintext", false, http.StatusForbidden, false},
		{"lan-plaintext-no-keys-allowed", "192.168.1.50:5001", nil, false, "lan_plaintext", false, http.StatusOK, false},
		{"public-plaintext-with-keys-blocked", "203.0.113.10:5001", nil, true, "public_plaintext", false, http.StatusForbidden, true},
		{"public-plaintext-no-keys-blocked", "203.0.113.10:5001", nil, false, "public_plaintext", false, http.StatusForbidden, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newTestPairingServer(t, false)
			const tok = "admin-pair-token"

			startRec := doPairReq(srv, http.MethodPost, "/api/v1/pair/start", "127.0.0.1:40000", tok, nil, map[string]any{
				"share_worker_keys": tc.shareWorkerKeys,
			})
			var s map[string]any
			_ = json.Unmarshal(startRec.Body.Bytes(), &s)

			reqRec := doPairReq(srv, http.MethodPost, "/api/v1/pair/request", tc.remoteAddr, "", tc.headers, map[string]any{
				"pin":            s["pin"],
				"device_name":    tc.name,
				"requested_mode": "client",
			})
			if reqRec.Code != http.StatusAccepted {
				t.Fatalf("request failed: %d %s", reqRec.Code, reqRec.Body.String())
			}
			var pr map[string]any
			_ = json.Unmarshal(reqRec.Body.Bytes(), &pr)
			if pr["transport"] != tc.wantTransport || pr["encrypted_transport"] != tc.wantEncrypted {
				t.Fatalf("transport=%v encrypted=%v, want (%s, %v)", pr["transport"], pr["encrypted_transport"], tc.wantTransport, tc.wantEncrypted)
			}

			stRec := doPairReq(srv, http.MethodGet, "/api/v1/pair/status", "127.0.0.1:40000", tok, nil, nil)
			var st map[string]any
			_ = json.Unmarshal(stRec.Body.Bytes(), &st)
			if st["plaintext_public_warning"] != tc.wantPublicWarn {
				t.Fatalf("plaintext_public_warning=%v, want %v", st["plaintext_public_warning"], tc.wantPublicWarn)
			}

			appRec := doPairReq(srv, http.MethodPost, "/api/v1/pair/approve", "127.0.0.1:40000", tok, nil, map[string]any{
				"request_id":        pr["request_id"],
				"share_worker_keys": tc.shareWorkerKeys,
			})
			if appRec.Code != tc.wantApproveStatus {
				t.Fatalf("approve HTTP %d, want %d (body=%s)", appRec.Code, tc.wantApproveStatus, appRec.Body.String())
			}

			// Verify claim also enforces the Transport Guard even if an approved request is re-claimed over plaintext LAN
			if tc.wantApproveStatus == http.StatusOK && tc.shareWorkerKeys && tc.name == "tailscale-ipv4" {
				claimBad := doPairReq(srv, http.MethodPost, "/api/v1/pair/claim", "192.168.1.99:5002", "", nil, map[string]any{
					"request_id":   pr["request_id"],
					"claim_secret": pr["claim_secret"],
				})
				if claimBad.Code != http.StatusForbidden {
					t.Fatalf("claim over plaintext LAN with share_worker_keys expected 403, got %d", claimBad.Code)
				}
			}
		})
	}
}
