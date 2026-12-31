package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/setup"
)

const (
	pairSessionTTL        = 120 * time.Second
	pairMaxFailedAttempts = 5
	pairIPRateWindow      = 60 * time.Second
	pairIPRateMax         = 10

	errRefuseWorkerKeysPlaintext = "Refusing to transfer worker API keys over plaintext non-Tailscale HTTP; use Tailscale or HTTPS/TLS reverse proxy"
	errRefusePublicPlaintext     = "Refusing to transfer credentials over plaintext public HTTP; use Tailscale or HTTPS/TLS reverse proxy"
)

var tailscaleIPv6Prefix = func() *net.IPNet {
	_, n, err := net.ParseCIDR("fd7a:115c:a1e0::/48")
	if err != nil {
		panic(err)
	}
	return n
}()

var ipv6ULAPrefix = func() *net.IPNet {
	_, n, err := net.ParseCIDR("fc00::/7")
	if err != nil {
		panic(err)
	}
	return n
}()

func isTailscaleIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return false
	}
	return tailscaleIPv6Prefix.Contains(ip)
}

func isPrivateIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return false
	}
	return ipv6ULAPrefix.Contains(ip) || ip.IsLinkLocalUnicast()
}

// classifyPairingTransport classifies the transport security of an incoming pairing request.
// Returns (remoteIP, transport, encrypted).
// transport is one of: "loopback", "tailscale", "https", "lan_plaintext", "public_plaintext".
func classifyPairingTransport(r *http.Request) (remoteIP string, transport string, encrypted bool) {
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	remoteIP = host
	ip := net.ParseIP(host)

	if r.TLS != nil {
		return remoteIP, "https", true
	}
	if ip != nil && ip.IsLoopback() {
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
				first := strings.TrimSpace(strings.Split(xff, ",")[0])
				if first != "" {
					remoteIP = first
				}
			}
			return remoteIP, "https", true
		}
		return remoteIP, "loopback", true
	}
	if ip != nil && (setup.IsTailscaleIP(ip) || isTailscaleIPv6(ip)) {
		return remoteIP, "tailscale", true
	}
	if ip != nil && (setup.IsPrivateLANIP(ip) || isPrivateIPv6(ip) || ip.IsLinkLocalUnicast()) {
		return remoteIP, "lan_plaintext", false
	}
	return remoteIP, "public_plaintext", false
}

func normalizePairingPIN(raw string) string {
	var b strings.Builder
	for _, ch := range raw {
		if ch >= '0' && ch <= '9' {
			b.WriteRune(ch)
		}
	}
	return b.String()
}

func generatePairingPIN() (display string, digits string, err error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", "", fmt.Errorf("generate pairing PIN: %w", err)
	}
	digits = fmt.Sprintf("%06d", n.Int64())
	display = digits[:3] + "-" + digits[3:]
	return display, digits, nil
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

type pairClaimPayload struct {
	PrimaryURL string
	APIToken   string
	WorkerKeys map[string]string
	ShareKeys  bool
}

type pairPendingRequest struct {
	ID                 string
	ClaimSecret        string
	DeviceName         string
	RemoteIP           string
	Transport          string
	EncryptedTransport bool
	RequestedMode      string
	WorkerPort         int
	Status             string // pending | approved | denied
	CreatedAt          time.Time
	Payload            *pairClaimPayload
}

type pairSession struct {
	ID              string
	PINDisplay      string
	PINDigits       string
	ShareWorkerKeys bool
	PrimaryURL      string
	CreatedAt       time.Time
	ExpiresAt       time.Time
	FailedAttempts  int
	Requests        map[string]*pairPendingRequest
}

type pairingManager struct {
	mu      sync.Mutex
	session *pairSession
	ipHits  map[string][]time.Time
}

func newPairingManager() *pairingManager {
	return &pairingManager{
		ipHits: make(map[string][]time.Time),
	}
}

func (pm *pairingManager) allowIPRateLocked(ip string, now time.Time) bool {
	if ip == "" {
		ip = "unknown"
	}
	cutoff := now.Add(-pairIPRateWindow)
	prev := pm.ipHits[ip]
	var kept []time.Time
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= pairIPRateMax {
		pm.ipHits[ip] = kept
		return false
	}
	pm.ipHits[ip] = append(kept, now)
	return true
}

func (pm *pairingManager) pruneExpiredLocked(now time.Time) {
	if pm.session != nil && now.After(pm.session.ExpiresAt) {
		pm.session = nil
	}
	cutoff := now.Add(-pairIPRateWindow)
	for ip, hits := range pm.ipHits {
		var kept []time.Time
		for _, ts := range hits {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(pm.ipHits, ip)
		} else {
			pm.ipHits[ip] = kept
		}
	}
}

func (s *Server) inferPrimaryURL(r *http.Request) string {
	if p := s.currentPrimaryURL(); p != "" {
		return p
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}
	if addr := s.currentClusterListenAddr(); addr != "" {
		return scheme + "://" + addr
	}
	if host := strings.TrimSpace(r.Host); host != "" {
		return scheme + "://" + host
	}
	if addr := s.currentLocalListenAddr(); addr != "" {
		return scheme + "://" + addr
	}
	return "http://127.0.0.1:8480"
}

func (s *Server) resolveClusterWorkerKeys() map[string]string {
	out := make(map[string]string)
	for _, n := range s.store.ListNodes() {
		if !strings.EqualFold(strings.TrimSpace(n.AuthMode), "bearer") {
			continue
		}
		keyName := strings.TrimSpace(n.APIKeyEnv)
		val := ""
		if keyName != "" {
			val = strings.TrimSpace(os.Getenv(keyName))
		}
		if val == "" {
			val = strings.TrimSpace(n.APIKey)
		}
		if val == "" {
			continue
		}
		if keyName == "" {
			sanitized := strings.ToUpper(strings.ReplaceAll(setup.SanitizeNodeID(n.ID), "-", "_"))
			keyName = "LLMMESH_NODE_" + sanitized + "_API_KEY"
		}
		out[keyName] = val
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) handlePairStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		ShareWorkerKeys bool   `json:"share_worker_keys"`
		PrimaryURL      string `json:"primary_url"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	sessionID, err := randomHex(12)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate session id")
		return
	}
	pinDisplay, pinDigits, err := generatePairingPIN()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	primaryURL := strings.TrimRight(strings.TrimSpace(req.PrimaryURL), "/")
	if primaryURL == "" {
		primaryURL = s.inferPrimaryURL(r)
	}
	now := s.nowFn().UTC()
	exp := now.Add(pairSessionTTL)

	s.pair.mu.Lock()
	s.pair.session = &pairSession{
		ID:              sessionID,
		PINDisplay:      pinDisplay,
		PINDigits:       pinDigits,
		ShareWorkerKeys: req.ShareWorkerKeys,
		PrimaryURL:      primaryURL,
		CreatedAt:       now,
		ExpiresAt:       exp,
		Requests:        make(map[string]*pairPendingRequest),
	}
	s.pair.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"session_id":          sessionID,
		"pin":                 pinDisplay,
		"expires_at":          exp,
		"ttl_seconds":         int(pairSessionTTL.Seconds()),
		"share_worker_keys":   req.ShareWorkerKeys,
		"max_failed_attempts": pairMaxFailedAttempts,
		"primary_url":         primaryURL,
	})
}

func (s *Server) handlePairRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		PIN           string `json:"pin"`
		DeviceName    string `json:"device_name"`
		RequestedMode string `json:"requested_mode"`
		WorkerPort    int    `json:"worker_port"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	remoteIP, transport, encrypted := classifyPairingTransport(r)
	digits := normalizePairingPIN(req.PIN)
	if len(digits) != 6 {
		writeError(w, http.StatusBadRequest, "pairing PIN must contain 6 digits")
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.RequestedMode))
	if mode == "" {
		mode = "client"
	}
	switch mode {
	case "worker", "follower", "client":
	default:
		writeError(w, http.StatusBadRequest, "requested_mode must be worker, follower, or client")
		return
	}
	deviceName := strings.TrimSpace(req.DeviceName)
	if deviceName == "" {
		deviceName = "unknown-device"
	}
	if len(deviceName) > 80 {
		deviceName = deviceName[:80]
	}

	now := s.nowFn().UTC()
	s.pair.mu.Lock()
	defer s.pair.mu.Unlock()
	s.pair.pruneExpiredLocked(now)

	if !s.pair.allowIPRateLocked(remoteIP, now) {
		writeError(w, http.StatusTooManyRequests, "too many pairing attempts from this IP; wait before retrying")
		return
	}

	sess := s.pair.session
	if sess == nil {
		writeError(w, http.StatusGone, "no active pairing session (expired or canceled)")
		return
	}

	if subtle.ConstantTimeCompare([]byte(digits), []byte(sess.PINDigits)) != 1 {
		sess.FailedAttempts++
		if sess.FailedAttempts >= pairMaxFailedAttempts {
			s.pair.session = nil
			writeError(w, http.StatusTooManyRequests, "pairing session revoked after too many incorrect PIN attempts")
			return
		}
		writeError(w, http.StatusUnauthorized, fmt.Sprintf("invalid pairing PIN (%d attempts remaining)", pairMaxFailedAttempts-sess.FailedAttempts))
		return
	}

	reqID, err := randomHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate request id")
		return
	}
	claimSecret, err := randomHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate claim secret")
		return
	}

	sess.Requests[reqID] = &pairPendingRequest{
		ID:                 reqID,
		ClaimSecret:        claimSecret,
		DeviceName:         deviceName,
		RemoteIP:           remoteIP,
		Transport:          transport,
		EncryptedTransport: encrypted,
		RequestedMode:      mode,
		WorkerPort:         req.WorkerPort,
		Status:             "pending",
		CreatedAt:          now,
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"request_id":               reqID,
		"claim_secret":             claimSecret,
		"status":                   "pending",
		"expires_at":               sess.ExpiresAt,
		"transport":                transport,
		"encrypted_transport":      encrypted,
		"plaintext_public_warning": transport == "public_plaintext",
	})
}

func (s *Server) handlePairStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	now := s.nowFn().UTC()

	s.pair.mu.Lock()
	s.pair.pruneExpiredLocked(now)
	sess := s.pair.session
	if sess == nil {
		s.pair.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"active":                   false,
			"plaintext_public_warning": false,
			"requests":                 []any{},
		})
		return
	}

	remaining := int(sess.ExpiresAt.Sub(now).Seconds())
	if remaining < 0 {
		remaining = 0
	}
	publicWarn := false
	reqList := make([]*pairPendingRequest, 0, len(sess.Requests))
	for _, pr := range sess.Requests {
		if pr.Transport == "public_plaintext" {
			publicWarn = true
		}
		reqList = append(reqList, pr)
	}
	sort.Slice(reqList, func(i, j int) bool {
		return reqList[i].CreatedAt.Before(reqList[j].CreatedAt)
	})

	views := make([]map[string]any, 0, len(reqList))
	for _, pr := range reqList {
		// NEVER include ClaimSecret or Payload in status responses.
		views = append(views, map[string]any{
			"request_id":               pr.ID,
			"device_name":              pr.DeviceName,
			"remote_ip":                pr.RemoteIP,
			"transport":                pr.Transport,
			"encrypted_transport":      pr.EncryptedTransport,
			"plaintext_public_warning": pr.Transport == "public_plaintext",
			"requested_mode":           pr.RequestedMode,
			"worker_port":              pr.WorkerPort,
			"status":                   pr.Status,
			"created_at":               pr.CreatedAt,
		})
	}
	resp := map[string]any{
		"active":                   true,
		"session_id":               sess.ID,
		"pin":                      sess.PINDisplay,
		"expires_at":               sess.ExpiresAt,
		"remaining_seconds":        remaining,
		"failed_attempts":          sess.FailedAttempts,
		"max_failed_attempts":      pairMaxFailedAttempts,
		"share_worker_keys":        sess.ShareWorkerKeys,
		"primary_url":              sess.PrimaryURL,
		"plaintext_public_warning": publicWarn,
		"requests":                 views,
	}
	s.pair.mu.Unlock()

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePairApprove(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		RequestID       string `json:"request_id"`
		ShareWorkerKeys *bool  `json:"share_worker_keys"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	reqID := strings.TrimSpace(req.RequestID)
	if reqID == "" {
		writeError(w, http.StatusBadRequest, "request_id is required")
		return
	}

	now := s.nowFn().UTC()
	s.pair.mu.Lock()
	defer s.pair.mu.Unlock()
	s.pair.pruneExpiredLocked(now)

	sess := s.pair.session
	if sess == nil {
		writeError(w, http.StatusGone, "no active pairing session")
		return
	}
	pr, ok := sess.Requests[reqID]
	if !ok {
		writeError(w, http.StatusNotFound, "pairing request not found")
		return
	}
	if pr.Status != "pending" {
		writeError(w, http.StatusConflict, fmt.Sprintf("pairing request is already %s", pr.Status))
		return
	}

	effectiveShare := sess.ShareWorkerKeys
	if req.ShareWorkerKeys != nil {
		effectiveShare = *req.ShareWorkerKeys
	}

	// Hard Transport Guard: block plaintext public HTTP entirely, and block worker keys on any unencrypted HTTP.
	if pr.Transport == "public_plaintext" {
		writeError(w, http.StatusForbidden, errRefusePublicPlaintext)
		return
	}
	if effectiveShare && !pr.EncryptedTransport {
		writeError(w, http.StatusForbidden, errRefuseWorkerKeysPlaintext)
		return
	}

	var workerKeys map[string]string
	if effectiveShare {
		workerKeys = s.resolveClusterWorkerKeys()
	}

	pr.Status = "approved"
	pr.Payload = &pairClaimPayload{
		PrimaryURL: sess.PrimaryURL,
		APIToken:   s.APIToken(),
		WorkerKeys: workerKeys,
		ShareKeys:  effectiveShare,
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "approved",
		"request_id":        pr.ID,
		"share_worker_keys": effectiveShare,
		"worker_key_count":  len(workerKeys),
	})
}

func (s *Server) handlePairDeny(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		RequestID string `json:"request_id"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	reqID := strings.TrimSpace(req.RequestID)
	if reqID == "" {
		writeError(w, http.StatusBadRequest, "request_id is required")
		return
	}

	now := s.nowFn().UTC()
	s.pair.mu.Lock()
	defer s.pair.mu.Unlock()
	s.pair.pruneExpiredLocked(now)

	if s.pair.session == nil {
		writeError(w, http.StatusGone, "no active pairing session")
		return
	}
	pr, ok := s.pair.session.Requests[reqID]
	if !ok {
		writeError(w, http.StatusNotFound, "pairing request not found")
		return
	}
	pr.Status = "denied"
	pr.Payload = nil

	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "denied",
		"request_id": pr.ID,
	})
}

func (s *Server) handlePairCancel(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.pair.mu.Lock()
	s.pair.session = nil
	s.pair.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"status": "canceled"})
}

func (s *Server) handlePairClaim(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		RequestID   string `json:"request_id"`
		ClaimSecret string `json:"claim_secret"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	reqID := strings.TrimSpace(req.RequestID)
	secret := strings.TrimSpace(req.ClaimSecret)
	if reqID == "" || secret == "" {
		writeError(w, http.StatusBadRequest, "request_id and claim_secret are required")
		return
	}

	_, claimTransport, claimEncrypted := classifyPairingTransport(r)
	now := s.nowFn().UTC()

	s.pair.mu.Lock()
	defer s.pair.mu.Unlock()
	s.pair.pruneExpiredLocked(now)

	sess := s.pair.session
	if sess == nil {
		writeError(w, http.StatusGone, "pairing session expired or already consumed")
		return
	}
	pr, ok := sess.Requests[reqID]
	if !ok {
		writeError(w, http.StatusGone, "pairing request expired or already consumed")
		return
	}
	if subtle.ConstantTimeCompare([]byte(secret), []byte(pr.ClaimSecret)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid claim_secret")
		return
	}

	if claimTransport == "public_plaintext" {
		writeError(w, http.StatusForbidden, errRefusePublicPlaintext)
		return
	}

	switch pr.Status {
	case "pending":
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":     "pending",
			"request_id": pr.ID,
			"expires_at": sess.ExpiresAt,
		})
	case "denied":
		delete(sess.Requests, pr.ID)
		writeError(w, http.StatusForbidden, "pairing request denied by Primary")
	case "approved":
		payload := pr.Payload
		if payload == nil {
			delete(sess.Requests, pr.ID)
			writeError(w, http.StatusGone, "pairing claim already consumed")
			return
		}
		if payload.ShareKeys && !claimEncrypted {
			writeError(w, http.StatusForbidden, errRefuseWorkerKeysPlaintext)
			return
		}
		// One-time claim: immediately destroy request AND active session.
		pr.Payload = nil
		delete(sess.Requests, pr.ID)
		s.pair.session = nil

		out := map[string]any{
			"status":      "approved",
			"primary_url": payload.PrimaryURL,
			"api_token":   payload.APIToken,
		}
		if len(payload.WorkerKeys) > 0 {
			out["worker_keys"] = payload.WorkerKeys
		}
		writeJSON(w, http.StatusOK, out)
	default:
		writeError(w, http.StatusGone, "pairing request no longer valid")
	}
}
