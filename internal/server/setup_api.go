package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/setup"
)

const bootstrapNonceTTL = 120 * time.Second

// IssueLocalBootstrapNonce generates a single-use 32-byte random hex nonce valid for 120s.
func (s *Server) IssueLocalBootstrapNonce() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate bootstrap nonce: %w", err)
	}
	nonce := hex.EncodeToString(buf)
	now := s.nowFn()
	exp := now.Add(bootstrapNonceTTL)

	s.nonceMu.Lock()
	defer s.nonceMu.Unlock()
	for k, v := range s.nonces {
		if now.After(v) {
			delete(s.nonces, k)
		}
	}
	s.nonces[nonce] = exp
	return nonce, nil
}

func (s *Server) consumeBootstrapNonce(nonce string) bool {
	n := strings.TrimSpace(nonce)
	if n == "" {
		return false
	}
	now := s.nowFn()
	s.nonceMu.Lock()
	defer s.nonceMu.Unlock()
	exp, ok := s.nonces[n]
	if !ok {
		return false
	}
	delete(s.nonces, n)
	return !now.After(exp)
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isAllowedLoopbackOrigin(origin string) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) checkLocalSetupBoundary(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	if !s.cfg.EnableLocalSetupAPI {
		writeError(w, http.StatusForbidden, "local setup API is disabled")
		return false
	}
	if !isLoopbackRemoteAddr(r.RemoteAddr) {
		writeError(w, http.StatusForbidden, "local setup API requires loopback connection (127.0.0.1 / ::1)")
		return false
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		writeError(w, http.StatusForbidden, "cross-site request rejected by anti-CSRF guard")
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !isAllowedLoopbackOrigin(origin) {
		writeError(w, http.StatusForbidden, "non-loopback Origin rejected by anti-CSRF guard")
		return false
	}
	return true
}

func (s *Server) requireLocalSetupAPI(allowUnauthState bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.checkLocalSetupBoundary(w, r) {
			return
		}
		if allowUnauthState {
			next(w, r)
			return
		}
		tok := s.APIToken()
		if provided, ok := extractBearerToken(r.Header.Get("Authorization")); ok && tok != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(tok)) == 1 {
			next(w, r)
			return
		}
		// Before initial setup, allow loopback requests carrying a valid single-use bootstrap nonce.
		if !s.IsInitialized() {
			if nonce := strings.TrimSpace(r.Header.Get("X-LLMMesh-Bootstrap-Nonce")); nonce != "" && s.consumeBootstrapNonce(nonce) {
				next(w, r)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="llmmesh"`)
		writeError(w, http.StatusUnauthorized, "unauthorized: valid Bearer token required")
	}
}

func (s *Server) effectiveConfigDir() (string, error) {
	return setup.ResolveConfigDir(s.cfg.ConfigDir)
}

func (s *Server) autostartConfig() setup.AutostartConfig {
	return setup.AutostartConfig{
		OverrideDir: s.cfg.AutostartDir,
		Executable:  s.cfg.DesktopExecutable,
		Args:        s.cfg.DesktopArgs,
	}
}

func (s *Server) handleAuthBootstrap(w http.ResponseWriter, r *http.Request) {
	if !s.checkLocalSetupBoundary(w, r) {
		return
	}
	var req struct {
		Nonce string `json:"nonce"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.consumeBootstrapNonce(req.Nonce) {
		writeError(w, http.StatusUnauthorized, "invalid, expired, or already-used bootstrap nonce")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":             s.APIToken(),
		"setup_api_enabled": true,
	})
}

func isLocalInterfaceIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ifaceIP net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ifaceIP = v.IP
		case *net.IPAddr:
			ifaceIP = v.IP
		}
		if ifaceIP != nil && ifaceIP.Equal(ip) {
			return true
		}
	}
	return false
}

func isSameOriginOrLoopbackEquiv(originURL *url.URL, reqHost string) bool {
	if originURL == nil || (originURL.Scheme != "http" && originURL.Scheme != "https") {
		return false
	}
	oHost := strings.ToLower(strings.TrimSpace(originURL.Host))
	rHost := strings.ToLower(strings.TrimSpace(reqHost))
	if oHost == "" || rHost == "" {
		return false
	}
	if oHost == rHost {
		return true
	}
	oName, oPort, oErr := net.SplitHostPort(oHost)
	if oErr != nil {
		oName = strings.Trim(oHost, "[]")
		oPort = ""
	} else {
		oName = strings.Trim(oName, "[]")
	}
	rName, rPort, rErr := net.SplitHostPort(rHost)
	if rErr != nil {
		rName = strings.Trim(rHost, "[]")
		rPort = ""
	} else {
		rName = strings.Trim(rName, "[]")
	}
	isLoop := func(h string) bool {
		if h == "localhost" {
			return true
		}
		ip := net.ParseIP(h)
		return ip != nil && ip.IsLoopback()
	}
	return oPort == rPort && isLoop(oName) && isLoop(rName)
}

func (s *Server) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Require non-simple custom header to force CORS preflight; llmmesh emits no CORS allow headers.
	if r.Header.Get("X-LLMMesh-UI") != "1" {
		writeError(w, http.StatusForbidden, "missing required X-LLMMesh-UI header")
		return
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" {
		writeError(w, http.StatusForbidden, "cross-site request rejected by anti-CSRF guard")
		return
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !isSameOriginOrLoopbackEquiv(u, r.Host) {
			writeError(w, http.StatusForbidden, "origin mismatch rejected by anti-CSRF guard")
			return
		}
	}

	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	remoteIP := net.ParseIP(strings.Trim(host, "[]"))

	scope := ""
	if s.cfg.EnableLocalSetupAPI && isLocalInterfaceIP(remoteIP) {
		scope = "local"
	} else if s.cfg.TrustTailscaleUI && remoteIP != nil && (setup.IsTailscaleIP(remoteIP) || isTailscaleIPv6(remoteIP)) {
		scope = "tailscale"
	}
	if scope == "" {
		writeError(w, http.StatusForbidden, "auto-session requires local loopback or trusted Tailscale UI access")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token":             s.APIToken(),
		"scope":             scope,
		"setup_api_enabled": s.cfg.EnableLocalSetupAPI && isLoopbackRemoteAddr(r.RemoteAddr),
	})
}

func (s *Server) isRequestAuthenticated(r *http.Request) bool {
	tok := s.APIToken()
	if tok == "" {
		return false
	}
	provided, ok := extractBearerToken(r.Header.Get("Authorization"))
	return ok && subtle.ConstantTimeCompare([]byte(provided), []byte(tok)) == 1
}

func (s *Server) isAddrOwnedBySelf(addr string) bool {
	target := strings.TrimSpace(addr)
	if target == "" {
		return false
	}
	return target == s.currentLocalListenAddr() || target == s.currentClusterListenAddr()
}

func (s *Server) probeBindPort(bindIP string, port int) (available bool, ownedBySelf bool, addr string, errMsg string) {
	addr = net.JoinHostPort(bindIP, strconv.Itoa(port))
	if s.isAddrOwnedBySelf(addr) {
		return true, true, addr, ""
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false, false, addr, err.Error()
	}
	_ = ln.Close()
	return true, false, addr, ""
}

func (s *Server) suggestDefaultPort(primaryBindIP string) (defaultPort int, port8480InUse bool, defaultPortInUse bool) {
	localPort := 0
	if localAddr := s.currentLocalListenAddr(); localAddr != "" {
		if _, pStr, err := net.SplitHostPort(localAddr); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
				localPort = p
			}
		}
	}
	avail8480, _, _, _ := s.probeBindPort(primaryBindIP, 8480)
	port8480InUse = !avail8480

	var candidates []int
	if localPort > 0 && localPort != 8480 {
		candidates = append(candidates, localPort)
	}
	candidates = append(candidates, 8480)
	for p := 8481; p <= 8490; p++ {
		candidates = append(candidates, p)
	}
	for _, p := range candidates {
		avail, _, _, _ := s.probeBindPort(primaryBindIP, p)
		if avail {
			return p, port8480InUse, false
		}
	}
	if localPort > 0 {
		return localPort, port8480InUse, true
	}
	return 8480, port8480InUse, true
}

func (s *Server) handleSetupState(w http.ResponseWriter, r *http.Request) {
	s.stateMu.RLock()
	initialized := s.initialized
	readOnly := s.readOnly
	followPrimary := s.followPrimary
	primaryURL := s.primaryURL
	clusterListen := s.clusterListenAddr
	localListen := s.localListenAddr
	s.stateMu.RUnlock()

	mode := "unconfigured"
	if initialized {
		if readOnly || followPrimary != "" {
			mode = "follower"
		} else {
			mode = "primary"
		}
	}
	listenAddr := clusterListen
	if listenAddr == "" {
		listenAddr = localListen
	}
	autostartEnabled, _, _ := setup.AutostartStatus(s.autostartConfig())
	candidates := setup.ListBindCandidates(setup.DetectLocalNetwork())
	primaryBindIP := "127.0.0.1"
	if len(candidates) > 0 && strings.TrimSpace(candidates[0].IP) != "" {
		primaryBindIP = candidates[0].IP
	}
	defaultPort, port8480InUse, defaultPortInUse := s.suggestDefaultPort(primaryBindIP)

	authenticated := s.isRequestAuthenticated(r)
	resp := map[string]any{
		"setup_api_enabled":   true,
		"authenticated":       authenticated,
		"initialized":         initialized,
		"mode":                mode,
		"bind_candidates":     candidates,
		"listen_addr":         listenAddr,
		"local_listen_addr":   localListen,
		"default_port":        defaultPort,
		"port_8480_in_use":    port8480InUse,
		"default_port_in_use": defaultPortInUse,
		"primary_url":         primaryURL,
		"autostart_enabled":   autostartEnabled,
		"version":             s.cfg.Version,
	}
	if authenticated {
		resp["clients"] = s.detectClientsStatus()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetupCheckPort(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BindIP string `json:"bind_ip"`
		Port   int    `json:"port"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		writeError(w, http.StatusBadRequest, "port must be 1..65535")
		return
	}
	bindMode := strings.TrimSpace(req.BindIP)
	if bindMode == "" {
		bindMode = "auto"
	}
	bindIP, _, err := setup.ResolveBindAddress(bindMode, setup.DetectLocalNetwork(), false)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	avail, owned, addr, errMsg := s.probeBindPort(bindIP, req.Port)
	writeJSON(w, http.StatusOK, map[string]any{
		"available":     avail,
		"owned_by_self": owned,
		"addr":          addr,
		"error":         errMsg,
	})
}

type scanCandidateView struct {
	Host            string            `json:"host"`
	Port            int               `json:"port"`
	Address         string            `json:"address"`
	TailscaleAddr   string            `json:"tailscale_address,omitempty"`
	Endpoint        string            `json:"endpoint"`
	Backend         model.BackendType `json:"backend"`
	ModelID         string            `json:"model_id,omitempty"`
	DetectedCtx     int               `json:"detected_ctx,omitempty"`
	DisableLoopback bool              `json:"disable_loopback"`
	AuthRequired    bool              `json:"auth_required"`
	Online          bool              `json:"online"`
	Status          string            `json:"status"`
	SuggestedNodeID string            `json:"suggested_node_id"`
	SuggestedRole   string            `json:"suggested_role"`
}

func (s *Server) handleSetupScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ExtraPorts []int `json:"extra_ports"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	ports := setup.MergeScanPorts(setup.DefaultScanPorts, req.ExtraPorts)
	netInfo := setup.DetectLocalNetwork()
	workers := setup.ScanLocalPorts(r.Context(), ports, netInfo, s.cfg.Hostname, setup.ScanTimeout)

	out := make([]scanCandidateView, 0, len(workers))
	for i, wk := range workers {
		roleAlias := fmt.Sprintf("local-%d", wk.Port)
		if i == 0 {
			roleAlias = "default"
		}
		out = append(out, scanCandidateView{
			Host:            wk.Host,
			Port:            wk.Port,
			Address:         wk.Node.Address,
			TailscaleAddr:   wk.Node.TailscaleAddress,
			Endpoint:        wk.Snapshot.Endpoint,
			Backend:         wk.Node.Backend,
			ModelID:         wk.Snapshot.ActiveModel,
			DetectedCtx:     wk.Snapshot.DetectedCtx,
			DisableLoopback: wk.Node.DisableLoopback,
			AuthRequired:    wk.AuthRequired,
			Online:          wk.Snapshot.Online,
			Status:          wk.Snapshot.Status,
			SuggestedNodeID: wk.Node.ID,
			SuggestedRole:   roleAlias,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"candidates": out})
}

type selectedNodeInput struct {
	Host            string `json:"host"`
	TailscaleAddr   string `json:"tailscale_address"`
	Port            int    `json:"port"`
	Backend         string `json:"backend"`
	DisableLoopback bool   `json:"disable_loopback"`
	AuthMode        string `json:"auth_mode"`
	APIKey          string `json:"api_key"`
	APIKeyEnv       string `json:"api_key_env"`
	NodeID          string `json:"node_id"`
	RoleAlias       string `json:"role_alias"`
	ModelID         string `json:"model_id"`
	DetectedCtx     int    `json:"detected_ctx"`
}

func (s *Server) handleSetupInitPrimary(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BindIP           string              `json:"bind_ip"`
		Port             int                 `json:"port"`
		SelectedNodes    []selectedNodeInput `json:"selected_nodes"`
		InstallAutostart bool                `json:"install_autostart"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Port == 0 {
		req.Port = 8480
	}
	if req.Port < 1 || req.Port > 65535 {
		writeError(w, http.StatusBadRequest, "port must be 1..65535")
		return
	}

	netInfo := setup.DetectLocalNetwork()
	bindMode := strings.TrimSpace(req.BindIP)
	if bindMode == "" {
		bindMode = "auto"
	}
	bindIP, advIP, err := setup.ResolveBindAddress(bindMode, netInfo, false)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	listenAddr := net.JoinHostPort(bindIP, strconv.Itoa(req.Port))
	primaryURL := "http://" + net.JoinHostPort(advIP, strconv.Itoa(req.Port))

	if avail, _, _, errMsg := s.probeBindPort(bindIP, req.Port); !avail {
		writeError(w, http.StatusConflict, fmt.Sprintf("cluster listen address %s is already in use: %s", listenAddr, errMsg))
		return
	}

	nodes := make([]model.Node, 0, len(req.SelectedNodes))
	roles := make([]model.Role, 0, len(req.SelectedNodes))
	hostPrefix := setup.SanitizeNodeID(s.cfg.Hostname)
	for i, sn := range req.SelectedNodes {
		if sn.Port < 1 || sn.Port > 65535 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("selected_nodes[%d]: invalid port %d", i, sn.Port))
			return
		}
		addr := strings.TrimSpace(sn.Host)
		if addr == "" {
			addr = advIP
		}
		tsAddr := strings.TrimSpace(sn.TailscaleAddr)
		if tsAddr == "" && setup.IsTailscaleIP(net.ParseIP(addr)) {
			tsAddr = addr
		}
		nodeID := strings.TrimSpace(sn.NodeID)
		if nodeID == "" {
			nodeID = fmt.Sprintf("%s-%d", hostPrefix, sn.Port)
		}
		authMode := strings.ToLower(strings.TrimSpace(sn.AuthMode))
		apiKey := strings.TrimSpace(sn.APIKey)
		apiKeyEnv := strings.TrimSpace(sn.APIKeyEnv)
		if apiKey != "" || apiKeyEnv != "" {
			authMode = "bearer"
		}
		if authMode == "" {
			authMode = "none"
		}
		backend := model.BackendType(strings.ToLower(strings.TrimSpace(sn.Backend)))
		if backend == "" {
			backend = model.BackendAuto
		}
		n := model.Node{
			ID:               nodeID,
			Name:             nodeID,
			Hostname:         s.cfg.Hostname,
			Scheme:           "http",
			Address:          addr,
			TailscaleAddress: tsAddr,
			Port:             sn.Port,
			APIPath:          "/v1",
			DisableLoopback:  sn.DisableLoopback,
			Backend:          backend,
			AuthMode:         authMode,
			APIKey:           apiKey,
			APIKeyEnv:        apiKeyEnv,
			Capabilities:     model.ModelCapabilities{ContextWindow: sn.DetectedCtx},
			Enabled:          true,
		}
		if err := model.NormalizeAndValidateNode(&n); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		nodes = append(nodes, n)

		if roleAlias := strings.TrimSpace(sn.RoleAlias); roleAlias != "" {
			role := model.Role{
				ID:           roleAlias,
				Name:         roleAlias,
				NodeID:       n.ID,
				ModelID:      strings.TrimSpace(sn.ModelID),
				Capabilities: model.ModelCapabilities{ContextWindow: sn.DetectedCtx},
				Priority:     (i + 1) * 10,
				Enabled:      true,
			}
			if err := model.NormalizeAndValidateRole(&role); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			roles = append(roles, role)
		}
	}

	configDir, err := s.effectiveConfigDir()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tok := s.APIToken()
	if tok == "" {
		tok, err = setup.GenerateAPIToken()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.SetAPIToken(tok)
	}

	if s.cfg.OnClusterConfigChanged != nil {
		if err := s.cfg.OnClusterConfigChanged(ClusterRuntimeUpdate{
			Mode:              "primary",
			ClusterListenAddr: listenAddr,
			PrimaryURL:        primaryURL,
			APIToken:          tok,
		}); err != nil {
			writeError(w, http.StatusConflict, fmt.Sprintf("bind cluster listener %s: %v", listenAddr, err))
			return
		}
	}

	credPath := setup.CredentialsPath(configDir)
	if err := setup.MergeWriteEnvFileAtomic(credPath, []string{"LLMMESH_API_TOKEN", "LLMMESH_PRIMARY_URL", "LLMMESH_SERVERS"}, map[string]string{
		"LLMMESH_API_TOKEN":   tok,
		"LLMMESH_PRIMARY_URL": primaryURL,
		"LLMMESH_SERVERS":     primaryURL,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if len(nodes) > 0 {
		if _, _, err := s.store.ImportSeed(model.SeedFile{Version: model.StateVersion, Nodes: nodes, Roles: roles}, false); err != nil {
			writeStoreError(w, err)
			return
		}
	} else {
		// Persist an empty valid state.json so subsequent restarts treat setup as initialized.
		if _, err := os.Stat(s.store.StatePath()); errors.Is(err, os.ErrNotExist) {
			raw, _, _, err := s.store.CanonicalStateBytes()
			if err == nil {
				_ = os.MkdirAll(s.store.DataDir(), 0o700)
				_ = os.WriteFile(s.store.StatePath(), raw, 0o600)
			}
		}
	}

	autostartChanged := false
	if req.InstallAutostart {
		if _, err := setup.SetAutostart(s.autostartConfig(), true); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		autostartChanged = true
	}

	s.stateMu.Lock()
	s.readOnly = false
	s.followPrimary = ""
	s.initialized = true
	s.primaryURL = primaryURL
	s.clusterListenAddr = listenAddr
	s.stateMu.Unlock()

	snaps := s.probeCluster(r.Context())
	online := 0
	for _, sn := range snaps {
		if sn.Online {
			online++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"mode":              "primary",
		"initialized":       true,
		"primary_url":       primaryURL,
		"listen_addr":       listenAddr,
		"credentials_path":  credPath,
		"token_preview":     setup.MaskToken(tok),
		"nodes_registered":  len(nodes),
		"nodes_online":      online,
		"autostart_enabled": autostartChanged,
	})
}

func (s *Server) handleSetupJoin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Invite           string `json:"invite"`
		Mode             string `json:"mode"` // worker | follower
		WorkerPort       int    `json:"worker_port"`
		NodeID           string `json:"node_id"`
		RoleAlias        string `json:"role_alias"`
		Backend          string `json:"backend"`
		WorkerAPIKey     string `json:"worker_api_key"`
		APIKeyEnv        string `json:"api_key_env"`
		BindIP           string `json:"bind_ip"`
		Port             int    `json:"port"`
		InstallAutostart bool   `json:"install_autostart"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	inv, err := setup.DecodeInvite(req.Invite)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "worker"
	}
	if mode != "worker" && mode != "follower" {
		writeError(w, http.StatusBadRequest, "mode must be worker or follower")
		return
	}

	var followerBindIP string
	var followerListenPort int
	var followerListenAddr string
	if mode == "follower" {
		followerListenPort = req.Port
		if followerListenPort == 0 {
			followerListenPort = 8480
		}
		if followerListenPort < 1 || followerListenPort > 65535 {
			writeError(w, http.StatusBadRequest, "port must be 1..65535")
			return
		}
		bindMode := strings.TrimSpace(req.BindIP)
		if bindMode == "" {
			bindMode = "auto"
		}
		followerBindIP, _, err = setup.ResolveBindAddress(bindMode, setup.DetectLocalNetwork(), false)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var avail bool
		var errMsg string
		avail, _, followerListenAddr, errMsg = s.probeBindPort(followerBindIP, followerListenPort)
		if !avail {
			writeError(w, http.StatusConflict, fmt.Sprintf("follower listen address %s is already in use: %s", followerListenAddr, errMsg))
			return
		}
	}

	configDir, err := s.effectiveConfigDir()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	joinBind := req.BindIP
	joinPort := req.Port
	if mode == "follower" {
		joinBind = followerBindIP
		joinPort = followerListenPort
	}

	var outBuf strings.Builder
	err = setup.RunJoin(r.Context(), setup.JoinOptions{
		InviteArg:    req.Invite,
		Mode:         mode,
		ConfigDir:    configDir,
		DataDir:      s.store.DataDir(),
		Bind:         joinBind,
		Port:         joinPort,
		WorkerPort:   req.WorkerPort,
		NodeID:       req.NodeID,
		Role:         req.RoleAlias,
		Backend:      req.Backend,
		APIKeyEnv:    req.APIKeyEnv,
		WorkerAPIKey: req.WorkerAPIKey,
		Hostname:     s.cfg.Hostname,
	}, &outBuf, &outBuf)
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "401") {
			status = http.StatusUnauthorized
		}
		writeError(w, status, err.Error())
		return
	}

	if req.InstallAutostart {
		if _, err := setup.SetAutostart(s.autostartConfig(), true); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	if mode == "follower" {
		// Reload mirrored state from disk into our live Store so UI immediately displays all nodes.
		if pulled, _, fErr := setup.FetchState(r.Context(), inv.Primary, inv.Token); fErr == nil {
			_, _, _ = s.store.ReplaceState(pulled)
		}

		s.SetAPIToken(inv.Token)
		s.stateMu.Lock()
		s.initialized = true
		s.primaryURL = inv.Primary
		s.clusterListenAddr = followerListenAddr
		s.stateMu.Unlock()

		s.StartOrRestartFollower(context.Background(), inv.Primary, inv.Token, defaultFollowInterval)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			s.probeCluster(ctx)
		}()
		if s.cfg.OnClusterConfigChanged != nil {
			if err := s.cfg.OnClusterConfigChanged(ClusterRuntimeUpdate{
				Mode:              "follower",
				ClusterListenAddr: followerListenAddr,
				PrimaryURL:        inv.Primary,
				APIToken:          inv.Token,
			}); err != nil {
				writeError(w, http.StatusConflict, fmt.Sprintf("bind follower listener %s: %v", followerListenAddr, err))
				return
			}
		}
	} else {
		// Worker mode: persist credentials pointing to Primary so Doctor / Connect OMP work seamlessly.
		credPath := setup.CredentialsPath(configDir)
		_ = setup.MergeWriteEnvFileAtomic(credPath, []string{"LLMMESH_API_TOKEN", "LLMMESH_PRIMARY_URL", "LLMMESH_SERVERS"}, map[string]string{
			"LLMMESH_API_TOKEN":   inv.Token,
			"LLMMESH_PRIMARY_URL": inv.Primary,
			"LLMMESH_SERVERS":     inv.Primary,
		})
		s.SetAPIToken(inv.Token)
		s.stateMu.Lock()
		s.initialized = true
		s.primaryURL = inv.Primary
		s.stateMu.Unlock()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"mode":          mode,
		"initialized":   true,
		"primary_url":   inv.Primary,
		"session_token": inv.Token,
		"summary":       strings.TrimSpace(outBuf.String()),
	})
}

func (s *Server) handleSetupInvite(w http.ResponseWriter, _ *http.Request) {
	configDir, err := s.effectiveConfigDir()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	envMap, err := setup.ReadEnvFile(setup.CredentialsPath(configDir))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	primary := strings.TrimSpace(envMap["LLMMESH_PRIMARY_URL"])
	if primary == "" {
		primary = s.currentPrimaryURL()
	}
	tok := strings.TrimSpace(envMap["LLMMESH_API_TOKEN"])
	if tok == "" {
		tok = s.APIToken()
	}
	inv, err := setup.EncodeInvite(primary, tok)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("cannot build invite: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"invite":      inv,
		"primary_url": primary,
	})
}

func (s *Server) handleSetupPairRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PrimaryURL    string `json:"primary_url"`
		PIN           string `json:"pin"`
		DeviceName    string `json:"device_name"`
		RequestedMode string `json:"requested_mode"`
		WorkerPort    int    `json:"worker_port"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	primaryURL := strings.TrimRight(strings.TrimSpace(req.PrimaryURL), "/")
	if primaryURL == "" {
		writeError(w, http.StatusBadRequest, "primary_url is required")
		return
	}
	if !strings.HasPrefix(primaryURL, "http://") && !strings.HasPrefix(primaryURL, "https://") {
		primaryURL = "http://" + primaryURL
	}
	deviceName := strings.TrimSpace(req.DeviceName)
	if deviceName == "" {
		deviceName = s.cfg.Hostname
	}
	res, code, err := setup.SubmitPairRequest(r.Context(), primaryURL, req.PIN, deviceName, req.RequestedMode, req.WorkerPort)
	if err != nil {
		status := code
		if status < 400 || status > 599 {
			status = http.StatusBadGateway
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"primary_url":              primaryURL,
		"request_id":               res.RequestID,
		"claim_secret":             res.ClaimSecret,
		"status":                   res.Status,
		"expires_at":               res.ExpiresAt,
		"transport":                res.Transport,
		"encrypted_transport":      res.EncryptedTransport,
		"plaintext_public_warning": res.PlaintextPublicWarning,
	})
}

func (s *Server) handleSetupPairComplete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PrimaryURL       string `json:"primary_url"`
		RequestID        string `json:"request_id"`
		ClaimSecret      string `json:"claim_secret"`
		Mode             string `json:"mode"` // worker | follower | client
		WorkerPort       int    `json:"worker_port"`
		NodeID           string `json:"node_id"`
		RoleAlias        string `json:"role_alias"`
		Backend          string `json:"backend"`
		WorkerAPIKey     string `json:"worker_api_key"`
		APIKeyEnv        string `json:"api_key_env"`
		BindIP           string `json:"bind_ip"`
		Port             int    `json:"port"`
		InstallAutostart bool   `json:"install_autostart"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	primaryURL := strings.TrimRight(strings.TrimSpace(req.PrimaryURL), "/")
	if primaryURL == "" || strings.TrimSpace(req.RequestID) == "" || strings.TrimSpace(req.ClaimSecret) == "" {
		writeError(w, http.StatusBadRequest, "primary_url, request_id, and claim_secret are required")
		return
	}
	if !strings.HasPrefix(primaryURL, "http://") && !strings.HasPrefix(primaryURL, "https://") {
		primaryURL = "http://" + primaryURL
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "client"
	}
	if mode != "worker" && mode != "follower" && mode != "client" {
		writeError(w, http.StatusBadRequest, "mode must be worker, follower, or client")
		return
	}

	claim, code, err := setup.PollPairClaimOnce(r.Context(), primaryURL, req.RequestID, req.ClaimSecret)
	if err != nil {
		status := code
		if status < 400 || status > 599 {
			status = http.StatusBadGateway
		}
		writeError(w, status, err.Error())
		return
	}
	if code == http.StatusAccepted || claim.Status == "pending" {
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "pending"})
		return
	}

	effectivePrimary := strings.TrimRight(strings.TrimSpace(claim.PrimaryURL), "/")
	if effectivePrimary == "" {
		effectivePrimary = primaryURL
	}
	configDir, err := s.effectiveConfigDir()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if err := setup.PersistPairedCredentials(configDir, effectivePrimary, effectivePrimary, claim.APIToken, claim.WorkerKeys); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if mode == "client" {
		if req.InstallAutostart {
			if _, err := setup.SetAutostart(s.autostartConfig(), true); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		s.SetAPIToken(claim.APIToken)
		s.stateMu.Lock()
		s.initialized = true
		s.primaryURL = effectivePrimary
		s.stateMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":             "approved",
			"mode":               "client",
			"initialized":        true,
			"primary_url":        effectivePrimary,
			"session_token":      claim.APIToken,
			"synced_worker_keys": len(claim.WorkerKeys),
		})
		return
	}

	var followerBindIP string
	var followerListenPort int
	var followerListenAddr string
	if mode == "follower" {
		followerListenPort = req.Port
		if followerListenPort == 0 {
			followerListenPort = 8480
		}
		if followerListenPort < 1 || followerListenPort > 65535 {
			writeError(w, http.StatusBadRequest, "port must be 1..65535")
			return
		}
		bindMode := strings.TrimSpace(req.BindIP)
		if bindMode == "" {
			bindMode = "auto"
		}
		followerBindIP, _, err = setup.ResolveBindAddress(bindMode, setup.DetectLocalNetwork(), false)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var avail bool
		var errMsg string
		avail, _, followerListenAddr, errMsg = s.probeBindPort(followerBindIP, followerListenPort)
		if !avail {
			writeError(w, http.StatusConflict, fmt.Sprintf("follower listen address %s is already in use: %s", followerListenAddr, errMsg))
			return
		}
	}

	var outBuf strings.Builder
	err = setup.RunJoin(r.Context(), setup.JoinOptions{
		Primary:      effectivePrimary,
		Token:        claim.APIToken,
		Mode:         mode,
		ConfigDir:    configDir,
		DataDir:      s.store.DataDir(),
		Bind:         followerBindIP,
		Port:         followerListenPort,
		WorkerPort:   req.WorkerPort,
		NodeID:       req.NodeID,
		Role:         req.RoleAlias,
		Backend:      req.Backend,
		APIKeyEnv:    req.APIKeyEnv,
		WorkerAPIKey: req.WorkerAPIKey,
		Hostname:     s.cfg.Hostname,
	}, &outBuf, &outBuf)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if req.InstallAutostart {
		if _, err := setup.SetAutostart(s.autostartConfig(), true); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	s.SetAPIToken(claim.APIToken)
	s.stateMu.Lock()
	s.initialized = true
	s.primaryURL = effectivePrimary
	if mode == "follower" {
		s.clusterListenAddr = followerListenAddr
	}
	s.stateMu.Unlock()

	if mode == "follower" {
		if pulled, _, fErr := setup.FetchState(r.Context(), effectivePrimary, claim.APIToken); fErr == nil {
			_, _, _ = s.store.ReplaceState(pulled)
		}
		s.StartOrRestartFollower(context.Background(), effectivePrimary, claim.APIToken, defaultFollowInterval)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			s.probeCluster(ctx)
		}()
		if s.cfg.OnClusterConfigChanged != nil {
			if err := s.cfg.OnClusterConfigChanged(ClusterRuntimeUpdate{
				Mode:              "follower",
				ClusterListenAddr: followerListenAddr,
				PrimaryURL:        effectivePrimary,
				APIToken:          claim.APIToken,
			}); err != nil {
				writeError(w, http.StatusConflict, fmt.Sprintf("bind follower listener %s: %v", followerListenAddr, err))
				return
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":             "approved",
		"mode":               mode,
		"initialized":        true,
		"primary_url":        effectivePrimary,
		"session_token":      claim.APIToken,
		"synced_worker_keys": len(claim.WorkerKeys),
		"summary":            strings.TrimSpace(outBuf.String()),
	})
}

func (s *Server) detectClientsStatus() setup.ClientsStatus {
	configDir, _ := s.effectiveConfigDir()
	activeRoles := 0
	for _, r := range s.store.ListRoles() {
		if r.Enabled {
			activeRoles++
		}
	}
	return setup.DetectClientsStatus(setup.ClientStatusOptions{
		ConfigDir:       configDir,
		OMPDir:          s.cfg.OMPDir,
		PiDir:           s.cfg.PiDir,
		OpenCodeConfig:  s.cfg.OpenCodeConfigPath,
		ActiveRoleCount: activeRoles,
	})
}

func (s *Server) handleSetupClients(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.detectClientsStatus())
}

func (s *Server) handleSetupConnectPi(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Transport      string `json:"transport"`
		PiDir          string `json:"pi_dir"`
		IncludeSecrets *bool  `json:"include_secrets"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	configDir, err := s.effectiveConfigDir()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	piDir := strings.TrimSpace(req.PiDir)
	if piDir == "" {
		piDir = s.cfg.PiDir
	}
	includeSecrets := true
	if req.IncludeSecrets != nil {
		includeSecrets = *req.IncludeSecrets
	}
	serverOverride := ""
	if primary := s.currentPrimaryURL(); primary == "" {
		if localAddr := s.currentLocalListenAddr(); localAddr != "" {
			serverOverride = "http://" + localAddr
		}
	}
	res, err := setup.ConnectPi(setup.ConnectOptions{
		Target:         "pi",
		Server:         serverOverride,
		Token:          s.APIToken(),
		ConfigDir:      configDir,
		Transport:      req.Transport,
		PiDir:          piDir,
		IncludeSecrets: includeSecrets,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSetupConnectOpenCode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Transport      string `json:"transport"`
		OpenCodeConfig string `json:"opencode_config"`
		IncludeSecrets *bool  `json:"include_secrets"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	configDir, err := s.effectiveConfigDir()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ocPath := strings.TrimSpace(req.OpenCodeConfig)
	if ocPath == "" {
		ocPath = s.cfg.OpenCodeConfigPath
	}
	includeSecrets := true
	if req.IncludeSecrets != nil {
		includeSecrets = *req.IncludeSecrets
	}
	serverOverride := ""
	if primary := s.currentPrimaryURL(); primary == "" {
		if localAddr := s.currentLocalListenAddr(); localAddr != "" {
			serverOverride = "http://" + localAddr
		}
	}
	res, err := setup.ConnectOpenCode(r.Context(), setup.ConnectOptions{
		Target:         "opencode",
		Server:         serverOverride,
		Token:          s.APIToken(),
		ConfigDir:      configDir,
		Transport:      req.Transport,
		OpenCodeConfig: ocPath,
		IncludeSecrets: includeSecrets,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSetupConnectOMP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Transport string `json:"transport"`
		OMPDir    string `json:"omp_dir"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	configDir, err := s.effectiveConfigDir()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ompDir := strings.TrimSpace(req.OMPDir)
	if ompDir == "" {
		ompDir = s.cfg.OMPDir
	}
	serverOverride := ""
	if primary := s.currentPrimaryURL(); primary == "" {
		if localAddr := s.currentLocalListenAddr(); localAddr != "" {
			serverOverride = "http://" + localAddr
		}
	}
	res, err := setup.ConnectOMP(setup.ConnectOptions{
		Target:    "omp",
		Server:    serverOverride,
		Token:     s.APIToken(),
		ConfigDir: configDir,
		Transport: req.Transport,
		OMPDir:    ompDir,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSetupDoctor(w http.ResponseWriter, r *http.Request) {
	configDir, err := s.effectiveConfigDir()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	serverOverride := ""
	envMap, _ := setup.ReadEnvFile(setup.CredentialsPath(configDir))
	if strings.TrimSpace(envMap["LLMMESH_SERVERS"]) == "" && strings.TrimSpace(envMap["LLMMESH_PRIMARY_URL"]) == "" {
		if localAddr := s.currentLocalListenAddr(); localAddr != "" {
			serverOverride = "http://" + localAddr
		}
	}
	report, err := setup.RunDoctorReport(r.Context(), setup.DoctorOptions{
		Server:         serverOverride,
		Token:          s.APIToken(),
		ConfigDir:      configDir,
		OMPDir:         s.cfg.OMPDir,
		PiDir:          s.cfg.PiDir,
		OpenCodeConfig: s.cfg.OpenCodeConfigPath,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleSetupGetAutostart(w http.ResponseWriter, _ *http.Request) {
	enabled, path, err := setup.AutostartStatus(s.autostartConfig())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": enabled,
		"path":    path,
	})
}

func (s *Server) handleSetupSetAutostart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	path, err := setup.SetAutostart(s.autostartConfig(), req.Enabled)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": req.Enabled,
		"path":    path,
	})
}
