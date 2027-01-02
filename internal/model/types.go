package model

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

const StateVersion = 1

// BackendType identifies an inference server implementation.
type BackendType string

const (
	BackendAuto     BackendType = "auto"
	BackendLlamaCpp BackendType = "llamacpp"
	BackendVLLM     BackendType = "vllm"
	BackendOMLX     BackendType = "omlx"
	BackendOllama   BackendType = "ollama"
	BackendOpenAI   BackendType = "openai"
	BackendUnknown  BackendType = "unknown"
)

// TransportMode selects how non-local node addresses are resolved.
type TransportMode string

const (
	TransportAuto      TransportMode = "auto"
	TransportLAN       TransportMode = "lan"
	TransportTailscale TransportMode = "tailscale"
)

// ModelCapabilities describes model parameters and client compatibility hints.
type ModelCapabilities struct {
	ContextWindow  int            `json:"context_window,omitempty" yaml:"context_window,omitempty"`
	MaxTokens      int            `json:"max_tokens,omitempty" yaml:"max_tokens,omitempty"`
	Reasoning      *bool          `json:"reasoning,omitempty" yaml:"reasoning,omitempty"`
	SupportsTools  *bool          `json:"supports_tools,omitempty" yaml:"supports_tools,omitempty"`
	Input          []string       `json:"input,omitempty" yaml:"input,omitempty"`
	Thinking       map[string]any `json:"thinking,omitempty" yaml:"thinking,omitempty"`
	Compat         map[string]any `json:"compat,omitempty" yaml:"compat,omitempty"`
	SamplingPreset map[string]any `json:"sampling_preset,omitempty" yaml:"sampling_preset,omitempty"`
}

// ModeProfile defines an allowlisted set of systemd units to stop and start
// when switching a node into a named operating mode (e.g., coding, vision, idle).
type ModeProfile struct {
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	StopUnits   []string `json:"stop_units,omitempty" yaml:"stop_units,omitempty"`
	StartUnits  []string `json:"start_units,omitempty" yaml:"start_units,omitempty"`
}

// ModeControl configures opt-in, allowlisted SSH systemd mode switching for a node.
type ModeControl struct {
	Enabled         bool                   `json:"enabled" yaml:"enabled"`
	SSHUser         string                 `json:"ssh_user,omitempty" yaml:"ssh_user,omitempty"`
	SSHHost         string                 `json:"ssh_host,omitempty" yaml:"ssh_host,omitempty"`
	SSHPort         int                    `json:"ssh_port,omitempty" yaml:"ssh_port,omitempty"`
	SSHIdentityFile string                 `json:"ssh_identity_file,omitempty" yaml:"ssh_identity_file,omitempty"`
	StrictHostKey   string                 `json:"strict_host_key,omitempty" yaml:"strict_host_key,omitempty"`
	UseSudo         bool                   `json:"use_sudo,omitempty" yaml:"use_sudo,omitempty"`
	AllowedUnits    []string               `json:"allowed_units,omitempty" yaml:"allowed_units,omitempty"`
	Modes           map[string]ModeProfile `json:"modes,omitempty" yaml:"modes,omitempty"`
}

// RuntimeControl configures opt-in, allowlisted context & slot tuning with service restart.
type RuntimeControl struct {
	Enabled             bool   `json:"enabled" yaml:"enabled"`
	Driver              string `json:"driver" yaml:"driver"`
	Unit                string `json:"unit" yaml:"unit"`
	EnvFile             string `json:"env_file,omitempty" yaml:"env_file,omitempty"`
	StateDir            string `json:"state_dir,omitempty" yaml:"state_dir,omitempty"`
	ModelKey            string `json:"model_key,omitempty" yaml:"model_key,omitempty"`
	CtxEnvVar           string `json:"ctx_env_var,omitempty" yaml:"ctx_env_var,omitempty"`
	ParallelEnvVar      string `json:"parallel_env_var,omitempty" yaml:"parallel_env_var,omitempty"`
	MinCtx              int    `json:"min_ctx,omitempty" yaml:"min_ctx,omitempty"`
	MaxCtx              int    `json:"max_ctx,omitempty" yaml:"max_ctx,omitempty"`
	MinSlots            int    `json:"min_slots,omitempty" yaml:"min_slots,omitempty"`
	MaxSlots            int    `json:"max_slots,omitempty" yaml:"max_slots,omitempty"`
	RequireConfirmation bool   `json:"require_confirmation,omitempty" yaml:"require_confirmation,omitempty"`
	WarningNote         string `json:"warning_note,omitempty" yaml:"warning_note,omitempty"`
	SSHUser             string `json:"ssh_user,omitempty" yaml:"ssh_user,omitempty"`
	SSHHost             string `json:"ssh_host,omitempty" yaml:"ssh_host,omitempty"`
	SSHPort             int    `json:"ssh_port,omitempty" yaml:"ssh_port,omitempty"`
	SSHIdentityFile     string `json:"ssh_identity_file,omitempty" yaml:"ssh_identity_file,omitempty"`
	StrictHostKey       string `json:"strict_host_key,omitempty" yaml:"strict_host_key,omitempty"`
	UseSudo             bool   `json:"use_sudo,omitempty" yaml:"use_sudo,omitempty"`
}

// ResourceProbe configures optional read-only SSH overrides for on-demand GPU/RAM/Swap inspection.
type ResourceProbe struct {
	SSHUser         string `json:"ssh_user,omitempty" yaml:"ssh_user,omitempty"`
	SSHHost         string `json:"ssh_host,omitempty" yaml:"ssh_host,omitempty"`
	SSHPort         int    `json:"ssh_port,omitempty" yaml:"ssh_port,omitempty"`
	SSHIdentityFile string `json:"ssh_identity_file,omitempty" yaml:"ssh_identity_file,omitempty"`
	StrictHostKey   string `json:"strict_host_key,omitempty" yaml:"strict_host_key,omitempty"`
	OS              string `json:"os,omitempty" yaml:"os,omitempty"`
}

// Node represents a single LLM inference endpoint on a cluster machine.
type Node struct {
	ID               string            `json:"id" yaml:"id"`
	Name             string            `json:"name" yaml:"name"`
	Hostname         string            `json:"hostname" yaml:"hostname"`
	HostAliases      []string          `json:"host_aliases,omitempty" yaml:"host_aliases,omitempty"`
	Scheme           string            `json:"scheme,omitempty" yaml:"scheme,omitempty"`
	Address          string            `json:"address" yaml:"address"`
	TailscaleAddress string            `json:"tailscale_address,omitempty" yaml:"tailscale_address,omitempty"`
	Port             int               `json:"port" yaml:"port"`
	APIPath          string            `json:"api_path,omitempty" yaml:"api_path,omitempty"`
	DisableLoopback  bool              `json:"disable_loopback,omitempty" yaml:"disable_loopback,omitempty"`
	LoopbackHost     string            `json:"loopback_host,omitempty" yaml:"loopback_host,omitempty"`
	Backend          BackendType       `json:"backend,omitempty" yaml:"backend,omitempty"`
	AuthMode         string            `json:"auth_mode,omitempty" yaml:"auth_mode,omitempty"`
	APIKey           string            `json:"api_key,omitempty" yaml:"api_key,omitempty"`
	APIKeyEnv        string            `json:"api_key_env,omitempty" yaml:"api_key_env,omitempty"`
	Hardware         string            `json:"hardware,omitempty" yaml:"hardware,omitempty"`
	Tags             []string          `json:"tags,omitempty" yaml:"tags,omitempty"`
	Capabilities     ModelCapabilities `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
	Enabled          bool              `json:"enabled" yaml:"enabled"`
	ModeControl      *ModeControl      `json:"mode_control,omitempty" yaml:"mode_control,omitempty"`
	RuntimeControl   *RuntimeControl   `json:"runtime_control,omitempty" yaml:"runtime_control,omitempty"`
	ResourceProbe    *ResourceProbe    `json:"resource_probe,omitempty" yaml:"resource_probe,omitempty"`
	Notes            string            `json:"notes,omitempty" yaml:"notes,omitempty"`
	CreatedAt        time.Time         `json:"created_at,omitempty" yaml:"created_at,omitempty"`
	UpdatedAt        time.Time         `json:"updated_at,omitempty" yaml:"updated_at,omitempty"`
}

// Role maps a logical workload role (e.g., primary-coder, fast-autocomplete)
// to a target Node and optional pinned model ID.
type Role struct {
	ID              string            `json:"id" yaml:"id"`
	Name            string            `json:"name" yaml:"name"`
	Description     string            `json:"description,omitempty" yaml:"description,omitempty"`
	NodeID          string            `json:"node_id" yaml:"node_id"`
	FallbackNodeIDs []string          `json:"fallback_node_ids,omitempty" yaml:"fallback_node_ids,omitempty"`
	ModelID         string            `json:"model_id,omitempty" yaml:"model_id,omitempty"`
	ModelName       string            `json:"model_name,omitempty" yaml:"model_name,omitempty"`
	ProviderName    string            `json:"provider_name,omitempty" yaml:"provider_name,omitempty"`
	API             string            `json:"api,omitempty" yaml:"api,omitempty"`
	Capabilities    ModelCapabilities `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
	Priority        int               `json:"priority,omitempty" yaml:"priority,omitempty"`
	Enabled         bool              `json:"enabled" yaml:"enabled"`
	CreatedAt       time.Time         `json:"created_at,omitempty" yaml:"created_at,omitempty"`
	UpdatedAt       time.Time         `json:"updated_at,omitempty" yaml:"updated_at,omitempty"`
}

// ProbedModel represents a model discovered dynamically on a live backend.
type ProbedModel struct {
	ID            string `json:"id"`
	Name          string `json:"name,omitempty"`
	OwnedBy       string `json:"owned_by,omitempty"`
	ContextWindow int    `json:"context_window,omitempty"`
	MaxTokens     int    `json:"max_tokens,omitempty"`
	Quantization  string `json:"quantization,omitempty"`
	ParameterSize string `json:"parameter_size,omitempty"`
	Format        string `json:"format,omitempty"`
	Loaded        bool   `json:"loaded"`
}

// ProbeSnapshot holds transient live health and model telemetry for a node.
// ProbeSnapshots MUST live strictly in RAM and MUST NEVER be written to state.json.
type ProbeSnapshot struct {
	NodeID          string        `json:"node_id"`
	Online          bool          `json:"online"`
	Status          string        `json:"status"` // online, degraded, offline, disabled, unknown
	DetectedBackend BackendType   `json:"detected_backend"`
	ServerVersion   string        `json:"server_version,omitempty"`
	LatencyMs       int64         `json:"latency_ms"`
	DetectedCtx     int           `json:"detected_ctx,omitempty"`
	Models          []ProbedModel `json:"models,omitempty"`
	ActiveModel     string        `json:"active_model,omitempty"`
	SlotsTotal      int           `json:"slots_total,omitempty"`
	SlotsBusy       int           `json:"slots_busy,omitempty"`
	VRAMUsedMB      int64         `json:"vram_used_mb,omitempty"`
	VRAMTotalMB     int64         `json:"vram_total_mb,omitempty"`
	Endpoint        string        `json:"endpoint,omitempty"`
	Error           string        `json:"error,omitempty"`
	CheckedAt       time.Time     `json:"checked_at"`
}

// StateFile is the on-disk schema for $LLMMESH_DATA_DIR/state.json.
// It stores ONLY static topology config (nodes and roles); never live probe data.
type StateFile struct {
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
	Nodes     []Node    `json:"nodes"`
	Roles     []Role    `json:"roles"`
}

// SeedFile is the YAML/JSON import schema for bootstrapping a cluster.
type SeedFile struct {
	Version int    `json:"version,omitempty" yaml:"version,omitempty"`
	Nodes   []Node `json:"nodes" yaml:"nodes"`
	Roles   []Role `json:"roles,omitempty" yaml:"roles,omitempty"`
}

var (
	idPattern          = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	envVarPattern      = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)
	systemdUnitPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9@_.-]{0,127}\.service$`)
	launchdLabelPat    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	safeAbsPathPat     = regexp.MustCompile(`^/[a-zA-Z0-9._/-]+$`)
	sshUserPattern     = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
	sshHostPattern     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.:_-]{0,252}$`)
	modeNamePattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

// NormalizeAndValidateNode applies defaults and validates a Node definition.
func NormalizeAndValidateNode(n *Node) error {
	if n == nil {
		return fmt.Errorf("node is nil")
	}
	n.ID = strings.TrimSpace(n.ID)
	if !idPattern.MatchString(n.ID) {
		return fmt.Errorf("invalid node id %q: must match %s", n.ID, idPattern.String())
	}
	n.Name = strings.TrimSpace(n.Name)
	if n.Name == "" {
		n.Name = n.ID
	}
	n.Hostname = strings.TrimSpace(n.Hostname)
	if n.Hostname == "" {
		return fmt.Errorf("node %q: hostname is required", n.ID)
	}
	n.Address = strings.TrimSpace(n.Address)
	n.TailscaleAddress = strings.TrimSpace(n.TailscaleAddress)
	if n.Address == "" && n.TailscaleAddress == "" {
		return fmt.Errorf("node %q: at least one of address or tailscale_address is required", n.ID)
	}
	if n.Address != "" && !isValidHostOrIP(n.Address) {
		return fmt.Errorf("node %q: invalid address %q", n.ID, n.Address)
	}
	if n.TailscaleAddress != "" && !isValidHostOrIP(n.TailscaleAddress) {
		return fmt.Errorf("node %q: invalid tailscale_address %q", n.ID, n.TailscaleAddress)
	}
	n.LoopbackHost = strings.TrimSpace(n.LoopbackHost)
	if n.LoopbackHost != "" && !isValidHostOrIP(n.LoopbackHost) {
		return fmt.Errorf("node %q: invalid loopback_host %q", n.ID, n.LoopbackHost)
	}
	if n.Port < 1 || n.Port > 65535 {
		return fmt.Errorf("node %q: port %d out of range (1..65535)", n.ID, n.Port)
	}
	n.Scheme = strings.ToLower(strings.TrimSpace(n.Scheme))
	if n.Scheme == "" {
		n.Scheme = "http"
	}
	if n.Scheme != "http" && n.Scheme != "https" {
		return fmt.Errorf("node %q: scheme must be http or https, got %q", n.ID, n.Scheme)
	}
	n.APIPath = strings.TrimSpace(n.APIPath)
	if n.APIPath == "" {
		n.APIPath = "/v1"
	}
	if !strings.HasPrefix(n.APIPath, "/") {
		n.APIPath = "/" + n.APIPath
	}
	n.APIPath = strings.TrimRight(n.APIPath, "/")
	if n.APIPath == "" {
		n.APIPath = "/v1"
	}

	n.Backend = BackendType(strings.ToLower(strings.TrimSpace(string(n.Backend))))
	if n.Backend == "" {
		n.Backend = BackendAuto
	}
	switch n.Backend {
	case BackendAuto, BackendLlamaCpp, BackendVLLM, BackendOMLX, BackendOllama, BackendOpenAI:
	default:
		return fmt.Errorf("node %q: unsupported backend %q", n.ID, n.Backend)
	}

	n.APIKey = strings.TrimSpace(n.APIKey)
	if strings.ContainsAny(n.APIKey, "\r\n") {
		return fmt.Errorf("node %q: api_key must not contain newlines", n.ID)
	}
	n.AuthMode = strings.ToLower(strings.TrimSpace(n.AuthMode))
	if n.AuthMode == "" {
		if n.APIKey != "" {
			n.AuthMode = "bearer"
		} else {
			n.AuthMode = "none"
		}
	}
	if n.AuthMode != "none" && n.AuthMode != "bearer" {
		return fmt.Errorf("node %q: auth_mode must be none or bearer, got %q", n.ID, n.AuthMode)
	}
	if n.AuthMode == "none" {
		n.APIKey = ""
	}
	n.APIKeyEnv = strings.TrimSpace(n.APIKeyEnv)
	if n.AuthMode == "bearer" && n.APIKeyEnv != "" && !envVarPattern.MatchString(n.APIKeyEnv) {
		return fmt.Errorf("node %q: api_key_env %q must be a valid environment variable name", n.ID, n.APIKeyEnv)
	}

	if n.ModeControl != nil {
		if err := ValidateModeControl(n.ID, n.ModeControl); err != nil {
			return err
		}
	}
	if n.RuntimeControl != nil {
		if err := ValidateRuntimeControl(n.ID, n.RuntimeControl); err != nil {
			return err
		}
	}
	if n.ResourceProbe != nil {
		if err := ValidateResourceProbe(n.ID, n.ResourceProbe); err != nil {
			return err
		}
	}
	return nil
}

// ValidateModeControl ensures opt-in SSH systemctl configuration only uses safe allowlisted values.
func ValidateModeControl(nodeID string, mc *ModeControl) error {
	if mc == nil {
		return nil
	}
	mc.SSHUser = strings.TrimSpace(mc.SSHUser)
	if mc.SSHUser != "" && !sshUserPattern.MatchString(mc.SSHUser) {
		return fmt.Errorf("node %q: invalid ssh_user %q", nodeID, mc.SSHUser)
	}
	mc.SSHHost = strings.TrimSpace(mc.SSHHost)
	if mc.SSHHost != "" && !isValidHostOrIP(mc.SSHHost) {
		return fmt.Errorf("node %q: invalid ssh_host %q", nodeID, mc.SSHHost)
	}
	if mc.SSHPort == 0 {
		mc.SSHPort = 22
	}
	if mc.SSHPort < 1 || mc.SSHPort > 65535 {
		return fmt.Errorf("node %q: ssh_port %d out of range", nodeID, mc.SSHPort)
	}
	mc.StrictHostKey = strings.ToLower(strings.TrimSpace(mc.StrictHostKey))
	if mc.StrictHostKey == "" {
		mc.StrictHostKey = "yes"
	}
	switch mc.StrictHostKey {
	case "yes", "accept-new":
	default:
		return fmt.Errorf("node %q: strict_host_key must be 'yes' or 'accept-new', got %q", nodeID, mc.StrictHostKey)
	}

	allowed := make(map[string]struct{}, len(mc.AllowedUnits))
	for i, u := range mc.AllowedUnits {
		u = strings.TrimSpace(u)
		if !systemdUnitPattern.MatchString(u) {
			return fmt.Errorf("node %q: invalid allowed systemd unit %q", nodeID, u)
		}
		mc.AllowedUnits[i] = u
		allowed[u] = struct{}{}
	}
	for modeName, prof := range mc.Modes {
		if !modeNamePattern.MatchString(modeName) {
			return fmt.Errorf("node %q: invalid mode name %q", nodeID, modeName)
		}
		for _, u := range prof.StopUnits {
			if _, ok := allowed[u]; !ok {
				return fmt.Errorf("node %q: mode %q stop unit %q is not in allowed_units", nodeID, modeName, u)
			}
		}
		for _, u := range prof.StartUnits {
			if _, ok := allowed[u]; !ok {
				return fmt.Errorf("node %q: mode %q start unit %q is not in allowed_units", nodeID, modeName, u)
			}
		}
	}
	return nil
}

// NormalizeAndValidateRole applies defaults and validates a Role definition.
func NormalizeAndValidateRole(r *Role) error {
	if r == nil {
		return fmt.Errorf("role is nil")
	}
	r.ID = strings.TrimSpace(r.ID)
	if !idPattern.MatchString(r.ID) {
		return fmt.Errorf("invalid role id %q: must match %s", r.ID, idPattern.String())
	}
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		r.Name = r.ID
	}
	r.NodeID = strings.TrimSpace(r.NodeID)
	if !idPattern.MatchString(r.NodeID) {
		return fmt.Errorf("role %q: invalid node_id %q", r.ID, r.NodeID)
	}
	r.ProviderName = strings.TrimSpace(r.ProviderName)
	if r.ProviderName != "" && !idPattern.MatchString(r.ProviderName) {
		return fmt.Errorf("role %q: invalid provider_name %q", r.ID, r.ProviderName)
	}
	r.API = strings.TrimSpace(r.API)
	if r.API == "" {
		r.API = "openai-completions"
	}
	seenFB := make(map[string]struct{}, len(r.FallbackNodeIDs))
	cleanedFB := make([]string, 0, len(r.FallbackNodeIDs))
	for _, fb := range r.FallbackNodeIDs {
		fb = strings.TrimSpace(fb)
		if fb == "" {
			continue
		}
		if !idPattern.MatchString(fb) {
			return fmt.Errorf("role %q: invalid fallback_node_id %q", r.ID, fb)
		}
		if fb == r.NodeID {
			return fmt.Errorf("role %q: fallback_node_id %q cannot equal primary node_id", r.ID, fb)
		}
		if _, dup := seenFB[fb]; dup {
			continue
		}
		seenFB[fb] = struct{}{}
		cleanedFB = append(cleanedFB, fb)
	}
	r.FallbackNodeIDs = cleanedFB
	return nil
}

// ValidateRuntimeControl applies safe defaults and validates opt-in context/slot tuning config.
func ValidateRuntimeControl(nodeID string, rc *RuntimeControl) error {
	if rc == nil {
		return nil
	}
	rc.Driver = strings.ToLower(strings.TrimSpace(rc.Driver))
	if rc.Driver != "llamacpp_systemd" && rc.Driver != "omlx_launchd" {
		return fmt.Errorf("node %q: runtime_control driver must be 'llamacpp_systemd' or 'omlx_launchd', got %q", nodeID, rc.Driver)
	}
	rc.Unit = strings.TrimSpace(rc.Unit)
	rc.EnvFile = strings.TrimSpace(rc.EnvFile)
	rc.StateDir = strings.TrimSpace(rc.StateDir)
	rc.ModelKey = strings.TrimSpace(rc.ModelKey)
	if hasControlChars(rc.ModelKey) {
		return fmt.Errorf("node %q: runtime_control model_key must not contain control characters", nodeID)
	}
	rc.WarningNote = strings.TrimSpace(rc.WarningNote)
	rc.CtxEnvVar = strings.TrimSpace(rc.CtxEnvVar)
	if rc.CtxEnvVar == "" {
		rc.CtxEnvVar = "LLAMA_CTX_SIZE"
	}
	if !envVarPattern.MatchString(rc.CtxEnvVar) {
		return fmt.Errorf("node %q: runtime_control ctx_env_var %q is invalid", nodeID, rc.CtxEnvVar)
	}
	rc.ParallelEnvVar = strings.TrimSpace(rc.ParallelEnvVar)
	if rc.ParallelEnvVar == "" {
		rc.ParallelEnvVar = "LLAMA_PARALLEL"
	}
	if !envVarPattern.MatchString(rc.ParallelEnvVar) {
		return fmt.Errorf("node %q: runtime_control parallel_env_var %q is invalid", nodeID, rc.ParallelEnvVar)
	}

	switch rc.Driver {
	case "llamacpp_systemd":
		if !IsValidSystemdUnit(rc.Unit) {
			return fmt.Errorf("node %q: runtime_control unit %q must be a valid systemd .service unit", nodeID, rc.Unit)
		}
		if !IsSafeAbsPath(rc.EnvFile) {
			return fmt.Errorf("node %q: runtime_control env_file %q must be a safe absolute path", nodeID, rc.EnvFile)
		}
	case "omlx_launchd":
		if !IsValidLaunchdLabel(rc.Unit) {
			return fmt.Errorf("node %q: runtime_control unit %q must be a valid launchd label", nodeID, rc.Unit)
		}
		if !IsSafeAbsPath(rc.StateDir) {
			return fmt.Errorf("node %q: runtime_control state_dir %q must be a safe absolute path", nodeID, rc.StateDir)
		}
	}

	if rc.MinCtx == 0 {
		rc.MinCtx = 4096
	}
	if rc.MaxCtx == 0 {
		rc.MaxCtx = 262144
	}
	if rc.MinCtx < 256 || rc.MaxCtx < rc.MinCtx {
		return fmt.Errorf("node %q: runtime_control ctx bounds invalid (%d..%d)", nodeID, rc.MinCtx, rc.MaxCtx)
	}
	if rc.MinSlots == 0 {
		rc.MinSlots = 1
	}
	if rc.MaxSlots == 0 {
		rc.MaxSlots = 16
	}
	if rc.MinSlots < 1 || rc.MaxSlots < rc.MinSlots || rc.MaxSlots > 256 {
		return fmt.Errorf("node %q: runtime_control slots bounds invalid (%d..%d)", nodeID, rc.MinSlots, rc.MaxSlots)
	}

	rc.SSHUser = strings.TrimSpace(rc.SSHUser)
	rc.SSHHost = strings.TrimSpace(rc.SSHHost)
	rc.SSHIdentityFile = strings.TrimSpace(rc.SSHIdentityFile)
	rc.StrictHostKey = strings.ToLower(strings.TrimSpace(rc.StrictHostKey))
	if err := validateSSHFields(nodeID, "runtime_control", &rc.SSHUser, &rc.SSHHost, &rc.SSHPort, &rc.SSHIdentityFile, &rc.StrictHostKey); err != nil {
		return err
	}
	return nil
}

// ValidateResourceProbe validates optional read-only SSH settings for on-demand resource inspection.
func ValidateResourceProbe(nodeID string, rp *ResourceProbe) error {
	if rp == nil {
		return nil
	}
	rp.OS = strings.ToLower(strings.TrimSpace(rp.OS))
	switch rp.OS {
	case "", "auto", "linux", "darwin":
	default:
		return fmt.Errorf("node %q: resource_probe os must be auto, linux, or darwin, got %q", nodeID, rp.OS)
	}
	rp.SSHUser = strings.TrimSpace(rp.SSHUser)
	rp.SSHHost = strings.TrimSpace(rp.SSHHost)
	rp.SSHIdentityFile = strings.TrimSpace(rp.SSHIdentityFile)
	rp.StrictHostKey = strings.ToLower(strings.TrimSpace(rp.StrictHostKey))
	return validateSSHFields(nodeID, "resource_probe", &rp.SSHUser, &rp.SSHHost, &rp.SSHPort, &rp.SSHIdentityFile, &rp.StrictHostKey)
}

func validateSSHFields(nodeID, section string, user, host *string, port *int, identityFile, strictHostKey *string) error {
	if *user != "" && !sshUserPattern.MatchString(*user) {
		return fmt.Errorf("node %q: %s invalid ssh_user %q", nodeID, section, *user)
	}
	if *host != "" && !isValidHostOrIP(*host) {
		return fmt.Errorf("node %q: %s invalid ssh_host %q", nodeID, section, *host)
	}
	if *port == 0 {
		*port = 22
	}
	if *port < 1 || *port > 65535 {
		return fmt.Errorf("node %q: %s ssh_port %d out of range", nodeID, section, *port)
	}
	if *identityFile != "" && !IsSafeAbsPath(*identityFile) {
		return fmt.Errorf("node %q: %s ssh_identity_file %q must be a safe absolute path", nodeID, section, *identityFile)
	}
	if *strictHostKey == "" {
		*strictHostKey = "yes"
	}
	switch *strictHostKey {
	case "yes", "accept-new":
	default:
		return fmt.Errorf("node %q: %s strict_host_key must be 'yes' or 'accept-new', got %q", nodeID, section, *strictHostKey)
	}
	return nil
}

// IsValidSystemdUnit returns true if unit is a safe systemd .service unit name.
func IsValidSystemdUnit(unit string) bool {
	return systemdUnitPattern.MatchString(unit)
}

// IsValidLaunchdLabel returns true if label is a safe macOS launchd job label.
func IsValidLaunchdLabel(label string) bool {
	return launchdLabelPat.MatchString(label)
}

// IsSafeAbsPath returns true if p is an absolute POSIX path containing only safe characters and no ".." segments.
func IsSafeAbsPath(p string) bool {
	if !safeAbsPathPat.MatchString(p) {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isValidHostOrIP(h string) bool {
	if h == "" || strings.HasPrefix(h, "-") || strings.ContainsAny(h, " \t\r\n/\\@;|$`\"'") {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return true
	}
	return sshHostPattern.MatchString(h)
}

// CloneCapabilities deep-copies ModelCapabilities.
func CloneCapabilities(c ModelCapabilities) ModelCapabilities {
	out := c
	if c.Reasoning != nil {
		v := *c.Reasoning
		out.Reasoning = &v
	}
	if c.SupportsTools != nil {
		v := *c.SupportsTools
		out.SupportsTools = &v
	}
	if len(c.Input) > 0 {
		out.Input = append([]string(nil), c.Input...)
	}
	if c.Thinking != nil {
		out.Thinking = cloneAnyMap(c.Thinking)
	}
	if c.Compat != nil {
		out.Compat = cloneAnyMap(c.Compat)
	}
	if c.SamplingPreset != nil {
		out.SamplingPreset = cloneAnyMap(c.SamplingPreset)
	}
	return out
}

// CloneNode deep-copies a Node.
func CloneNode(n Node) Node {
	out := n
	if len(n.HostAliases) > 0 {
		out.HostAliases = append([]string(nil), n.HostAliases...)
	}
	if len(n.Tags) > 0 {
		out.Tags = append([]string(nil), n.Tags...)
	}
	out.Capabilities = CloneCapabilities(n.Capabilities)
	if n.ModeControl != nil {
		mc := *n.ModeControl
		if len(n.ModeControl.AllowedUnits) > 0 {
			mc.AllowedUnits = append([]string(nil), n.ModeControl.AllowedUnits...)
		}
		if n.ModeControl.Modes != nil {
			mc.Modes = make(map[string]ModeProfile, len(n.ModeControl.Modes))
			for k, p := range n.ModeControl.Modes {
				cp := p
				if len(p.StopUnits) > 0 {
					cp.StopUnits = append([]string(nil), p.StopUnits...)
				}
				if len(p.StartUnits) > 0 {
					cp.StartUnits = append([]string(nil), p.StartUnits...)
				}
				mc.Modes[k] = cp
			}
		}
		out.ModeControl = &mc
	}
	if n.RuntimeControl != nil {
		rc := *n.RuntimeControl
		out.RuntimeControl = &rc
	}
	if n.ResourceProbe != nil {
		rp := *n.ResourceProbe
		out.ResourceProbe = &rp
	}
	return out
}

// RedactNodeSecrets returns a deep copy of n with inline api_key removed.
func RedactNodeSecrets(n Node) Node {
	out := CloneNode(n)
	out.APIKey = ""
	return out
}

// CloneRole deep-copies a Role.
func CloneRole(r Role) Role {
	out := r
	if len(r.FallbackNodeIDs) > 0 {
		out.FallbackNodeIDs = append([]string(nil), r.FallbackNodeIDs...)
	}
	out.Capabilities = CloneCapabilities(r.Capabilities)
	return out
}

// CloneSnapshot deep-copies a ProbeSnapshot.
func CloneSnapshot(s ProbeSnapshot) ProbeSnapshot {
	out := s
	if len(s.Models) > 0 {
		out.Models = append([]ProbedModel(nil), s.Models...)
	}
	return out
}

func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneAny(v)
	}
	return out
}

func cloneAny(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return cloneAnyMap(tv)
	case []any:
		cp := make([]any, len(tv))
		for i, item := range tv {
			cp[i] = cloneAny(item)
		}
		return cp
	default:
		return v
	}
}
