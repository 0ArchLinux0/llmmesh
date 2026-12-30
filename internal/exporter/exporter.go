package exporter

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

// ResolveOptions controls host-aware endpoint resolution.
type ResolveOptions struct {
	CallerHostname  string
	Transport       model.TransportMode
	DisableLoopback bool
}

// ResolvedEndpoint describes the direct zero-proxy URL a client should call.
type ResolvedEndpoint struct {
	BaseURL       string `json:"base_url"`
	Scheme        string `json:"scheme"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	APIPath       string `json:"api_path"`
	IsLoopback    bool   `json:"is_loopback"`
	Hops          int    `json:"hops"`      // 0 for 127.0.0.1 loopback, 1 for LAN/Tailscale direct
	TransportUsed string `json:"transport"` // loopback, lan, tailscale
}

// ResolvedFallback describes a failover endpoint for a role.
type ResolvedFallback struct {
	NodeID       string            `json:"node_id"`
	NodeHostname string            `json:"node_hostname"`
	Endpoint     ResolvedEndpoint  `json:"endpoint"`
	Online       bool              `json:"online"`
	Backend      model.BackendType `json:"backend"`
	LatencyMs    int64             `json:"latency_ms"`
}

// ResolvedModel represents a concrete model entry for export.
type ResolvedModel struct {
	ID           string                  `json:"id"`
	Name         string                  `json:"name"`
	Capabilities model.ModelCapabilities `json:"capabilities"`
}

// ResolvedRole combines static Role/Node config, host-aware endpoint resolution,
// and live RAM probe telemetry.
type ResolvedRole struct {
	Role         model.Role              `json:"role"`
	Node         model.Node              `json:"node"`
	ProviderName string                  `json:"provider_name"`
	Endpoint     ResolvedEndpoint        `json:"endpoint"`
	Models       []ResolvedModel         `json:"models"`
	PrimaryModel string                  `json:"primary_model"`
	Capabilities model.ModelCapabilities `json:"capabilities"`
	Online       bool                    `json:"online"`
	Status       string                  `json:"status"`
	Backend      model.BackendType       `json:"backend"`
	LatencyMs    int64                   `json:"latency_ms"`
	Fallbacks    []ResolvedFallback      `json:"fallbacks,omitempty"`
}

// Input bundles cluster topology and live probe snapshots for export.
type Input struct {
	CallerHostname  string
	Transport       model.TransportMode
	DisableLoopback bool
	IncludeSecrets  bool
	Nodes           []model.Node
	Roles           []model.Role
	Snapshots       map[string]model.ProbeSnapshot
	GeneratedAt     time.Time
}

// SyncResult summarizes an exporter write/merge operation.
type SyncResult struct {
	Exporter           string   `json:"exporter"`
	Path               string   `json:"path"`
	Changed            bool     `json:"changed"`
	DryRun             bool     `json:"dry_run"`
	ProvidersWritten   int      `json:"providers_written"`
	ProvidersRemoved   int      `json:"providers_removed"`
	ProvidersPreserved int      `json:"providers_preserved"`
	Warnings           []string `json:"warnings,omitempty"`
}

// Exporter generates and synchronizes client-specific configuration artifacts.
type Exporter interface {
	Name() string
	Export(in Input) ([]byte, error)
	Sync(in Input, targetPath string, dryRun bool) (SyncResult, []byte, error)
}

// IsLocalNode reports whether callerHostname matches node.Hostname or any node.HostAliases.
// Matches both full normalized names and short hostnames (ignoring .local / domain suffixes).
func IsLocalNode(callerHostname string, node model.Node) bool {
	cFull := normalizeHost(callerHostname)
	if cFull == "" {
		return false
	}
	cShort := shortHost(cFull)
	matches := func(candidate string) bool {
		tFull := normalizeHost(candidate)
		if tFull == "" {
			return false
		}
		return cFull == tFull || cShort == shortHost(tFull)
	}
	if matches(node.Hostname) {
		return true
	}
	for _, alias := range node.HostAliases {
		if matches(alias) {
			return true
		}
	}
	return false
}

// ResolveNodeEndpoint computes the optimal direct zero-proxy endpoint for a caller.
//   - If caller hostname == target node hostname AND loopback is not disabled
//     (globally or on the node): returns 0-hop http(s)://<loopback_host>:<port><api_path>
//     (defaulting loopback_host to 127.0.0.1).
//   - Otherwise returns 1-hop LAN or Tailscale direct endpoint.
func ResolveNodeEndpoint(node model.Node, opts ResolveOptions) ResolvedEndpoint {
	scheme := node.Scheme
	if scheme == "" {
		scheme = "http"
	}
	apiPath := node.APIPath
	if apiPath == "" {
		apiPath = "/v1"
	}
	if !strings.HasPrefix(apiPath, "/") {
		apiPath = "/" + apiPath
	}
	apiPath = strings.TrimRight(apiPath, "/")

	caller := strings.TrimSpace(opts.CallerHostname)
	if caller == "" {
		if h, err := os.Hostname(); err == nil {
			caller = h
		}
	}

	if !opts.DisableLoopback && !node.DisableLoopback && IsLocalNode(caller, node) {
		loopbackHost := strings.TrimSpace(node.LoopbackHost)
		if loopbackHost == "" {
			loopbackHost = "127.0.0.1"
		}
		hp := net.JoinHostPort(loopbackHost, strconv.Itoa(node.Port))
		return ResolvedEndpoint{
			BaseURL:       fmt.Sprintf("%s://%s%s", scheme, hp, apiPath),
			Scheme:        scheme,
			Host:          loopbackHost,
			Port:          node.Port,
			APIPath:       apiPath,
			IsLoopback:    true,
			Hops:          0,
			TransportUsed: "loopback",
		}
	}

	transport := opts.Transport
	if transport == "" {
		transport = model.TransportAuto
	}

	var host string
	var transportUsed string
	switch transport {
	case model.TransportTailscale:
		if node.TailscaleAddress != "" {
			host = node.TailscaleAddress
			transportUsed = "tailscale"
		} else {
			host = node.Address
			transportUsed = "lan"
		}
	default: // auto or lan
		if node.Address != "" {
			host = node.Address
			transportUsed = "lan"
		} else {
			host = node.TailscaleAddress
			transportUsed = "tailscale"
		}
	}

	hp := net.JoinHostPort(host, strconv.Itoa(node.Port))
	return ResolvedEndpoint{
		BaseURL:       fmt.Sprintf("%s://%s%s", scheme, hp, apiPath),
		Scheme:        scheme,
		Host:          host,
		Port:          node.Port,
		APIPath:       apiPath,
		IsLoopback:    false,
		Hops:          1,
		TransportUsed: transportUsed,
	}
}

// ResolveRoles joins roles, nodes, and live snapshots into concrete zero-proxy targets.
func ResolveRoles(in Input) ([]ResolvedRole, []string) {
	nodeMap := make(map[string]model.Node, len(in.Nodes))
	for _, n := range in.Nodes {
		nodeMap[n.ID] = n
	}

	opts := ResolveOptions{
		CallerHostname:  in.CallerHostname,
		Transport:       in.Transport,
		DisableLoopback: in.DisableLoopback,
	}

	roles := append([]model.Role(nil), in.Roles...)
	sort.Slice(roles, func(i, j int) bool {
		if roles[i].Priority != roles[j].Priority {
			return roles[i].Priority < roles[j].Priority
		}
		return roles[i].ID < roles[j].ID
	})

	resolved := make([]ResolvedRole, 0, len(roles))
	var warnings []string

	for _, r := range roles {
		if !r.Enabled {
			continue
		}
		node, ok := nodeMap[r.NodeID]
		if !ok {
			warnings = append(warnings, fmt.Sprintf("role %q skipped: node %q not found", r.ID, r.NodeID))
			continue
		}
		if !node.Enabled {
			warnings = append(warnings, fmt.Sprintf("role %q skipped: target node %q is disabled", r.ID, node.ID))
			continue
		}

		snap := in.Snapshots[node.ID]
		ep := ResolveNodeEndpoint(node, opts)
		providerName := r.ProviderName
		if providerName == "" {
			providerName = "llmmesh-" + r.ID
		}

		mergedCaps := mergeCapabilities(model.ModelCapabilities{}, node.Capabilities)
		mergedCaps = mergeCapabilities(mergedCaps, r.Capabilities)

		models := resolveRoleModels(r, node, snap, mergedCaps)
		primaryModel := r.ModelID
		if primaryModel == "" && len(models) > 0 {
			primaryModel = models[0].ID
		}
		if len(models) == 0 {
			warnings = append(warnings, fmt.Sprintf("role %q (%s): no pinned model_id and node %q reported no live models", r.ID, providerName, node.ID))
		}

		fallbacks := make([]ResolvedFallback, 0, len(r.FallbackNodeIDs))
		for _, fbID := range r.FallbackNodeIDs {
			fbNode, exists := nodeMap[fbID]
			if !exists || !fbNode.Enabled {
				continue
			}
			fbSnap := in.Snapshots[fbID]
			fbBackend := fbSnap.DetectedBackend
			if fbBackend == "" || fbBackend == model.BackendUnknown {
				fbBackend = fbNode.Backend
			}
			fallbacks = append(fallbacks, ResolvedFallback{
				NodeID:       fbNode.ID,
				NodeHostname: fbNode.Hostname,
				Endpoint:     ResolveNodeEndpoint(fbNode, opts),
				Online:       fbSnap.Online,
				Backend:      fbBackend,
				LatencyMs:    fbSnap.LatencyMs,
			})
		}

		backend := snap.DetectedBackend
		if backend == "" || backend == model.BackendUnknown {
			backend = node.Backend
		}
		status := snap.Status
		if status == "" {
			status = "unknown"
		}

		resolved = append(resolved, ResolvedRole{
			Role:         r,
			Node:         node,
			ProviderName: providerName,
			Endpoint:     ep,
			Models:       models,
			PrimaryModel: primaryModel,
			Capabilities: mergedCaps,
			Online:       snap.Online,
			Status:       status,
			Backend:      backend,
			LatencyMs:    snap.LatencyMs,
			Fallbacks:    fallbacks,
		})
	}
	return resolved, warnings
}

func resolveRoleModels(r model.Role, node model.Node, snap model.ProbeSnapshot, baseCaps model.ModelCapabilities) []ResolvedModel {
	probedByID := make(map[string]model.ProbedModel, len(snap.Models))
	for _, pm := range snap.Models {
		probedByID[pm.ID] = pm
	}

	if r.ModelID != "" {
		caps := model.CloneCapabilities(baseCaps)
		if pm, ok := probedByID[r.ModelID]; ok {
			if caps.ContextWindow == 0 && pm.ContextWindow > 0 {
				caps.ContextWindow = pm.ContextWindow
			}
			if caps.MaxTokens == 0 && pm.MaxTokens > 0 {
				caps.MaxTokens = pm.MaxTokens
			}
		} else if caps.ContextWindow == 0 && snap.DetectedCtx > 0 {
			caps.ContextWindow = snap.DetectedCtx
		}
		displayName := r.ModelName
		if displayName == "" {
			displayName = r.Name
		}
		if displayName == "" {
			displayName = r.ModelID
		}
		return []ResolvedModel{{
			ID:           r.ModelID,
			Name:         displayName,
			Capabilities: caps,
		}}
	}

	if len(snap.Models) > 0 {
		out := make([]ResolvedModel, 0, len(snap.Models))
		for _, pm := range snap.Models {
			caps := model.CloneCapabilities(baseCaps)
			if caps.ContextWindow == 0 && pm.ContextWindow > 0 {
				caps.ContextWindow = pm.ContextWindow
			} else if caps.ContextWindow == 0 && snap.DetectedCtx > 0 {
				caps.ContextWindow = snap.DetectedCtx
			}
			if caps.MaxTokens == 0 && pm.MaxTokens > 0 {
				caps.MaxTokens = pm.MaxTokens
			}
			name := pm.Name
			if name == "" {
				name = pm.ID
			}
			if r.ModelName != "" && len(snap.Models) == 1 {
				name = r.ModelName
			}
			out = append(out, ResolvedModel{
				ID:           pm.ID,
				Name:         name,
				Capabilities: caps,
			})
		}
		return out
	}

	_ = node
	return nil
}

func mergeCapabilities(base, override model.ModelCapabilities) model.ModelCapabilities {
	out := model.CloneCapabilities(base)
	if override.ContextWindow > 0 {
		out.ContextWindow = override.ContextWindow
	}
	if override.MaxTokens > 0 {
		out.MaxTokens = override.MaxTokens
	}
	if override.Reasoning != nil {
		v := *override.Reasoning
		out.Reasoning = &v
	}
	if override.SupportsTools != nil {
		v := *override.SupportsTools
		out.SupportsTools = &v
	}
	if len(override.Input) > 0 {
		out.Input = append([]string(nil), override.Input...)
	}
	if override.Thinking != nil {
		out.Thinking = model.CloneCapabilities(override).Thinking
	}
	if override.Compat != nil {
		out.Compat = model.CloneCapabilities(override).Compat
	}
	if override.SamplingPreset != nil {
		out.SamplingPreset = model.CloneCapabilities(override).SamplingPreset
	}
	return out
}

// AtomicWriteFile writes data to targetPath via CreateTemp -> Write -> Sync -> Close -> Rename.
func AtomicWriteFile(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create parent directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".llmmesh-export-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", targetPath, err)
	}
	cleanup = false
	return nil
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	return strings.TrimSuffix(h, ".")
}

func shortHost(h string) string {
	h = normalizeHost(h)
	if idx := strings.IndexByte(h, '.'); idx > 0 {
		return h[:idx]
	}
	return h
}
