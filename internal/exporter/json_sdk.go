package exporter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

const JSONSDKSchemaVersion = "llmmesh.sdk.v1"

// JSONSDKManifest is the machine-readable zero-proxy routing table consumed
// by Python OpenAI SDK clients, agent pipelines, and automation scripts.
type JSONSDKManifest struct {
	SchemaVersion  string                 `json:"schema_version"`
	GeneratedAt    time.Time              `json:"generated_at"`
	CallerHostname string                 `json:"caller_hostname"`
	Transport      model.TransportMode    `json:"transport"`
	Roles          map[string]JSONSDKRole `json:"roles"`
	Nodes          map[string]JSONSDKNode `json:"nodes"`
	Warnings       []string               `json:"warnings,omitempty"`
}

// JSONSDKRole describes a single resolved logical role ready for direct inference calls.
type JSONSDKRole struct {
	RoleID         string                  `json:"role_id"`
	Name           string                  `json:"name"`
	Description    string                  `json:"description,omitempty"`
	ProviderName   string                  `json:"provider_name"`
	NodeID         string                  `json:"node_id"`
	NodeHostname   string                  `json:"node_hostname"`
	BaseURL        string                  `json:"base_url"`
	Model          string                  `json:"model"`
	Models         []string                `json:"models,omitempty"`
	API            string                  `json:"api"`
	AuthMode       string                  `json:"auth_mode"`
	APIKey         string                  `json:"api_key,omitempty"`
	APIKeyEnv      string                  `json:"api_key_env,omitempty"`
	IsLoopback     bool                    `json:"is_loopback"`
	Hops           int                     `json:"hops"`
	Transport      string                  `json:"transport"`
	Online         bool                    `json:"online"`
	Status         string                  `json:"status"`
	Backend        model.BackendType       `json:"backend"`
	LatencyMs      int64                   `json:"latency_ms"`
	Capabilities   model.ModelCapabilities `json:"capabilities,omitempty"`
	SamplingPreset map[string]any          `json:"sampling_preset,omitempty"`
	Fallbacks      []JSONSDKFallback       `json:"fallbacks,omitempty"`
}

// JSONSDKFallback represents an alternate node endpoint for failover.
type JSONSDKFallback struct {
	NodeID       string            `json:"node_id"`
	NodeHostname string            `json:"node_hostname"`
	BaseURL      string            `json:"base_url"`
	IsLoopback   bool              `json:"is_loopback"`
	Hops         int               `json:"hops"`
	Transport    string            `json:"transport"`
	Online       bool              `json:"online"`
	Backend      model.BackendType `json:"backend"`
	LatencyMs    int64             `json:"latency_ms"`
}

// JSONSDKNode exposes host-aware direct endpoints for all registered nodes.
type JSONSDKNode struct {
	NodeID      string            `json:"node_id"`
	Name        string            `json:"name"`
	Hostname    string            `json:"hostname"`
	BaseURL     string            `json:"base_url"`
	IsLoopback  bool              `json:"is_loopback"`
	Hops        int               `json:"hops"`
	Transport   string            `json:"transport"`
	Enabled     bool              `json:"enabled"`
	Online      bool              `json:"online"`
	Status      string            `json:"status"`
	Backend     model.BackendType `json:"backend"`
	APIKey      string            `json:"api_key,omitempty"`
	LatencyMs   int64             `json:"latency_ms"`
	DetectedCtx int               `json:"detected_ctx,omitempty"`
	Models      []string          `json:"models,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
}

// JSONSDKExporter renders the zero-proxy JSON SDK manifest.
type JSONSDKExporter struct{}

func NewJSONSDKExporter() *JSONSDKExporter {
	return &JSONSDKExporter{}
}

func (e *JSONSDKExporter) Name() string {
	return "json"
}

// BuildManifest constructs the typed JSONSDKManifest.
func (e *JSONSDKExporter) BuildManifest(in Input) JSONSDKManifest {
	caller := in.CallerHostname
	if caller == "" {
		if h, err := os.Hostname(); err == nil {
			caller = h
		}
	}
	transport := in.Transport
	if transport == "" {
		transport = model.TransportAuto
	}
	genAt := in.GeneratedAt
	if genAt.IsZero() {
		genAt = time.Now().UTC()
	}

	resolvedRoles, warnings := ResolveRoles(in)
	rolesMap := make(map[string]JSONSDKRole, len(resolvedRoles))
	for _, rr := range resolvedRoles {
		modelIDs := make([]string, 0, len(rr.Models))
		for _, m := range rr.Models {
			modelIDs = append(modelIDs, m.ID)
		}
		fbs := make([]JSONSDKFallback, 0, len(rr.Fallbacks))
		for _, fb := range rr.Fallbacks {
			fbs = append(fbs, JSONSDKFallback{
				NodeID:       fb.NodeID,
				NodeHostname: fb.NodeHostname,
				BaseURL:      fb.Endpoint.BaseURL,
				IsLoopback:   fb.Endpoint.IsLoopback,
				Hops:         fb.Endpoint.Hops,
				Transport:    fb.Endpoint.TransportUsed,
				Online:       fb.Online,
				Backend:      fb.Backend,
				LatencyMs:    fb.LatencyMs,
			})
		}
		rolesMap[rr.Role.ID] = JSONSDKRole{
			RoleID:         rr.Role.ID,
			Name:           rr.Role.Name,
			Description:    rr.Role.Description,
			ProviderName:   rr.ProviderName,
			NodeID:         rr.Node.ID,
			NodeHostname:   rr.Node.Hostname,
			BaseURL:        rr.Endpoint.BaseURL,
			Model:          rr.PrimaryModel,
			Models:         modelIDs,
			API:            rr.Role.API,
			AuthMode:       rr.Node.AuthMode,
			APIKey:         resolveWorkerSecret(in.IncludeSecrets, rr.Node),
			APIKeyEnv:      rr.Node.APIKeyEnv,
			IsLoopback:     rr.Endpoint.IsLoopback,
			Hops:           rr.Endpoint.Hops,
			Transport:      rr.Endpoint.TransportUsed,
			Online:         rr.Online,
			Status:         rr.Status,
			Backend:        rr.Backend,
			LatencyMs:      rr.LatencyMs,
			Capabilities:   rr.Capabilities,
			SamplingPreset: rr.Capabilities.SamplingPreset,
			Fallbacks:      fbs,
		}
	}

	resolveOpts := ResolveOptions{
		CallerHostname:  caller,
		Transport:       transport,
		DisableLoopback: in.DisableLoopback,
	}
	nodesMap := make(map[string]JSONSDKNode, len(in.Nodes))
	for _, n := range in.Nodes {
		ep := ResolveNodeEndpoint(n, resolveOpts)
		snap := in.Snapshots[n.ID]
		backend := snap.DetectedBackend
		if backend == "" || backend == model.BackendUnknown {
			backend = n.Backend
		}
		status := snap.Status
		if status == "" {
			if !n.Enabled {
				status = "disabled"
			} else {
				status = "unknown"
			}
		}
		var modelIDs []string
		for _, pm := range snap.Models {
			modelIDs = append(modelIDs, pm.ID)
		}
		nodesMap[n.ID] = JSONSDKNode{
			NodeID:      n.ID,
			Name:        n.Name,
			Hostname:    n.Hostname,
			BaseURL:     ep.BaseURL,
			IsLoopback:  ep.IsLoopback,
			Hops:        ep.Hops,
			Transport:   ep.TransportUsed,
			Enabled:     n.Enabled,
			Online:      snap.Online,
			Status:      status,
			Backend:     backend,
			APIKey:      resolveWorkerSecret(in.IncludeSecrets, n),
			LatencyMs:   snap.LatencyMs,
			DetectedCtx: snap.DetectedCtx,
			Models:      modelIDs,
			Tags:        append([]string(nil), n.Tags...),
		}
	}

	return JSONSDKManifest{
		SchemaVersion:  JSONSDKSchemaVersion,
		GeneratedAt:    genAt,
		CallerHostname: caller,
		Transport:      transport,
		Roles:          rolesMap,
		Nodes:          nodesMap,
		Warnings:       warnings,
	}
}

// Export renders formatted JSON bytes.
func (e *JSONSDKExporter) Export(in Input) ([]byte, error) {
	manifest := e.BuildManifest(in)
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal json sdk manifest: %w", err)
	}
	return append(data, '\n'), nil
}

// Sync atomically writes the JSON SDK manifest to targetPath unless dryRun is true.
func (e *JSONSDKExporter) Sync(in Input, targetPath string, dryRun bool) (SyncResult, []byte, error) {
	rendered, err := e.Export(in)
	if err != nil {
		return SyncResult{}, nil, err
	}

	manifest := e.BuildManifest(in)
	res := SyncResult{
		Exporter:         e.Name(),
		Path:             targetPath,
		DryRun:           dryRun,
		ProvidersWritten: len(manifest.Roles),
		Warnings:         manifest.Warnings,
		Changed:          true,
	}

	if targetPath != "" {
		existing, readErr := os.ReadFile(targetPath)
		if readErr == nil && bytes.Equal(existing, rendered) {
			res.Changed = false
		} else if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return res, rendered, fmt.Errorf("read %s: %w", targetPath, readErr)
		}
		if !dryRun && res.Changed {
			if err := AtomicWriteFile(targetPath, rendered, 0o600); err != nil {
				return res, rendered, err
			}
		}
	}
	return res, rendered, nil
}

func resolveWorkerSecret(include bool, node model.Node) string {
	if !include || node.AuthMode != "bearer" {
		return ""
	}
	if strings.TrimSpace(node.APIKeyEnv) != "" {
		if v := strings.TrimSpace(os.Getenv(node.APIKeyEnv)); v != "" {
			return v
		}
	}
	return strings.TrimSpace(node.APIKey)
}
