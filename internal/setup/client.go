package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/exporter"
	"github.com/0ArchLinux0/llmmesh/internal/model"
)

// StatusInfo mirrors server.StatusResponse without creating an import cycle.
type StatusInfo struct {
	Version              string     `json:"version"`
	Hostname             string     `json:"hostname"`
	NodesTotal           int        `json:"nodes_total"`
	NodesOnline          int        `json:"nodes_online"`
	RolesTotal           int        `json:"roles_total"`
	AuthEnabled          bool       `json:"auth_enabled"`
	AuthReadRequired     bool       `json:"auth_read_required"`
	ModeControlEnabled   bool       `json:"mode_control_enabled"`
	ReadOnly             bool       `json:"read_only"`
	FollowPrimary        string     `json:"follow_primary,omitempty"`
	FollowLastSync       *time.Time `json:"follow_last_sync,omitempty"`
	FollowLastError      string     `json:"follow_last_error,omitempty"`
	ProbeIntervalSeconds int        `json:"probe_interval_seconds"`
	UptimeSeconds        int64      `json:"uptime_seconds"`
	StartedAt            time.Time  `json:"started_at"`
}

// NodeView mirrors server.NodeView without creating an import cycle.
type NodeView struct {
	Node       model.Node                `json:"node"`
	Snapshot   *model.ProbeSnapshot      `json:"snapshot,omitempty"`
	Endpoint   exporter.ResolvedEndpoint `json:"endpoint"`
	ActiveMode string                    `json:"active_mode,omitempty"`
}

const (
	defaultClientTimeout = 5 * time.Second
	maxClientBodyBytes   = 2 << 20
)

func newHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultClientTimeout
	}
	return &http.Client{Timeout: timeout}
}

func doJSONRequest(ctx context.Context, client *http.Client, method, fullURL, token string, body any, dst any) (int, error) {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, fmt.Errorf("marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok := strings.TrimSpace(token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxClientBodyBytes))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%s %s returned HTTP %d: %s", method, fullURL, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if dst != nil && len(bytes.TrimSpace(respBody)) > 0 {
		if err := json.Unmarshal(respBody, dst); err != nil {
			return resp.StatusCode, fmt.Errorf("decode %s %s response: %w", method, fullURL, err)
		}
	}
	return resp.StatusCode, nil
}

// FetchStatus calls GET /api/v1/status.
func FetchStatus(ctx context.Context, baseURL, token string) (StatusInfo, int, error) {
	base := strings.TrimRight(baseURL, "/")
	var st StatusInfo
	code, err := doJSONRequest(ctx, newHTTPClient(defaultClientTimeout), http.MethodGet, base+"/api/v1/status", token, nil, &st)
	return st, code, err
}

// FetchState calls GET /api/v1/state with Bearer auth.
func FetchState(ctx context.Context, baseURL, token string) (model.StateFile, int, error) {
	base := strings.TrimRight(baseURL, "/")
	var sf model.StateFile
	code, err := doJSONRequest(ctx, newHTTPClient(defaultClientTimeout), http.MethodGet, base+"/api/v1/state", token, nil, &sf)
	return sf, code, err
}

// FetchNodes calls GET /api/v1/nodes.
func FetchNodes(ctx context.Context, baseURL, token string) ([]NodeView, int, error) {
	base := strings.TrimRight(baseURL, "/")
	var views []NodeView
	code, err := doJSONRequest(ctx, newHTTPClient(defaultClientTimeout), http.MethodGet, base+"/api/v1/nodes", token, nil, &views)
	return views, code, err
}

// UpsertNodeRemote registers a node via PUT /api/v1/nodes/{id}, falling back to
// POST /api/v1/nodes when the server returns HTTP 404 (node does not exist yet).
func UpsertNodeRemote(ctx context.Context, baseURL, token string, node model.Node) (model.Node, error) {
	base := strings.TrimRight(baseURL, "/")
	client := newHTTPClient(defaultClientTimeout)
	var out model.Node
	code, err := doJSONRequest(ctx, client, http.MethodPut, base+"/api/v1/nodes/"+url.PathEscape(node.ID), token, node, &out)
	if err == nil {
		return out, nil
	}
	if code == http.StatusNotFound {
		_, postErr := doJSONRequest(ctx, client, http.MethodPost, base+"/api/v1/nodes", token, node, &out)
		if postErr != nil {
			return model.Node{}, postErr
		}
		return out, nil
	}
	return model.Node{}, err
}

// UpsertRoleRemote binds a role via PUT /api/v1/roles/{id}, falling back to
// POST /api/v1/roles when the server returns HTTP 404 (role does not exist yet).
func UpsertRoleRemote(ctx context.Context, baseURL, token string, role model.Role) (model.Role, error) {
	base := strings.TrimRight(baseURL, "/")
	client := newHTTPClient(defaultClientTimeout)
	var out model.Role
	code, err := doJSONRequest(ctx, client, http.MethodPut, base+"/api/v1/roles/"+url.PathEscape(role.ID), token, role, &out)
	if err == nil {
		return out, nil
	}
	if code == http.StatusNotFound {
		_, postErr := doJSONRequest(ctx, client, http.MethodPost, base+"/api/v1/roles", token, role, &out)
		if postErr != nil {
			return model.Role{}, postErr
		}
		return out, nil
	}
	return model.Role{}, err
}

// TriggerProbe calls POST /api/v1/probe on the target control plane server.
func TriggerProbe(ctx context.Context, baseURL, token string) ([]model.ProbeSnapshot, error) {
	base := strings.TrimRight(baseURL, "/")
	var snaps []model.ProbeSnapshot
	_, err := doJSONRequest(ctx, newHTTPClient(15*time.Second), http.MethodPost, base+"/api/v1/probe", token, nil, &snaps)
	return snaps, err
}
