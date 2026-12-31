package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/exporter"
)

const (
	openCodeV2SchemaURL     = "https://opencode.ai/config.json"
	openCodeV2CompatPackage = "@opencode/ai/providers/openai-compatible"
)

// OpenCodeProviderSummary describes one merged provider entry without exposing raw secrets.
type OpenCodeProviderSummary struct {
	ProviderKey   string   `json:"provider_key"`
	RoleID        string   `json:"role_id"`
	BaseURL       string   `json:"base_url"`
	Models        []string `json:"models"`
	ContextWindow int      `json:"context_window"`
	AuthSource    string   `json:"auth_source"` // embedded | env_ref | not-needed | empty
}

// ConnectOpenCodeResult summarizes files written and providers merged by ConnectOpenCode.
type ConnectOpenCodeResult struct {
	ConfigPath      string                    `json:"config_path"`
	SchemaFormat    string                    `json:"schema_format"` // v2 (providers) | v1 (provider)
	ServerUsed      string                    `json:"server_used"`
	Providers       []OpenCodeProviderSummary `json:"providers"`
	PrunedProviders []string                  `json:"pruned_providers,omitempty"`
	Warnings        []string                  `json:"warnings,omitempty"`
	HasSecrets      bool                      `json:"has_secrets"`
	DryRun          bool                      `json:"dry_run"`
}

// ResolveOpenCodeConfigPath resolves the target opencode.json file path.
func ResolveOpenCodeConfigPath(override string) (string, error) {
	if p := strings.TrimSpace(override); p != "" {
		return filepath.Clean(expandHomePath(p)), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(filepath.Clean(xdg), "opencode", "opencode.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, ".config", "opencode", "opencode.json"), nil
}

func expandHomePath(p string) string {
	if p == "~" {
		if h, err := os.UserHomeDir(); err == nil {
			return h
		}
	}
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}

func shortLocalHost() string {
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return "localhost"
	}
	h = strings.TrimSpace(h)
	if dot := strings.IndexByte(h, '.'); dot > 0 {
		return h[:dot]
	}
	return h
}

// FetchJSONManifest fetches /api/v1/export/json from the first reachable server.
// If includeSecrets is true and the server returns HTTP 403 (export guard disabled),
// it transparently retries without include_secrets=1 so local key resolution can proceed.
func FetchJSONManifest(ctx context.Context, servers []string, token, hostname, transport string, includeSecrets bool) (exporter.JSONSDKManifest, string, error) {
	if len(servers) == 0 {
		return exporter.JSONSDKManifest{}, "", errors.New("no llmmesh servers configured")
	}
	if strings.TrimSpace(hostname) == "" {
		hostname = shortLocalHost()
	}
	if strings.TrimSpace(transport) == "" {
		transport = "auto"
	}
	client := newHTTPClient(5 * time.Second)
	var errs []string
	for _, srv := range servers {
		base := strings.TrimRight(strings.TrimSpace(srv), "/")
		if base == "" {
			continue
		}
		q := url.Values{}
		q.Set("host", hostname)
		q.Set("transport", transport)
		if includeSecrets {
			q.Set("include_secrets", "1")
		}
		var manifest exporter.JSONSDKManifest
		code, err := doJSONRequest(ctx, client, http.MethodGet, base+"/api/v1/export/json?"+q.Encode(), token, nil, &manifest)
		if err != nil && includeSecrets && code == http.StatusForbidden {
			q.Del("include_secrets")
			code, err = doJSONRequest(ctx, client, http.MethodGet, base+"/api/v1/export/json?"+q.Encode(), token, nil, &manifest)
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", base, err))
			continue
		}
		if manifest.SchemaVersion != exporter.JSONSDKSchemaVersion {
			errs = append(errs, fmt.Sprintf("%s: unexpected schema_version %q", base, manifest.SchemaVersion))
			continue
		}
		return manifest, base, nil
	}
	return exporter.JSONSDKManifest{}, "", fmt.Errorf("all llmmesh servers failed: %s", strings.Join(errs, "; "))
}

func readOMPNodeAPIKeys(configDir string) map[string]string {
	out := make(map[string]string)
	raw, err := os.ReadFile(OMPExtensionConfigPath(configDir))
	if err != nil {
		return out
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return out
	}
	nak, ok := obj["node_api_keys"].(map[string]any)
	if !ok {
		return out
	}
	for k, v := range nak {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			out[strings.TrimSpace(k)] = strings.TrimSpace(s)
		}
	}
	return out
}

func resolveOpenCodeAPIKey(role exporter.JSONSDKRole, includeSecrets bool, credEnv, ompKeys map[string]string) (apiKeyVal string, source string, isSecret bool) {
	if !strings.EqualFold(strings.TrimSpace(role.AuthMode), "bearer") {
		return "not-needed", "not-needed", false
	}
	envName := strings.TrimSpace(role.APIKeyEnv)
	if includeSecrets {
		if v := strings.TrimSpace(role.APIKey); v != "" {
			return v, "embedded", true
		}
		if envName != "" {
			if v := strings.TrimSpace(credEnv[envName]); v != "" {
				return v, "embedded", true
			}
			if v := strings.TrimSpace(ompKeys[envName]); v != "" {
				return v, "embedded", true
			}
			if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
				return v, "embedded", true
			}
		}
	}
	if envName != "" {
		return "{env:" + envName + "}", "env_ref", false
	}
	return "", "empty", false
}

// ConnectOpenCode fetches the host-aware llmmesh manifest and non-destructively merges
// llmmesh-<role> providers into OpenCode's configuration file (v2 "providers" or existing v1 "provider").
func ConnectOpenCode(ctx context.Context, opts ConnectOptions) (ConnectOpenCodeResult, error) {
	var res ConnectOpenCodeResult
	res.DryRun = opts.DryRun
	res.Warnings = []string{}

	configDir, err := resolveAbsConfigDir(opts.ConfigDir)
	if err != nil {
		return res, err
	}
	servers, token, _, err := resolveClientServersAndToken(opts.Server, opts.Token, configDir)
	if err != nil {
		return res, err
	}
	if len(servers) == 0 {
		servers = []string{"http://127.0.0.1:8480"}
	}
	transport := strings.ToLower(strings.TrimSpace(opts.Transport))
	if transport == "" {
		transport = "tailscale"
	}
	switch transport {
	case "auto", "lan", "tailscale":
	default:
		return res, fmt.Errorf("invalid --transport %q (must be auto, lan, or tailscale)", opts.Transport)
	}

	targetPath, err := ResolveOpenCodeConfigPath(opts.OpenCodeConfig)
	if err != nil {
		return res, err
	}
	res.ConfigPath = targetPath

	credEnv, _ := ReadEnvFile(CredentialsPath(configDir))
	ompKeys := readOMPNodeAPIKeys(configDir)

	manifest, serverUsed, err := FetchJSONManifest(ctx, servers, token, shortLocalHost(), transport, opts.IncludeSecrets)
	if err != nil {
		return res, err
	}
	res.ServerUsed = serverUsed

	root := make(map[string]any)
	if raw, err := os.ReadFile(targetPath); err == nil {
		if jErr := json.Unmarshal(raw, &root); jErr != nil || root == nil {
			return res, fmt.Errorf("parse existing %s: %w", targetPath, jErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return res, fmt.Errorf("read existing %s: %w", targetPath, err)
	}

	// Preserve existing v1 "provider" layout only when explicitly present without "providers".
	useV1 := false
	if _, hasV2 := root["providers"]; !hasV2 {
		if _, hasV1 := root["provider"]; hasV1 {
			useV1 = true
		}
	}
	providersKey := "providers"
	res.SchemaFormat = "v2"
	if useV1 {
		providersKey = "provider"
		res.SchemaFormat = "v1"
	} else if _, hasSchema := root["$schema"]; !hasSchema {
		root["$schema"] = openCodeV2SchemaURL
	}

	providersMap, _ := root[providersKey].(map[string]any)
	if providersMap == nil {
		providersMap = make(map[string]any)
	}

	roleIDs := make([]string, 0, len(manifest.Roles))
	for id := range manifest.Roles {
		roleIDs = append(roleIDs, id)
	}
	sort.Strings(roleIDs)

	nextKeys := make(map[string]struct{}, len(roleIDs))
	hasSecrets := false
	for _, rid := range roleIDs {
		role := manifest.Roles[rid]
		baseURL := strings.TrimRight(strings.TrimSpace(role.BaseURL), "/")
		if baseURL == "" {
			continue
		}
		var modelIDs []string
		if len(role.Models) > 0 {
			for _, m := range role.Models {
				if strings.TrimSpace(m) != "" {
					modelIDs = append(modelIDs, strings.TrimSpace(m))
				}
			}
		} else if strings.TrimSpace(role.Model) != "" {
			modelIDs = append(modelIDs, strings.TrimSpace(role.Model))
		}
		if len(modelIDs) == 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped role %s (no loaded models)", rid))
			continue
		}

		providerKey := strings.TrimSpace(role.ProviderName)
		if !strings.HasPrefix(providerKey, "llmmesh-") {
			providerKey = "llmmesh-" + rid
		}
		nextKeys[providerKey] = struct{}{}

		apiKeyVal, authSrc, isSecret := resolveOpenCodeAPIKey(role, opts.IncludeSecrets, credEnv, ompKeys)
		if isSecret {
			hasSecrets = true
		}
		if role.AuthMode == "bearer" && authSrc == "env_ref" && opts.IncludeSecrets {
			res.Warnings = append(res.Warnings, fmt.Sprintf("role %s: key %s not found locally; wrote %s", rid, role.APIKeyEnv, apiKeyVal))
		}

		ctxWin := role.Capabilities.ContextWindow
		if ctxWin <= 0 {
			ctxWin = 32768
		}
		maxOut := role.Capabilities.MaxTokens
		if maxOut <= 0 {
			maxOut = 8192
		}
		inputs := role.Capabilities.Input
		if len(inputs) == 0 {
			inputs = []string{"text"}
		}
		displayName := strings.TrimSpace(role.Name)
		if displayName == "" {
			displayName = rid
		}

		modelsObj := make(map[string]any, len(modelIDs))
		for _, mid := range modelIDs {
			mName := mid
			if len(modelIDs) == 1 && displayName != "" {
				mName = displayName
			}
			if useV1 {
				modelsObj[mid] = map[string]any{
					"name":  mName,
					"limit": map[string]any{"context": ctxWin, "output": maxOut},
				}
			} else {
				modelsObj[mid] = map[string]any{
					"modelID": mid,
					"name":    mName,
					"capabilities": map[string]any{
						"tools":  role.Capabilities.SupportsTools,
						"input":  inputs,
						"output": []string{"text"},
					},
					"limit": map[string]any{
						"context": ctxWin,
						"output":  maxOut,
					},
				}
			}
		}

		if useV1 {
			optsObj := map[string]any{"baseURL": baseURL}
			if apiKeyVal != "" {
				optsObj["apiKey"] = apiKeyVal
			}
			providersMap[providerKey] = map[string]any{
				"npm":     "@ai-sdk/openai-compatible",
				"name":    "llmmesh · " + displayName,
				"options": optsObj,
				"models":  modelsObj,
			}
		} else {
			settingsObj := map[string]any{"baseURL": baseURL}
			if apiKeyVal != "" {
				settingsObj["apiKey"] = apiKeyVal
			}
			providersMap[providerKey] = map[string]any{
				"name":     "llmmesh · " + displayName,
				"package":  openCodeV2CompatPackage,
				"settings": settingsObj,
				"models":   modelsObj,
			}
		}

		res.Providers = append(res.Providers, OpenCodeProviderSummary{
			ProviderKey:   providerKey,
			RoleID:        rid,
			BaseURL:       baseURL,
			Models:        modelIDs,
			ContextWindow: ctxWin,
			AuthSource:    authSrc,
		})
	}

	// Prune only stale llmmesh-* entries; never touch unmanaged user providers.
	for k := range providersMap {
		if strings.HasPrefix(k, "llmmesh-") {
			if _, keep := nextKeys[k]; !keep {
				delete(providersMap, k)
				res.PrunedProviders = append(res.PrunedProviders, k)
			}
		}
	}
	sort.Strings(res.PrunedProviders)
	res.HasSecrets = hasSecrets
	root[providersKey] = providersMap

	if !opts.DryRun {
		raw, err := json.MarshalIndent(root, "", "  ")
		if err != nil {
			return res, fmt.Errorf("marshal %s: %w", targetPath, err)
		}
		raw = append(raw, '\n')
		mode := os.FileMode(0o644)
		if hasSecrets {
			mode = 0o600
		} else if info, err := os.Stat(targetPath); err == nil {
			if existing := info.Mode().Perm(); existing&0o077 == 0 {
				mode = existing
			}
		}
		if err := exporter.AtomicWriteFile(targetPath, raw, mode); err != nil {
			return res, fmt.Errorf("write %s: %w", targetPath, err)
		}
	}

	return res, nil
}
