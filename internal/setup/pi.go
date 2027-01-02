package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	ompextension "github.com/0ArchLinux0/llmmesh/integrations/omp-extension"
	"github.com/0ArchLinux0/llmmesh/internal/exporter"
)

// ConnectPiResult summarizes files written and warnings emitted by ConnectPi.
type ConnectPiResult struct {
	InstalledPath string   `json:"installed_path"`
	ConfigPath    string   `json:"config_path"`
	Warnings      []string `json:"warnings"`
	HasSecrets    bool     `json:"has_secrets"`
	DryRun        bool     `json:"dry_run"`
}

// ClientStatus reports detection and connection state for a single local AI client.
type ClientStatus struct {
	Detected      bool   `json:"detected"`
	Connected     bool   `json:"connected"`
	ConfigPath    string `json:"config_path"`
	ExtensionPath string `json:"extension_path,omitempty"`
	ModelsCount   int    `json:"models_count"`
}

// ClientsStatus aggregates independent status badges for OMP, Pi, and OpenCode.
type ClientsStatus struct {
	OMP      ClientStatus `json:"omp"`
	Pi       ClientStatus `json:"pi"`
	OpenCode ClientStatus `json:"opencode"`
}

// ClientStatusOptions configures local client status detection.
type ClientStatusOptions struct {
	ConfigDir       string
	OMPDir          string
	PiDir           string
	OpenCodeConfig  string
	ActiveRoleCount int
}

// ResolveOMPDir resolves the standalone Oh My Pi agent directory.
// It NEVER consults PI_CODING_AGENT_DIR or ~/.pi/agent.
func ResolveOMPDir(override string) (string, error) {
	if d := strings.TrimSpace(override); d != "" {
		return filepath.Clean(expandHomePath(d)), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, ".omp", "agent"), nil
}

// ResolvePiDir resolves the standalone Pi coding agent directory.
// It NEVER touches ~/.omp/agent.
func ResolvePiDir(override string) (string, error) {
	if d := strings.TrimSpace(override); d != "" {
		return filepath.Clean(expandHomePath(d)), nil
	}
	if envDir := strings.TrimSpace(os.Getenv("PI_CODING_AGENT_DIR")); envDir != "" {
		return filepath.Clean(expandHomePath(envDir)), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, ".pi", "agent"), nil
}

func fillNodeAPIKeys(merged map[string]any, configDir string, includeOMPReadOnly bool) bool {
	nak, ok := merged["node_api_keys"].(map[string]any)
	if !ok || nak == nil {
		nak = make(map[string]any)
	}
	added := false
	if credEnv, cErr := ReadEnvFile(CredentialsPath(configDir)); cErr == nil && len(credEnv) > 0 {
		for k, v := range credEnv {
			kk := strings.TrimSpace(k)
			vv := strings.TrimSpace(v)
			if vv == "" || kk == "LLMMESH_API_TOKEN" || !strings.HasSuffix(strings.ToUpper(kk), "_API_KEY") {
				continue
			}
			if existing, exists := nak[kk]; !exists || strings.TrimSpace(fmt.Sprint(existing)) == "" {
				nak[kk] = vv
				added = true
			}
		}
	}
	if includeOMPReadOnly {
		for k, v := range readOMPNodeAPIKeys(configDir) {
			if existing, exists := nak[k]; !exists || strings.TrimSpace(fmt.Sprint(existing)) == "" {
				nak[k] = v
				added = true
			}
		}
	}
	if len(nak) > 0 {
		if added {
			merged["node_api_keys"] = nak
		}
		return true
	}
	return false
}

func redactExtensionConfigForPreview(cfg map[string]any, maskedToken string) map[string]any {
	out := make(map[string]any, len(cfg))
	for k, v := range cfg {
		if k == "api_token" {
			out[k] = maskedToken
			continue
		}
		if k == "node_api_keys" {
			if nak, ok := v.(map[string]any); ok {
				red := make(map[string]any, len(nak))
				for nk := range nak {
					red[nk] = "<REDACTED>"
				}
				out[k] = red
				continue
			}
		}
		out[k] = v
	}
	return out
}

// ConnectPi writes the embedded Pi coding agent extension and atomically merges
// <config-dir>/pi-extension.json (0600) strictly scoped to ~/.pi/agent (or --pi-dir).
// It NEVER modifies ~/.omp/agent or omp-extension.json.
func ConnectPi(opts ConnectOptions) (ConnectPiResult, error) {
	var res ConnectPiResult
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
		transport = "auto"
	}
	switch transport {
	case "auto", "lan", "tailscale":
	default:
		return res, fmt.Errorf("invalid --transport %q (must be auto, lan, or tailscale)", opts.Transport)
	}

	piDir, err := ResolvePiDir(opts.PiDir)
	if err != nil {
		return res, err
	}
	if piDir == "" {
		return res, errors.New("could not determine Pi agent directory; pass --pi-dir <path>")
	}

	extCfgPath := PiExtensionConfigPath(configDir)
	res.ConfigPath = extCfgPath

	merged, err := buildMergedOMPConfig(extCfgPath, servers, transport, token)
	if err != nil {
		return res, err
	}
	hasNodeKeys := fillNodeAPIKeys(merged, configDir, true)
	res.HasSecrets = token != "" || hasNodeKeys

	if conflicts := DetectStaticModelsYMLProviders(piDir); len(conflicts) > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf(
			"%s contains static provider(s) [%s]; remove duplicates to avoid runtime collisions",
			filepath.Join(piDir, "models.yml"), strings.Join(conflicts, ", "),
		))
	}

	extPath := filepath.Join(piDir, "extensions", "llmmesh", "index.ts")
	res.InstalledPath = extPath

	if !opts.DryRun {
		if err := exporter.AtomicWriteFile(extPath, ompextension.PiIndexTS(), 0o644); err != nil {
			return res, fmt.Errorf("write Pi extension %s: %w", extPath, err)
		}
		raw, err := json.MarshalIndent(merged, "", "  ")
		if err != nil {
			return res, err
		}
		raw = append(raw, '\n')
		if err := exporter.AtomicWriteFile(extCfgPath, raw, 0o600); err != nil {
			return res, fmt.Errorf("write Pi extension config %s: %w", extCfgPath, err)
		}
	}
	return res, nil
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func dirExists(p string) bool {
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func hasExec(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func inspectOpenCodeModels(ocPath string) (providers []string, modelsCount int, hasLiteralKey bool, ok bool) {
	raw, err := os.ReadFile(ocPath)
	if err != nil {
		return nil, 0, false, false
	}
	var ocDoc map[string]any
	if err := json.Unmarshal(raw, &ocDoc); err != nil || ocDoc == nil {
		return nil, 0, false, false
	}
	provs, _ := ocDoc["providers"].(map[string]any)
	if provs == nil {
		provs, _ = ocDoc["provider"].(map[string]any)
	}
	for pk, pv := range provs {
		if !strings.HasPrefix(pk, "llmmesh-") {
			continue
		}
		providers = append(providers, pk)
		if pm, isMap := pv.(map[string]any); isMap {
			if mObj, isModels := pm["models"].(map[string]any); isModels {
				modelsCount += len(mObj)
			}
			for _, cfgKey := range []string{"settings", "options"} {
				if sObj, isSettings := pm[cfgKey].(map[string]any); isSettings {
					if ak, isStr := sObj["apiKey"].(string); isStr {
						ak = strings.TrimSpace(ak)
						if ak != "" && ak != "not-needed" && !strings.HasPrefix(ak, "{env:") {
							hasLiteralKey = true
						}
					}
				}
			}
		}
	}
	return providers, modelsCount, hasLiteralKey, true
}

// DetectClientsStatus reports independent detected/connected status for OMP, Pi, and OpenCode.
func DetectClientsStatus(opts ClientStatusOptions) ClientsStatus {
	var out ClientsStatus
	cfgDir, _ := resolveAbsConfigDir(opts.ConfigDir)

	// OMP
	ompDir, _ := ResolveOMPDir(opts.OMPDir)
	ompExt := ""
	if ompDir != "" {
		ompExt = filepath.Join(ompDir, "extensions", "llmmesh", "index.ts")
	}
	ompCfg := ""
	if cfgDir != "" {
		ompCfg = OMPExtensionConfigPath(cfgDir)
	}
	ompConnected := fileExists(ompExt) && fileExists(ompCfg)
	ompModels := 0
	if ompConnected {
		ompModels = opts.ActiveRoleCount
	}
	out.OMP = ClientStatus{
		Detected:      hasExec("omp") || dirExists(ompDir),
		Connected:     ompConnected,
		ConfigPath:    ompCfg,
		ExtensionPath: ompExt,
		ModelsCount:   ompModels,
	}

	// Pi
	piDir, _ := ResolvePiDir(opts.PiDir)
	piExt := ""
	if piDir != "" {
		piExt = filepath.Join(piDir, "extensions", "llmmesh", "index.ts")
	}
	piCfg := ""
	if cfgDir != "" {
		piCfg = PiExtensionConfigPath(cfgDir)
	}
	piConnected := fileExists(piExt) && fileExists(piCfg)
	piModels := 0
	if piConnected {
		piModels = opts.ActiveRoleCount
	}
	out.Pi = ClientStatus{
		Detected:      hasExec("pi") || dirExists(piDir),
		Connected:     piConnected,
		ConfigPath:    piCfg,
		ExtensionPath: piExt,
		ModelsCount:   piModels,
	}

	// OpenCode
	ocPath, _ := ResolveOpenCodeConfigPath(opts.OpenCodeConfig)
	ocProvs, ocModels, _, _ := inspectOpenCodeModels(ocPath)
	out.OpenCode = ClientStatus{
		Detected:    hasExec("opencode") || fileExists(ocPath) || dirExists(filepath.Dir(ocPath)),
		Connected:   len(ocProvs) > 0,
		ConfigPath:  ocPath,
		ModelsCount: ocModels,
	}

	return out
}
