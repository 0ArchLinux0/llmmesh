package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/exporter"
)

// PairRequestResult is returned by POST /api/v1/pair/request.
type PairRequestResult struct {
	RequestID              string    `json:"request_id"`
	ClaimSecret            string    `json:"claim_secret"`
	Status                 string    `json:"status"`
	ExpiresAt              time.Time `json:"expires_at"`
	Transport              string    `json:"transport"`
	EncryptedTransport     bool      `json:"encrypted_transport"`
	PlaintextPublicWarning bool      `json:"plaintext_public_warning"`
}

// PairClaimResult is returned by POST /api/v1/pair/claim.
type PairClaimResult struct {
	Status     string            `json:"status"`
	PrimaryURL string            `json:"primary_url,omitempty"`
	APIToken   string            `json:"api_token,omitempty"`
	WorkerKeys map[string]string `json:"worker_keys,omitempty"`
}

// PairOptions configures `llmmesh pair`.
type PairOptions struct {
	PrimaryURL     string
	PIN            string
	Mode           string // worker | follower | client
	ConfigDir      string
	DataDir        string
	Bind           string
	UnsafeBindAll  bool
	Port           int
	WorkerPort     int
	NodeID         string
	Role           string
	Backend        string
	APIKeyEnv      string
	WorkerAPIKey   string
	InstallService bool
	System         bool
	DryRun         bool
	Hostname       string
	DeviceName     string
	PollInterval   time.Duration
	Timeout        time.Duration
}

// SubmitPairRequest submits a 6-digit pairing PIN to a remote Primary Hub.
func SubmitPairRequest(ctx context.Context, primaryURL, pin, deviceName, mode string, workerPort int) (PairRequestResult, int, error) {
	base := strings.TrimRight(strings.TrimSpace(primaryURL), "/")
	if base == "" {
		return PairRequestResult{}, 0, errors.New("primary URL is required")
	}
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	var out PairRequestResult
	payload := map[string]any{
		"pin":            strings.TrimSpace(pin),
		"device_name":    strings.TrimSpace(deviceName),
		"requested_mode": strings.ToLower(strings.TrimSpace(mode)),
		"worker_port":    workerPort,
	}
	code, err := doJSONRequest(ctx, newHTTPClient(10*time.Second), http.MethodPost, base+"/api/v1/pair/request", "", payload, &out)
	return out, code, err
}

// PollPairClaimOnce executes a single poll of POST /api/v1/pair/claim on Primary.
func PollPairClaimOnce(ctx context.Context, primaryURL, requestID, claimSecret string) (PairClaimResult, int, error) {
	base := strings.TrimRight(strings.TrimSpace(primaryURL), "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	var out PairClaimResult
	payload := map[string]any{
		"request_id":   strings.TrimSpace(requestID),
		"claim_secret": strings.TrimSpace(claimSecret),
	}
	code, err := doJSONRequest(ctx, newHTTPClient(10*time.Second), http.MethodPost, base+"/api/v1/pair/claim", "", payload, &out)
	return out, code, err
}

// PersistPairedCredentials saves Primary URL, API token, and optional synced worker keys
// into <config-dir>/credentials.env (0600, preserving extra keys), applies worker keys as
// process env defaults, and merges them into omp-extension.json node_api_keys if present.
func PersistPairedCredentials(configDir, primaryURL, serversCSV, apiToken string, workerKeys map[string]string) error {
	absCfg, err := resolveAbsConfigDir(configDir)
	if err != nil {
		return err
	}
	primary := strings.TrimRight(strings.TrimSpace(primaryURL), "/")
	if strings.TrimSpace(serversCSV) == "" {
		serversCSV = primary
	}
	updates := map[string]string{
		"LLMMESH_API_TOKEN":   strings.TrimSpace(apiToken),
		"LLMMESH_PRIMARY_URL": primary,
		"LLMMESH_SERVERS":     serversCSV,
	}
	for k, v := range workerKeys {
		kk := strings.TrimSpace(k)
		vv := strings.TrimSpace(v)
		if kk != "" && vv != "" {
			updates[kk] = vv
		}
	}
	credPath := CredentialsPath(absCfg)
	if err := MergeWriteEnvFileAtomic(credPath, []string{"LLMMESH_API_TOKEN", "LLMMESH_PRIMARY_URL", "LLMMESH_SERVERS"}, updates); err != nil {
		return err
	}
	ApplyEnvDefaults(workerKeys)

	if len(workerKeys) > 0 {
		for _, extCfgPath := range []string{OMPExtensionConfigPath(absCfg), PiExtensionConfigPath(absCfg)} {
			if raw, err := os.ReadFile(extCfgPath); err == nil {
				merged := make(map[string]any)
				if jErr := json.Unmarshal(raw, &merged); jErr == nil && merged != nil {
					nak, ok := merged["node_api_keys"].(map[string]any)
					if !ok || nak == nil {
						nak = make(map[string]any)
					}
					changed := false
					for k, v := range workerKeys {
						kk := strings.TrimSpace(k)
						vv := strings.TrimSpace(v)
						if kk == "" || vv == "" {
							continue
						}
						if _, exists := nak[kk]; !exists {
							nak[kk] = vv
							changed = true
						}
					}
					if changed {
						merged["node_api_keys"] = nak
						out, mErr := json.MarshalIndent(merged, "", "  ")
						if mErr == nil {
							_ = exporter.AtomicWriteFile(extCfgPath, append(out, '\n'), 0o600)
						}
					}
				}
			}
		}
	}
	return nil
}

// RunPair implements `llmmesh pair <primary_url> <6-digit-pin>`.
func RunPair(ctx context.Context, opts PairOptions, stdout, stderr io.Writer) error {
	primary := strings.TrimRight(strings.TrimSpace(opts.PrimaryURL), "/")
	if primary == "" {
		return errors.New("primary URL is required")
	}
	if !strings.HasPrefix(primary, "http://") && !strings.HasPrefix(primary, "https://") {
		primary = "http://" + primary
	}
	pin := strings.TrimSpace(opts.PIN)
	if pin == "" {
		return errors.New("6-digit pairing PIN is required")
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "client"
	}
	switch mode {
	case "worker", "follower", "client":
	default:
		return fmt.Errorf("invalid --mode %q (must be worker, follower, or client)", opts.Mode)
	}
	deviceName := strings.TrimSpace(opts.DeviceName)
	if deviceName == "" {
		deviceName = defaultHost(opts.Hostname)
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = 1500 * time.Millisecond
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 125 * time.Second
	}

	reqRes, _, err := SubmitPairRequest(ctx, primary, pin, deviceName, mode, opts.WorkerPort)
	if err != nil {
		return fmt.Errorf("pairing request failed: %w", err)
	}
	if reqRes.PlaintextPublicWarning {
		fmt.Fprintln(stderr, "warning: Primary appears to be reached over plaintext public HTTP; approval will be blocked unless HTTPS/TLS or Tailscale is used")
	}
	fmt.Fprintf(stdout, "Code verified (%s). Waiting for approval on Primary Hub %s (request=%s)...\n",
		reqRes.Transport, primary, reqRes.RequestID[:8])

	deadline := time.Now().Add(timeout)
	var claimed PairClaimResult
	for {
		res, code, pErr := PollPairClaimOnce(ctx, primary, reqRes.RequestID, reqRes.ClaimSecret)
		if pErr == nil && code == http.StatusOK && res.Status == "approved" {
			claimed = res
			break
		}
		if pErr == nil && (code == http.StatusAccepted || res.Status == "pending") {
			if time.Now().After(deadline) {
				return errors.New("timed out waiting for pairing approval on Primary Hub")
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(pollInterval):
				continue
			}
		}
		return fmt.Errorf("pairing claim failed: %w", pErr)
	}

	effectivePrimary := strings.TrimRight(strings.TrimSpace(claimed.PrimaryURL), "/")
	if effectivePrimary == "" {
		effectivePrimary = primary
	}
	if err := PersistPairedCredentials(opts.ConfigDir, effectivePrimary, effectivePrimary, claimed.APIToken, claimed.WorkerKeys); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Paired with Primary %s (mode=%s, synced_worker_keys=%d).\n",
		effectivePrimary, mode, len(claimed.WorkerKeys))

	if mode == "client" {
		fmt.Fprintln(stdout, "Next: run `llmmesh connect opencode` or `llmmesh connect omp`.")
		return nil
	}

	return RunJoin(ctx, JoinOptions{
		Primary:        effectivePrimary,
		Token:          claimed.APIToken,
		Mode:           mode,
		ConfigDir:      opts.ConfigDir,
		DataDir:        opts.DataDir,
		Bind:           opts.Bind,
		UnsafeBindAll:  opts.UnsafeBindAll,
		Port:           opts.Port,
		WorkerPort:     opts.WorkerPort,
		NodeID:         opts.NodeID,
		Role:           opts.Role,
		Backend:        opts.Backend,
		APIKeyEnv:      opts.APIKeyEnv,
		WorkerAPIKey:   opts.WorkerAPIKey,
		InstallService: opts.InstallService,
		System:         opts.System,
		DryRun:         opts.DryRun,
		Hostname:       opts.Hostname,
	}, stdout, stderr)
}
