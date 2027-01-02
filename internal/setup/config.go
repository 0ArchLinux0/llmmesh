package setup

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/0ArchLinux0/llmmesh/internal/exporter"
)

const (
	CredentialsFilename = "credentials.env"
	FollowerEnvFilename = "follower.env"
	OMPExtConfigName    = "omp-extension.json"
	PiExtConfigName     = "pi-extension.json"
)

// ResolveConfigDir determines the configuration directory following:
// 1. explicit override argument (--config-dir)
// 2. $LLMMESH_CONFIG_DIR
// 3. $XDG_CONFIG_HOME/llmmesh
// 4. $HOME/.config/llmmesh
func ResolveConfigDir(override string) (string, error) {
	if d := strings.TrimSpace(override); d != "" {
		return filepath.Clean(d), nil
	}
	if envDir := strings.TrimSpace(os.Getenv("LLMMESH_CONFIG_DIR")); envDir != "" {
		return filepath.Clean(envDir), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(filepath.Clean(xdg), "llmmesh"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, ".config", "llmmesh"), nil
}

// CredentialsPath returns <configDir>/credentials.env.
func CredentialsPath(configDir string) string {
	return filepath.Join(configDir, CredentialsFilename)
}

// FollowerEnvPath returns <configDir>/follower.env.
func FollowerEnvPath(configDir string) string {
	return filepath.Join(configDir, FollowerEnvFilename)
}

// OMPExtensionConfigPath returns <configDir>/omp-extension.json.
func OMPExtensionConfigPath(configDir string) string {
	return filepath.Join(configDir, OMPExtConfigName)
}

// PiExtensionConfigPath returns <configDir>/pi-extension.json.
func PiExtensionConfigPath(configDir string) string {
	return filepath.Join(configDir, PiExtConfigName)
}

// GenerateAPIToken generates a cryptographically random 48-char lowercase hex token (24 bytes).
func GenerateAPIToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate api token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// MaskToken returns a redacted preview of a bearer token safe for logs and dry-run output.
func MaskToken(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "(none)"
	}
	if len(tok) <= 8 {
		return "****"
	}
	return tok[:4] + "..." + tok[len(tok)-4:]
}

// ReadEnvFile parses a simple KEY=VALUE environment file.
// Missing files return an empty map and nil error.
func ReadEnvFile(path string) (map[string]string, error) {
	out := make(map[string]string)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return nil, fmt.Errorf("read env file %s: %w", path, err)
	}

	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}
		out[key] = val
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan env file %s: %w", path, err)
	}
	return out, nil
}

// WriteEnvFileAtomic writes key=value pairs in deterministic order with 0600 permissions.
func WriteEnvFileAtomic(path string, keys []string, values map[string]string) error {
	var b strings.Builder
	b.WriteString("# Managed by llmmesh (mode 0600)\n")
	for _, k := range keys {
		v := values[k]
		if strings.ContainsAny(k, "\r\n=") || strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("invalid newline or delimiter in env entry %q", k)
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
		b.WriteByte('\n')
	}
	return exporter.AtomicWriteFile(path, []byte(b.String()), 0o600)
}

// ParseBoolEnv interprets standard boolean env strings (1, true, yes, on).
func ParseBoolEnv(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// ApplyEnvDefaults exports non-empty KEY=VALUE entries from envMap into the
// current process environment ONLY when the variable is unset or blank.
// Returns the sorted list of variable names that were applied (never values).
func ApplyEnvDefaults(envMap map[string]string) []string {
	if len(envMap) == 0 {
		return nil
	}
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var applied []string
	for _, k := range keys {
		key := strings.TrimSpace(k)
		if key == "" || strings.ContainsAny(key, "=\x00 \t\r\n") {
			continue
		}
		val := strings.TrimSpace(envMap[k])
		if val == "" {
			continue
		}
		if existing, ok := os.LookupEnv(key); ok && strings.TrimSpace(existing) != "" {
			continue
		}
		if err := os.Setenv(key, val); err == nil {
			applied = append(applied, key)
		}
	}
	return applied
}

// MergeWriteEnvFileAtomic updates path with updates while preserving all other
// existing KEY=VALUE entries (e.g. LLMMESH_ENABLE_MODE_CONTROL, NODE_*_API_KEY).
// priorityKeys appear first in order, followed by preserved extra keys sorted alphabetically.
func MergeWriteEnvFileAtomic(path string, priorityKeys []string, updates map[string]string) error {
	merged, err := ReadEnvFile(path)
	if err != nil {
		return err
	}
	for k, v := range updates {
		merged[k] = v
	}
	seen := make(map[string]struct{}, len(merged))
	ordered := make([]string, 0, len(merged))
	for _, k := range priorityKeys {
		if _, dup := seen[k]; dup {
			continue
		}
		if _, ok := merged[k]; ok {
			seen[k] = struct{}{}
			ordered = append(ordered, k)
		}
	}
	var extras []string
	for k := range merged {
		if _, dup := seen[k]; !dup {
			extras = append(extras, k)
		}
	}
	sort.Strings(extras)
	ordered = append(ordered, extras...)
	return WriteEnvFileAtomic(path, ordered, merged)
}

// ParseServerList splits comma-separated server URLs, trims whitespace/trailing slashes,
// and deduplicates while preserving order.
func ParseServerList(raw string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		u := strings.TrimRight(strings.TrimSpace(part), "/")
		if u == "" {
			continue
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}
