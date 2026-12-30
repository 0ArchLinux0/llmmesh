package setup

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// InvitePrefix identifies version 1 llmmesh invite tokens.
const InvitePrefix = "llmmesh_inv1_"

// InvitePayload encodes the Primary control plane URL and Bearer API token.
type InvitePayload struct {
	Primary string `json:"primary"`
	Token   string `json:"token"`
}

func validatePrimaryURL(raw string) (string, error) {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if u == "" {
		return "", errors.New("primary URL is required")
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return "", fmt.Errorf("invalid primary URL %q: %w", raw, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("primary URL scheme must be http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("primary URL %q is missing host", raw)
	}
	return u, nil
}

func validateInviteToken(tok string) (string, error) {
	t := strings.TrimSpace(tok)
	if t == "" {
		return "", errors.New("API token is required")
	}
	if strings.ContainsAny(t, " \t\r\n") {
		return "", errors.New("API token must not contain whitespace or newlines")
	}
	return t, nil
}

// EncodeInvite creates a compact llmmesh_inv1_<base64url(json{primary,token})> token.
func EncodeInvite(primary, token string) (string, error) {
	cleanPrimary, err := validatePrimaryURL(primary)
	if err != nil {
		return "", err
	}
	cleanToken, err := validateInviteToken(token)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(InvitePayload{
		Primary: cleanPrimary,
		Token:   cleanToken,
	})
	if err != nil {
		return "", fmt.Errorf("marshal invite payload: %w", err)
	}
	return InvitePrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeInvite validates and parses a llmmesh_inv1_... invite token.
func DecodeInvite(raw string) (InvitePayload, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, InvitePrefix) {
		return InvitePayload{}, fmt.Errorf("invalid invite token: must start with %q", InvitePrefix)
	}
	encoded := strings.TrimRight(strings.TrimPrefix(s, InvitePrefix), "=")
	if encoded == "" {
		return InvitePayload{}, errors.New("invalid invite token: empty payload")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return InvitePayload{}, fmt.Errorf("invalid invite token base64url encoding: %w", err)
	}
	var payload InvitePayload
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return InvitePayload{}, fmt.Errorf("invalid invite token JSON payload: %w", err)
	}
	cleanPrimary, err := validatePrimaryURL(payload.Primary)
	if err != nil {
		return InvitePayload{}, fmt.Errorf("invalid invite primary URL: %w", err)
	}
	cleanToken, err := validateInviteToken(payload.Token)
	if err != nil {
		return InvitePayload{}, fmt.Errorf("invalid invite token field: %w", err)
	}
	payload.Primary = cleanPrimary
	payload.Token = cleanToken
	return payload, nil
}

// ResolveInvite obtains Primary URL + token with precedence:
// 1. positional invite arg
// 2. --invite-file
// 3. LLMMESH_INVITE env var
// 4. explicit --primary (+ --token or LLMMESH_API_TOKEN fallback)
//
// When an invite token is supplied via sources 1-3, its embedded token is never
// overridden by ambient LLMMESH_API_TOKEN.
func ResolveInvite(posArg, envVal, inviteFile, primaryFlag, tokenFlag string) (InvitePayload, error) {
	if s := strings.TrimSpace(posArg); s != "" {
		return DecodeInvite(s)
	}
	if fp := strings.TrimSpace(inviteFile); fp != "" {
		data, err := os.ReadFile(fp)
		if err != nil {
			return InvitePayload{}, fmt.Errorf("read invite file %s: %w", fp, err)
		}
		return DecodeInvite(string(data))
	}
	if s := strings.TrimSpace(envVal); s != "" {
		return DecodeInvite(s)
	}
	if strings.TrimSpace(primaryFlag) != "" {
		cleanPrimary, err := validatePrimaryURL(primaryFlag)
		if err != nil {
			return InvitePayload{}, err
		}
		tok := strings.TrimSpace(tokenFlag)
		if tok == "" {
			tok = strings.TrimSpace(os.Getenv("LLMMESH_API_TOKEN"))
		}
		cleanToken, err := validateInviteToken(tok)
		if err != nil {
			return InvitePayload{}, fmt.Errorf("with --primary, pass --token or set LLMMESH_API_TOKEN: %w", err)
		}
		return InvitePayload{Primary: cleanPrimary, Token: cleanToken}, nil
	}
	return InvitePayload{}, errors.New("invite token is required (pass as arg, --invite-file, LLMMESH_INVITE, or --primary + --token)")
}
