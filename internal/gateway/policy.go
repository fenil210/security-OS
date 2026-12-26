package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fenil210/security-OS/receipt"
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// Policy is trusted operator configuration, never agent input. A change in
// any field invalidates unused grants issued under the previous policy.
type Policy struct {
	URL               string   `json:"url"`
	Description       string   `json:"description,omitempty"`
	Actors            []string `json:"actors"`
	MaxTTLSeconds     int64    `json:"max_ttl_seconds"`
	MaxArgumentBytes  int      `json:"max_argument_bytes"`
	ReceiptPublicKey  string   `json:"receipt_public_key,omitempty"`
	AuthTokenEnv      string   `json:"auth_token_env,omitempty"`
	CredentialVersion string   `json:"credential_version,omitempty"`
}

type toolPolicy struct {
	Policy
	hash   string
	bearer string
}

func compilePolicies(policies map[string]Policy, tokens map[string]string) (map[string]toolPolicy, error) {
	if len(policies) == 0 || len(policies) > 32 {
		return nil, errors.New("configure between 1 and 32 tool policies")
	}
	out := make(map[string]toolPolicy, len(policies))
	for name, p := range policies {
		u, err := url.Parse(p.URL)
		if name == "" || len(name) > 256 || err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, fmt.Errorf("invalid target for tool %q", name)
		}
		if u.Scheme == "http" {
			ip := net.ParseIP(u.Hostname())
			if ip == nil || !ip.IsLoopback() {
				return nil, fmt.Errorf("plaintext HTTP target %q must be loopback", name)
			}
		}
		if len(p.Description) > 256 || !utf8.ValidString(p.Description) {
			return nil, fmt.Errorf("invalid description for tool %q", name)
		}
		if len(p.Actors) == 0 || p.MaxTTLSeconds <= 0 || p.MaxTTLSeconds > 86400 || p.MaxArgumentBytes <= 0 || p.MaxArgumentBytes > maxBody {
			return nil, fmt.Errorf("invalid limits or missing actors for tool %q", name)
		}
		if p.ReceiptPublicKey != "" {
			if _, err := receipt.PublicKey(p.ReceiptPublicKey); err != nil {
				return nil, fmt.Errorf("invalid receipt public key for tool %q", name)
			}
		}
		if (p.AuthTokenEnv == "") != (p.CredentialVersion == "") || len(p.CredentialVersion) > 128 {
			return nil, fmt.Errorf("tool %q needs both auth_token_env and credential_version", name)
		}
		bearer := ""
		if p.AuthTokenEnv != "" {
			bearer = tokens[p.AuthTokenEnv]
			if !validBearer(bearer) {
				return nil, fmt.Errorf("missing or invalid target credential for tool %q", name)
			}
		}
		p.URL = u.String()
		p.Actors = slices.Clone(p.Actors)
		slices.Sort(p.Actors)
		for i, actor := range p.Actors {
			if actor == "" || len(actor) > 256 || (i > 0 && p.Actors[i-1] == actor) {
				return nil, fmt.Errorf("invalid or repeated actor for tool %q", name)
			}
		}
		raw, _ := json.Marshal(p)
		out[name] = toolPolicy{Policy: p, hash: digest(raw), bearer: bearer}
	}
	return out, nil
}
func (p toolPolicy) permits(actor string, args []byte) bool {
	return slices.Contains(p.Actors, actor) && len(args) <= p.MaxArgumentBytes
}

// RFC 6750 b64token grammar; reject whitespace and header control characters.
func validBearer(token string) bool {
	if len(token) == 0 || len(token) > 4096 {
		return false
	}
	trimmed := strings.TrimRight(token, "=")
	if trimmed == "" {
		return false
	}
	for _, r := range trimmed {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~+/", r) {
			return false
		}
	}
	return true
}

// ToolView exposes only the information an authenticated caller needs to ask
// for approval. Targets, credentials, signer pins and other actors stay private.
type ToolView struct {
	Name             string `json:"name"`
	Description      string `json:"description,omitempty"`
	MaxTTLSeconds    int64  `json:"max_ttl_seconds"`
	MaxArgumentBytes int    `json:"max_argument_bytes"`
}
type ToolCatalog struct {
	RequestsEnabled bool       `json:"requests_enabled"`
	Tools           []ToolView `json:"tools"`
}

func (g *Gateway) Catalog(actor string) ToolCatalog {
	out := ToolCatalog{RequestsEnabled: g.requestCipher != nil, Tools: make([]ToolView, 0)}
	for name, p := range g.policies {
		if slices.Contains(p.Actors, actor) {
			out.Tools = append(out.Tools, ToolView{Name: name, Description: p.Description, MaxTTLSeconds: p.MaxTTLSeconds, MaxArgumentBytes: p.MaxArgumentBytes})
		}
	}
	slices.SortFunc(out.Tools, func(a, b ToolView) int { return strings.Compare(a.Name, b.Name) })
	return out
}
