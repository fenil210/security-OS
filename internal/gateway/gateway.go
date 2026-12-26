package gateway

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/fenil210/security-OS/receipt"
)

var (
	ErrDenied      = errors.New("grant denied")
	ErrUnavailable = errors.New("ledger unavailable")
)

const maxBody = 64 * 1024

type Gateway struct {
	store              *Store
	policies           map[string]toolPolicy
	client             *http.Client
	now                func() time.Time
	requestCipher      cipher.AEAD
	revokedReceiptKeys map[string]struct{}
}

type Result struct {
	State              State  `json:"state"`
	HTTPStatus         int    `json:"http_status,omitempty"`
	ResponseHash       string `json:"response_sha256,omitempty"`
	ResponseSuppressed bool   `json:"response_suppressed,omitempty"`
	Response           []byte `json:"response,omitempty"`
	OperationID        string `json:"operation_id,omitempty"`
	ReceiptHash        string `json:"receipt_sha256,omitempty"`
	Duplicate          bool   `json:"duplicate"`
}

// Options holds secrets resolved at the trusted process boundary.
type Options struct {
	RequestKey         []byte
	TargetTokens       map[string]string // keyed by operator-configured environment name
	RevokedReceiptKeys []string          // canonical base64 Ed25519 public keys
}

// New copies operator-controlled targets and disables redirects and proxy routing.
// Agents cannot submit a URL or a downstream credential.
func New(s *Store, policies map[string]Policy, options Options) (*Gateway, error) {
	compiled, err := compilePolicies(policies, options.TargetTokens)
	if err != nil {
		return nil, err
	}
	revoked := make(map[string]struct{}, len(options.RevokedReceiptKeys))
	for _, key := range options.RevokedReceiptKeys {
		if _, err := receipt.PublicKey(key); err != nil {
			return nil, errors.New("invalid revoked receipt public key")
		}
		revoked[key] = struct{}{}
	}
	for _, p := range compiled {
		if _, blocked := revoked[p.ReceiptPublicKey]; blocked {
			return nil, errors.New("active policy pins a revoked receipt key")
		}
	}
	requestKey := options.RequestKey
	var aead cipher.AEAD
	if len(requestKey) > 0 {
		if len(requestKey) != 32 {
			return nil, errors.New("request key must contain 32 bytes")
		}
		for _, p := range compiled {
			if p.bearer != "" && p.bearer == hex.EncodeToString(requestKey) {
				return nil, errors.New("target credential must differ from request encryption key")
			}
		}
		block, err := aes.NewCipher(requestKey)
		if err != nil {
			return nil, err
		}
		aead, err = cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &Gateway{store: s, policies: compiled, client: &http.Client{
		Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, now: time.Now, requestCipher: aead, revokedReceiptKeys: revoked}, nil
}

// normalize binds the exact JSON representation after stripping insignificant
// whitespace. Object order and number spelling remain significant. Reject
// duplicate keys to avoid ambiguous interpretations by another JSON parser.
func normalize(args json.RawMessage) ([]byte, error) {
	return normalizeJSON(args, maxBody)
}
func normalizeJSON(args []byte, limit int) ([]byte, error) {
	if len(args) == 0 || len(args) > limit || !utf8.Valid(args) || !json.Valid(args) {
		return nil, errors.New("invalid argument JSON")
	}
	d := json.NewDecoder(bytes.NewReader(args))
	d.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return errors.New("JSON nesting limit")
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			keys := map[string]struct{}{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				key, ok := k.(string)
				if !ok {
					return errors.New("invalid object key")
				}
				if _, ok = keys[key]; ok {
					return errors.New("duplicate JSON key")
				}
				keys[key] = struct{}{}
				if err = walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		case json.Delim('['):
			for d.More() {
				if err = walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	if err := walk(0); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := json.Compact(&b, args); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func (g *Gateway) Issue(actor, tool string, args json.RawMessage, ttl time.Duration) (string, error) {
	policy, ok := g.policies[tool]
	if !ok || ttl <= 0 || ttl > time.Duration(policy.MaxTTLSeconds)*time.Second {
		return "", ErrDenied
	}
	b, err := normalize(args)
	if err != nil || !policy.permits(actor, b) {
		return "", ErrDenied
	}
	var token [32]byte
	if _, err = rand.Read(token[:]); err != nil {
		return "", err
	}
	raw := hex.EncodeToString(token[:])
	grant := Grant{Actor: actor, Tool: tool, ArgsHash: digest(b), PolicyHash: policy.hash, ReceiptPublicKey: policy.ReceiptPublicKey, ExpiresAt: g.now().Add(ttl).UnixNano(), State: Available}
	g.store.mu.Lock()
	defer g.store.mu.Unlock()
	if err = g.store.append("issue", digest([]byte(raw)), grant); err != nil {
		return "", err
	}
	return raw, nil
}

func (g *Gateway) Revoke(token string) error {
	s := g.store
	s.mu.Lock()
	defer s.mu.Unlock()
	k := digest([]byte(token))
	a, ok := s.grants[k]
	if !ok {
		return ErrDenied
	}
	if a.State == Revoked {
		return nil
	}
	if a.State != Available {
		return ErrDenied
	}
	a.State = Revoked
	return s.append("revoke", k, a)
}

func (g *Gateway) Invoke(ctx context.Context, actor, tool, token string, args json.RawMessage) (Result, error) {
	policy, ok := g.policies[tool]
	if !ok {
		return Result{}, g.reject(actor, "", token, DeniedUnknownTool)
	}
	b, err := normalize(args)
	if err != nil {
		return Result{}, g.reject(actor, tool, token, DeniedInvalidArguments)
	}
	if !policy.permits(actor, b) {
		return Result{}, g.reject(actor, tool, token, DeniedPolicy)
	}
	// Construct the request before consuming approval. Do not supply GetBody or
	// an idempotency header: an arbitrary non-idempotent target must not be
	// replayed by the HTTP client after a lost response.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, policy.URL, io.NopCloser(bytes.NewReader(b)))
	if err != nil {
		return Result{}, err
	}
	req.ContentLength = int64(len(b))
	req.Header.Set("Content-Type", "application/json")
	if policy.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+policy.bearer)
	}
	key := digest([]byte(token))
	s := g.store
	s.mu.Lock()
	if s.poisoned {
		s.mu.Unlock()
		return Result{}, ErrUnavailable
	}
	a, ok := s.grants[key]
	if !ok || a.Actor != actor || a.Tool != tool || a.ArgsHash != digest(b) || a.PolicyHash != policy.hash || a.State == Revoked || a.State == Rejected {
		reason := DeniedBinding
		if !ok {
			reason = DeniedMissingGrant
		} else if a.State == Revoked {
			reason = DeniedRevoked
		} else if a.State == Rejected {
			reason = DeniedRejected
		}
		err = s.reject(actor, tool, token, reason)
		s.mu.Unlock()
		return Result{}, err
	}
	if a.State != Available {
		s.mu.Unlock()
		return resultFor(a, true, nil), nil
	}
	if g.now().UnixNano() >= a.ExpiresAt {
		err = s.reject(actor, tool, token, DeniedExpired)
		s.mu.Unlock()
		return Result{}, err
	}
	a.State = Reserved
	if a.ReceiptPublicKey != "" {
		var id [32]byte
		if _, err = rand.Read(id[:]); err != nil {
			s.mu.Unlock()
			return Result{}, err
		}
		a.OperationID = hex.EncodeToString(id[:])
	}
	if err = s.append("reserve", key, a); err != nil {
		s.mu.Unlock()
		return Result{}, err
	}
	s.mu.Unlock()
	if a.ReceiptPublicKey != "" {
		req.Header.Set("Proofgate-Operation-ID", a.OperationID)
		req.Header.Set("Proofgate-Policy-SHA256", a.PolicyHash)
	}
	a.State = Unknown
	var response []byte
	resp, callErr := g.client.Do(req)
	if resp != nil {
		a.HTTPStatus = resp.StatusCode
		response, err = io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		resp.Body.Close()
		if callErr == nil && err == nil && len(response) <= maxBody && resp.StatusCode >= 200 && resp.StatusCode < 300 {
			a.State = Acknowledged
			// Defensive guard against a target accidentally echoing the
			// exact bearer we sent. Do not expose the body or a digest
			// that could be a hash of the credential itself. This is not
			// a general detector for transformed secrets.
			if policy.bearer != "" && bytes.Contains(response, []byte(policy.bearer)) {
				a.ResponseSuppressed = true
				response = nil
			} else {
				a.ResponseHash = digest(response)
			}
		} else {
			response = nil
		}
	}
	// Cancellation/disconnect or non-2xx after dispatch is ambiguous, never a retry.
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = s.append("finish", key, a); err != nil {
		return Result{State: Unknown}, err
	}
	return resultFor(a, false, response), nil
}

func (g *Gateway) reject(actor, tool, token string, reason DenialReason) error {
	g.store.mu.Lock()
	defer g.store.mu.Unlock()
	return g.store.reject(actor, tool, token, reason)
}

// GrantStatus is a read-only description of the caller's grant. A grant may
// still be available in the ledger but ineligible under current policy/expiry.
type GrantStatus struct {
	State              State  `json:"state"`
	ExpiresAt          int64  `json:"expires_at_unix_nano"`
	Eligible           bool   `json:"eligible"`
	HTTPStatus         int    `json:"http_status,omitempty"`
	ResponseHash       string `json:"response_sha256,omitempty"`
	ResponseSuppressed bool   `json:"response_suppressed,omitempty"`
	OperationID        string `json:"operation_id,omitempty"`
	ReceiptHash        string `json:"receipt_sha256,omitempty"`
}

func (g *Gateway) Status(actor, token string) (GrantStatus, error) {
	s := g.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return GrantStatus{}, ErrUnavailable
	}
	a, ok := s.grants[digest([]byte(token))]
	if !ok || a.Actor != actor {
		return GrantStatus{}, ErrDenied
	}
	p, ok := g.policies[a.Tool]
	eligible := a.State == Available && ok && p.hash == a.PolicyHash && g.now().UnixNano() < a.ExpiresAt
	out := GrantStatus{State: a.State, ExpiresAt: a.ExpiresAt, Eligible: eligible, HTTPStatus: a.HTTPStatus, ResponseHash: a.ResponseHash, ResponseSuppressed: a.ResponseSuppressed, ReceiptHash: a.ReceiptHash}
	out.OperationID = a.OperationID
	return out, nil
}

func resultFor(a Grant, duplicate bool, response []byte) Result {
	out := Result{State: a.State, HTTPStatus: a.HTTPStatus, ResponseHash: a.ResponseHash, ResponseSuppressed: a.ResponseSuppressed, Response: response, Duplicate: duplicate, ReceiptHash: a.ReceiptHash}
	out.OperationID = a.OperationID
	return out
}
