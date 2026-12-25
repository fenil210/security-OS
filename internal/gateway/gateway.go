package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
	"unicode/utf8"
)

var (
	ErrDenied      = errors.New("grant denied")
	ErrUnavailable = errors.New("ledger unavailable")
)

const maxBody = 64 * 1024

type Gateway struct {
	store   *Store
	targets map[string]string
	client  *http.Client
	now     func() time.Time
}

type Result struct {
	State        State  `json:"state"`
	HTTPStatus   int    `json:"http_status,omitempty"`
	ResponseHash string `json:"response_sha256,omitempty"`
	Response     []byte `json:"response,omitempty"`
	Duplicate    bool   `json:"duplicate"`
}

// New copies the operator-controlled targets. Agents cannot submit a URL.
// Disable redirects so an approved tool cannot redirect the gateway elsewhere.
func New(s *Store, targets map[string]string) (*Gateway, error) {
	copyTargets := make(map[string]string, len(targets))
	for name, raw := range targets {
		u, err := url.Parse(raw)
		if name == "" || err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, fmt.Errorf("invalid target %q", name)
		}
		if u.Scheme == "http" {
			ip := net.ParseIP(u.Hostname())
			if ip == nil || !ip.IsLoopback() {
				return nil, fmt.Errorf("plaintext HTTP target %q must be loopback", name)
			}
		}
		copyTargets[name] = u.String()
	}
	if len(copyTargets) == 0 {
		return nil, errors.New("no tools configured")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &Gateway{store: s, targets: copyTargets, client: &http.Client{
		Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, now: time.Now}, nil
}

// normalize binds the exact JSON representation after stripping insignificant
// whitespace. Object order and number spelling remain significant. Reject
// duplicate keys to avoid ambiguous interpretations by another JSON parser.
func normalize(args json.RawMessage) ([]byte, error) {
	if len(args) == 0 || len(args) > maxBody || !utf8.Valid(args) || !json.Valid(args) {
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
	target, ok := g.targets[tool]
	if !ok || actor == "" || len(actor) > 256 || len(tool) > 256 || ttl <= 0 || ttl > 24*time.Hour {
		return "", ErrDenied
	}
	b, err := normalize(args)
	if err != nil {
		return "", ErrDenied
	}
	var token [32]byte
	if _, err = rand.Read(token[:]); err != nil {
		return "", err
	}
	raw := hex.EncodeToString(token[:])
	grant := Grant{Actor: actor, Tool: tool, ArgsHash: digest(b), PolicyHash: digest([]byte(target)), ExpiresAt: g.now().Add(ttl).UnixNano(), State: Available}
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
	target, ok := g.targets[tool]
	if !ok {
		return Result{}, ErrDenied
	}
	b, err := normalize(args)
	if err != nil {
		return Result{}, ErrDenied
	}
	// Construct the request before consuming approval. Do not supply GetBody or
	// an idempotency header: an arbitrary non-idempotent target must not be
	// replayed by the HTTP client after a lost response.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, io.NopCloser(bytes.NewReader(b)))
	if err != nil {
		return Result{}, err
	}
	req.ContentLength = int64(len(b))
	req.Header.Set("Content-Type", "application/json")
	key := digest([]byte(token))
	s := g.store
	s.mu.Lock()
	if s.poisoned {
		s.mu.Unlock()
		return Result{}, ErrUnavailable
	}
	a, ok := s.grants[key]
	if !ok || a.Actor != actor || a.Tool != tool || a.ArgsHash != digest(b) || a.PolicyHash != digest([]byte(target)) || a.State == Revoked {
		s.mu.Unlock()
		return Result{}, ErrDenied
	}
	if a.State != Available {
		s.mu.Unlock()
		return Result{State: a.State, HTTPStatus: a.HTTPStatus, ResponseHash: a.ResponseHash, Duplicate: true}, nil
	}
	if g.now().UnixNano() >= a.ExpiresAt {
		s.mu.Unlock()
		return Result{}, ErrDenied
	}
	a.State = Reserved
	if err = s.append("reserve", key, a); err != nil {
		s.mu.Unlock()
		return Result{}, err
	}
	s.mu.Unlock()
	a.State = Unknown
	var response []byte
	resp, callErr := g.client.Do(req)
	if resp != nil {
		a.HTTPStatus = resp.StatusCode
		response, err = io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		resp.Body.Close()
		if callErr == nil && err == nil && len(response) <= maxBody && resp.StatusCode >= 200 && resp.StatusCode < 300 {
			a.State = Acknowledged
			a.ResponseHash = digest(response)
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
	return Result{State: a.State, HTTPStatus: a.HTTPStatus, ResponseHash: a.ResponseHash, Response: response}, nil
}
