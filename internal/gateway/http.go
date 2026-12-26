package gateway

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"github.com/fenil210/security-OS/receipt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Credentials struct {
	Admin string
	// Agents map authenticated actor identities to distinct bearer tokens.
	Agents map[string]string
}

// Handler separates operator approval authority from authenticated agent
// execution. Token values are never persisted in the gateway ledger.
func (g *Gateway) Handler(c Credentials) (http.Handler, error) {
	if len(c.Admin) < 32 || len(c.Agents) == 0 {
		return nil, errors.New("admin and agent tokens of at least 32 characters required")
	}
	adminHash := digest([]byte(c.Admin))
	actors := make(map[string]string, len(c.Agents))
	actorSet := make(map[string]struct{}, len(c.Agents))
	for actor, token := range c.Agents {
		if actor == "" || len(actor) > 256 || len(token) < 32 {
			return nil, errors.New("invalid actor or token")
		}
		h := digest([]byte(token))
		if h == adminHash || actors[h] != "" {
			return nil, errors.New("admin and agent tokens must be distinct")
		}
		actors[h] = actor
		actorSet[actor] = struct{}{}
	}
	for _, p := range g.policies {
		if p.bearer != "" {
			h := digest([]byte(p.bearer))
			if h == adminHash || actors[h] != "" {
				return nil, errors.New("target credentials must differ from gateway credentials")
			}
		}
	}
	read := func(w http.ResponseWriter, r *http.Request, dst any) bool {
		r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
		defer r.Body.Close()
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "invalid request", 400)
			return false
		}
		normalized, err := normalizeJSON(raw, 128*1024)
		if err != nil {
			http.Error(w, "invalid request", 400)
			return false
		}
		d := json.NewDecoder(bytes.NewReader(normalized))
		d.DisallowUnknownFields()
		if err := d.Decode(dst); err != nil {
			http.Error(w, "invalid request", 400)
			return false
		}
		if err := d.Decode(new(any)); err != io.EOF {
			http.Error(w, "invalid trailing data", 400)
			return false
		}
		return true
	}
	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(v)
	}
	unauthorized := func(w http.ResponseWriter) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", 401)
	}
	hash := func(r *http.Request) string {
		a := r.Header.Get("Authorization")
		if !strings.HasPrefix(a, "Bearer ") {
			return ""
		}
		return digest([]byte(strings.TrimPrefix(a, "Bearer ")))
	}
	admin := func(r *http.Request) bool { return subtle.ConstantTimeCompare([]byte(hash(r)), []byte(adminHash)) == 1 }
	fail := func(w http.ResponseWriter, err error) {
		if errors.Is(err, ErrDenied) {
			http.Error(w, "grant denied", 403)
		} else {
			http.Error(w, "ledger or gateway unavailable", 503)
		}
	}
	m := http.NewServeMux()
	m.HandleFunc("GET /v1/tools", func(w http.ResponseWriter, r *http.Request) {
		actor := actors[hash(r)]
		if actor == "" {
			unauthorized(w)
			return
		}
		write(w, g.Catalog(actor))
	})
	m.HandleFunc("POST /v1/grants", func(w http.ResponseWriter, r *http.Request) {
		if !admin(r) {
			unauthorized(w)
			return
		}
		var in struct {
			Actor      string          `json:"actor"`
			Tool       string          `json:"tool"`
			Args       json.RawMessage `json:"args"`
			TTLSeconds int64           `json:"ttl_seconds"`
		}
		if !read(w, r, &in) {
			return
		}
		if in.TTLSeconds <= 0 || in.TTLSeconds > 86400 {
			http.Error(w, "ttl_seconds must be 1–86400", 400)
			return
		}
		if _, known := actorSet[in.Actor]; !known {
			http.Error(w, "unknown actor", 400)
			return
		}
		token, err := g.Issue(in.Actor, in.Tool, in.Args, time.Duration(in.TTLSeconds)*time.Second)
		if err != nil {
			fail(w, err)
			return
		}
		write(w, struct {
			Grant string `json:"grant"`
		}{token})
	})
	m.HandleFunc("POST /v1/revoke", func(w http.ResponseWriter, r *http.Request) {
		if !admin(r) {
			unauthorized(w)
			return
		}
		var in struct {
			Grant string `json:"grant"`
		}
		if !read(w, r, &in) {
			return
		}
		if err := g.Revoke(in.Grant); err != nil {
			fail(w, err)
			return
		}
		write(w, struct {
			State State `json:"state"`
		}{Revoked})
	})
	m.HandleFunc("POST /v1/invoke", func(w http.ResponseWriter, r *http.Request) {
		actor := actors[hash(r)]
		if actor == "" {
			unauthorized(w)
			return
		}
		var in struct {
			Tool  string          `json:"tool"`
			Grant string          `json:"grant"`
			Args  json.RawMessage `json:"args"`
		}
		if !read(w, r, &in) {
			return
		}
		result, err := g.Invoke(r.Context(), actor, in.Tool, in.Grant, in.Args)
		if err != nil {
			fail(w, err)
			return
		}
		write(w, result)
	})
	m.HandleFunc("POST /v1/status", func(w http.ResponseWriter, r *http.Request) {
		actor := actors[hash(r)]
		if actor == "" {
			unauthorized(w)
			return
		}
		var in struct {
			Grant string `json:"grant"`
		}
		if !read(w, r, &in) {
			return
		}
		result, err := g.Status(actor, in.Grant)
		if err != nil {
			fail(w, err)
			return
		}
		write(w, result)
	})

	// Agents can ask for approval, never approve a request.
	m.HandleFunc("POST /v1/requests", func(w http.ResponseWriter, r *http.Request) {
		actor := actors[hash(r)]
		if actor == "" {
			unauthorized(w)
			return
		}
		var in struct {
			Tool       string          `json:"tool"`
			RequestKey string          `json:"request_key"`
			Args       json.RawMessage `json:"args"`
			TTLSeconds int64           `json:"ttl_seconds"`
		}
		if !read(w, r, &in) {
			return
		}
		if in.TTLSeconds <= 0 || in.TTLSeconds > 86400 {
			http.Error(w, "ttl_seconds must be 1-86400", 400)
			return
		}
		result, err := g.Propose(actor, in.Tool, in.RequestKey, in.Args, time.Duration(in.TTLSeconds)*time.Second)
		if err != nil {
			fail(w, err)
			return
		}
		write(w, result)
	})
	m.HandleFunc("GET /v1/requests", func(w http.ResponseWriter, r *http.Request) {
		if !admin(r) {
			unauthorized(w)
			return
		}
		requests, err := g.PendingRequests()
		if err != nil {
			fail(w, err)
			return
		}
		write(w, requests)
	})
	m.HandleFunc("POST /v1/decide", func(w http.ResponseWriter, r *http.Request) {
		if !admin(r) {
			unauthorized(w)
			return
		}
		var in struct {
			ID         string `json:"request_id"`
			ArgsHash   string `json:"args_sha256"`
			PolicyHash string `json:"policy_sha256"`
			Decision   string `json:"decision"`
		}
		if !read(w, r, &in) {
			return
		}
		if in.Decision != "approve" && in.Decision != "reject" {
			http.Error(w, "decision must be approve or reject", 400)
			return
		}
		state, err := g.Decide(in.ID, in.ArgsHash, in.PolicyHash, in.Decision == "approve")
		if err != nil {
			fail(w, err)
			return
		}
		write(w, struct {
			State State `json:"state"`
		}{state})
	})

	m.HandleFunc("GET /v1/unknowns", func(w http.ResponseWriter, r *http.Request) {
		if !admin(r) {
			unauthorized(w)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) > 1 {
			http.Error(w, "invalid cursor", 400)
			return
		}
		var after uint64
		if len(query) > 0 {
			vals, ok := query["after"]
			if !ok || len(vals) != 1 {
				http.Error(w, "invalid cursor", 400)
				return
			}
			after, err = strconv.ParseUint(vals[0], 10, 64)
			if err != nil {
				http.Error(w, "invalid cursor", 400)
				return
			}
		}
		result, err := g.Unknowns(after)
		if err != nil {
			fail(w, err)
			return
		}
		write(w, result)
	})
	m.HandleFunc("POST /v1/reconcile", func(w http.ResponseWriter, r *http.Request) {
		if !admin(r) {
			unauthorized(w)
			return
		}
		var in receipt.Signed
		if !read(w, r, &in) {
			return
		}
		state, err := g.Reconcile(in)
		if err != nil {
			fail(w, err)
			return
		}
		write(w, struct {
			State       State  `json:"state"`
			ReceiptHash string `json:"receipt_sha256"`
		}{state, receipt.Digest(in)})
	})

	return m, nil
}
