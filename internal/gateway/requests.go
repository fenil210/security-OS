package gateway

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

const maxPending = 20

// maxPendingPerActor bounds one actor's share of the global pending
// capacity so a single actor cannot starve the operator inbox.
const maxPendingPerActor = 5

type proposal struct {
	ID         string `json:"id"`
	TTLSeconds int64  `json:"ttl_seconds"`
	Sealed     []byte `json:"encrypted_args"`
}

// RequestView is operator-only. The argument string is the exact
// whitespace-normalized JSON that will be bound to an approved grant.
type RequestView struct {
	ID           string `json:"request_id"`
	Actor        string `json:"actor"`
	Tool         string `json:"tool"`
	Target       string `json:"target_url,omitempty"`
	ExpiresAtUTC string `json:"expires_at_utc"`
	ArgsJSON     string `json:"args_json"`
	ArgsHash     string `json:"args_sha256"`
	PolicyHash   string `json:"policy_sha256"`
	ExpiresAt    int64  `json:"expires_at_unix_nano"`
	CanApprove   bool   `json:"can_approve"`
	// Unreadable marks a pending request whose sealed arguments could not
	// be opened (wrong/rotated request key or corrupted ciphertext). Its
	// metadata and digests stay visible so the operator can still reject
	// it; it can never be approved in this state and ArgsJSON is empty.
	Unreadable bool `json:"unreadable,omitempty"`
}
type Proposed struct {
	ID        string `json:"request_id"`
	State     State  `json:"state"`
	ExpiresAt int64  `json:"expires_at_unix_nano"`
}

func validRequestKey(s string) bool {
	if len(s) < 8 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_:.", r) {
			return false
		}
	}
	return true
}
func proposalID(actor, key string) string {
	b, _ := json.Marshal([3]string{"proofgate/request/v1", actor, key})
	return digest(b)
}
func requestAAD(id string, g Grant) []byte {
	b, _ := json.Marshal(struct {
		ID, Actor, Tool, ArgsHash, PolicyHash string
		ExpiresAt                             int64
	}{id, g.Actor, g.Tool, g.ArgsHash, g.PolicyHash, g.ExpiresAt})
	return b
}
func (g *Gateway) seal(id string, a Grant, args []byte) ([]byte, error) {
	nonce := make([]byte, g.requestCipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.requestCipher.Seal(nonce, nonce, args, requestAAD(id, a)), nil
}
func (g *Gateway) unseal(p proposal, a Grant) ([]byte, error) {
	if g.requestCipher == nil {
		return nil, ErrUnavailable
	}
	n := g.requestCipher.NonceSize()
	if len(p.Sealed) < n {
		return nil, ErrUnavailable
	}
	b, err := g.requestCipher.Open(nil, p.Sealed[:n], p.Sealed[n:], requestAAD(p.ID, a))
	if err != nil || digest(b) != a.ArgsHash {
		return nil, ErrUnavailable
	}
	return b, nil
}

// Propose creates a durable, encrypted pending approval. The client request
// key is scoped to the authenticated actor. A retry cannot create a second
// approval request or mutate the original request.
func (g *Gateway) Propose(actor, tool, clientKey string, args json.RawMessage, ttl time.Duration) (Proposed, error) {
	if g.requestCipher == nil {
		return Proposed{}, ErrUnavailable
	}
	policy, ok := g.policies[tool]
	if !ok || ttl <= 0 || ttl > time.Duration(policy.MaxTTLSeconds)*time.Second || ttl%time.Second != 0 || !validRequestKey(clientKey) {
		return Proposed{}, ErrDenied
	}
	b, err := normalize(args)
	if err != nil || !policy.permits(actor, b) {
		return Proposed{}, ErrDenied
	}
	id := proposalID(actor, clientKey)
	key := digest([]byte(id))
	s := g.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return Proposed{}, ErrUnavailable
	}
	seconds := int64(ttl / time.Second)
	if old, exists := s.grants[key]; exists {
		p, found := s.proposals[key]
		if !found || p.ID != id || old.Actor != actor || old.Tool != tool || old.ArgsHash != digest(b) || old.PolicyHash != policy.hash || p.TTLSeconds != seconds {
			return Proposed{}, ErrDenied
		}
		return Proposed{ID: id, State: old.State, ExpiresAt: old.ExpiresAt}, nil
	}
	now := g.now()
	pending, pendingForActor := 0, 0
	for _, a := range s.grants {
		if a.State == Pending && a.ExpiresAt > now.UnixNano() {
			pending++
			if a.Actor == actor {
				pendingForActor++
			}
		}
	}
	if pending >= maxPending || pendingForActor >= maxPendingPerActor {
		return Proposed{}, errors.New("pending approval capacity reached")
	}
	a := Grant{Actor: actor, Tool: tool, ArgsHash: digest(b), PolicyHash: policy.hash, ReceiptPublicKey: policy.ReceiptPublicKey, ExpiresAt: now.Add(ttl).UnixNano(), State: Pending}
	sealed, err := g.seal(id, a, b)
	if err != nil {
		return Proposed{}, err
	}
	if err = s.appendEvent(event{Kind: "propose", Key: key, Grant: &a, Proposal: &proposal{ID: id, TTLSeconds: seconds, Sealed: sealed}}); err != nil {
		return Proposed{}, err
	}
	return Proposed{ID: id, State: Pending, ExpiresAt: a.ExpiresAt}, nil
}

// PendingRequests decrypts pending arguments only for the operator API.
// Expired proposals are not returned and cannot be approved. A proposal
// that cannot be unsealed degrades per item (Unreadable) instead of
// hiding every other pending request from the operator.
func (g *Gateway) PendingRequests() ([]RequestView, error) {
	if g.requestCipher == nil {
		return nil, ErrUnavailable
	}
	s := g.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return nil, ErrUnavailable
	}
	now := g.now().UnixNano()
	out := make([]RequestView, 0)
	for k, p := range s.proposals {
		a := s.grants[k]
		if a.State != Pending || a.ExpiresAt <= now {
			continue
		}
		view := RequestView{ID: p.ID, Actor: a.Actor, Tool: a.Tool, ArgsHash: a.ArgsHash, PolicyHash: a.PolicyHash, ExpiresAt: a.ExpiresAt, ExpiresAtUTC: time.Unix(0, a.ExpiresAt).UTC().Format(time.RFC3339)}
		b, err := g.unseal(p, a)
		if err != nil {
			view.Unreadable = true
			out = append(out, view)
			continue
		}
		policy, ok := g.policies[a.Tool]
		view.CanApprove = ok && policy.hash == a.PolicyHash && policy.permits(a.Actor, b)
		if view.CanApprove {
			view.Target = policy.URL
		}
		view.ArgsJSON = string(b)
		out = append(out, view)
	}
	slices.SortFunc(out, func(a, b RequestView) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// Decide atomically checks the operator's reviewed digests before enabling a
// pending grant. Rejection also requires the exact reviewed binding.
func (g *Gateway) Decide(id, argsHash, policyHash string, approve bool) (State, error) {
	if g.requestCipher == nil {
		return "", ErrUnavailable
	}
	s := g.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return "", ErrUnavailable
	}
	k := digest([]byte(id))
	p, ok := s.proposals[k]
	a, exists := s.grants[k]
	if !ok || !exists || p.ID != id || a.ArgsHash != argsHash || a.PolicyHash != policyHash {
		return "", ErrDenied
	}
	if a.State != Pending {
		if approve && a.State == Available || !approve && a.State == Rejected {
			return a.State, nil
		}
		return "", ErrDenied
	}
	if approve {
		policy, ok := g.policies[a.Tool]
		if !ok || policy.hash != a.PolicyHash || a.ExpiresAt <= g.now().UnixNano() {
			return "", ErrDenied
		}
		b, err := g.unseal(p, a)
		if err != nil {
			return "", err
		}
		if !policy.permits(a.Actor, b) {
			return "", ErrDenied
		}
		a.State = Available
		if err = s.append("approve", k, a); err != nil {
			return "", err
		}
		return a.State, nil
	}
	a.State = Rejected
	if err := s.append("reject", k, a); err != nil {
		return "", err
	}
	return a.State, nil
}
