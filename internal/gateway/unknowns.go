package gateway

import (
	"cmp"
	"slices"
	"time"
)

type unknownMarker struct {
	sequence uint64
	at       int64
}

type ReceiptStatus string

const (
	ReceiptRequired      ReceiptStatus = "required"
	ReceiptNotConfigured ReceiptStatus = "not_configured"
	ReceiptSignerRevoked ReceiptStatus = "signer_revoked"
)

// UnknownView describes an unresolved reservation without exposing its grant
// token, raw arguments, target credential or signing key. Digests refer to the
// historical grant, not a potentially changed current policy.
type UnknownView struct {
	Sequence      uint64        `json:"sequence"`
	RecordedAtUTC string        `json:"recorded_at_utc"`
	Actor         string        `json:"actor"`
	Tool          string        `json:"tool"`
	GrantHash     string        `json:"grant_sha256"`
	OperationID   string        `json:"operation_id,omitempty"`
	ArgsHash      string        `json:"args_sha256"`
	PolicyHash    string        `json:"policy_sha256"`
	HTTPStatus    int           `json:"http_status,omitempty"`
	ReceiptStatus ReceiptStatus `json:"receipt_status"`
}
type UnknownPage struct {
	Operations []UnknownView `json:"operations"`
	NextAfter  uint64        `json:"next_after,omitempty"`
}

const unknownPageSize = 50

// Unknowns is a read-only operator view of unresolved outcomes, ordered by
// the durable sequence that first recorded unknown. New events get larger
// cursors; reconciled entries disappear. Pagination is a live view, not a
// fixed snapshot. The ledger remains the complete historical evidence.
func (g *Gateway) Unknowns(after uint64) (UnknownPage, error) {
	s := g.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return UnknownPage{}, ErrUnavailable
	}
	type entry struct {
		key    string
		marker unknownMarker
	}
	entries := make([]entry, 0)
	for key, m := range s.unknowns {
		if m.sequence > after {
			entries = append(entries, entry{key, m})
		}
	}
	slices.SortFunc(entries, func(a, b entry) int { return cmp.Compare(a.marker.sequence, b.marker.sequence) })
	out := UnknownPage{Operations: make([]UnknownView, 0, min(len(entries), unknownPageSize))}
	for _, e := range entries[:min(len(entries), unknownPageSize)] {
		grant := s.grants[e.key]
		status := ReceiptRequired
		if grant.ReceiptPublicKey == "" {
			status = ReceiptNotConfigured
		} else if _, revoked := g.revokedReceiptKeys[grant.ReceiptPublicKey]; revoked {
			status = ReceiptSignerRevoked
		}
		out.Operations = append(out.Operations, UnknownView{
			Sequence: e.marker.sequence, RecordedAtUTC: time.Unix(0, e.marker.at).UTC().Format(time.RFC3339Nano),
			Actor: grant.Actor, Tool: grant.Tool, GrantHash: e.key, OperationID: grant.OperationID,
			ArgsHash: grant.ArgsHash, PolicyHash: grant.PolicyHash, HTTPStatus: grant.HTTPStatus, ReceiptStatus: status,
		})
	}
	if len(entries) > unknownPageSize {
		out.NextAfter = out.Operations[len(out.Operations)-1].Sequence
	}
	return out, nil
}
