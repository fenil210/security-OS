package gateway

import (
	"errors"
	"time"
)

// Inspection is an operator-readable view of a verified ledger. It excludes
// raw arguments, sealed proposals, raw responses, grant tokens and signatures.
// Keep the original ledger and independent checkpoint as primary evidence.
type Inspection struct {
	Summary Report      `json:"summary"`
	Events  []EventView `json:"events"`
}

type EventView struct {
	Sequence           uint64       `json:"sequence"`
	AtUTC              string       `json:"at_utc"`
	Kind               string       `json:"kind"`
	Actor              string       `json:"actor"`
	Tool               string       `json:"tool,omitempty"`
	State              State        `json:"state,omitempty"`
	DenialReason       DenialReason `json:"denial_reason,omitempty"`
	GrantHash          string       `json:"grant_sha256,omitempty"`
	ArgsHash           string       `json:"args_sha256,omitempty"`
	PolicyHash         string       `json:"policy_sha256,omitempty"`
	OperationID        string       `json:"operation_id,omitempty"`
	HTTPStatus         int          `json:"http_status,omitempty"`
	ResponseHash       string       `json:"response_sha256,omitempty"`
	ResponseSuppressed bool         `json:"response_suppressed,omitempty"`
	ReceiptHash        string       `json:"receipt_sha256,omitempty"`
	TargetEvidenceHash string       `json:"target_evidence_sha256,omitempty"`
	RecordHash         string       `json:"record_sha256"`
}

const maxReportEvents = 10000

// InspectTimeline validates the same transitions and chain as Inspect while
// holding a shared file lock. Reports exceeding the bound fail rather than
// silently omit records. This does not create, repair or mutate the ledger.
func InspectTimeline(path string) (Inspection, error) {
	out := Inspection{Events: make([]EventView, 0)}
	summary, err := inspect(path, func(r record) error {
		if len(out.Events) >= maxReportEvents {
			return errors.New("ledger exceeds report event limit; use inspect for aggregate counts")
		}
		e := r.Event
		v := EventView{Sequence: e.Sequence, AtUTC: time.Unix(0, e.AtUnixNano).UTC().Format(time.RFC3339Nano), Kind: e.Kind, RecordHash: r.Hash}
		if e.Denial != nil {
			v.Actor = e.Denial.Actor
			v.Tool = e.Denial.Tool
			v.GrantHash = e.Denial.GrantHash
			v.DenialReason = e.Denial.Reason
		} else {
			a := e.Grant
			v.Actor = a.Actor
			v.Tool = a.Tool
			v.State = a.State
			v.GrantHash = e.Key
			v.ArgsHash = a.ArgsHash
			v.PolicyHash = a.PolicyHash
			v.OperationID = a.OperationID
			v.HTTPStatus = a.HTTPStatus
			v.ResponseHash = a.ResponseHash
			v.ResponseSuppressed = a.ResponseSuppressed
			v.ReceiptHash = a.ReceiptHash
			if e.Receipt != nil {
				v.TargetEvidenceHash = e.Receipt.Statement.EvidenceSHA256
			}
		}
		out.Events = append(out.Events, v)
		return nil
	})
	if err != nil {
		return Inspection{}, err
	}
	out.Summary = summary
	return out, nil
}
