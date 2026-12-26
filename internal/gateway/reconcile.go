package gateway

import (
	"errors"

	"github.com/fenil210/security-OS/receipt"
)

func verifyReceipt(a Grant, r receipt.Signed) (State, error) {
	st := r.Statement
	if a.ReceiptPublicKey == "" || a.OperationID == "" || st.OperationID != a.OperationID || st.ArgsSHA256 != a.ArgsHash || st.PolicySHA256 != a.PolicyHash {
		return "", errors.New("receipt does not match the reserved grant")
	}
	pub, err := receipt.PublicKey(a.ReceiptPublicKey)
	if err != nil {
		return "", err
	}
	if err = receipt.Verify(pub, r); err != nil {
		return "", err
	}
	switch st.Outcome {
	case receipt.Applied:
		return ReconciledApplied, nil
	case receipt.NotApplied:
		return ReconciledNotApplied, nil
	default:
		return "", errors.New("unsupported receipt outcome")
	}
}

// Reconcile accepts an independently signed target statement for an unknown
// operation. The historical policy pins its signer. The operator must still
// trust the target and its key. No outcome permits re-dispatch of this grant.
func (g *Gateway) Reconcile(r receipt.Signed) (State, error) {
	s := g.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return "", ErrUnavailable
	}
	k := s.operations[r.Statement.OperationID]
	a, ok := s.grants[k]
	if !ok {
		return "", ErrDenied
	}
	if _, blocked := g.revokedReceiptKeys[a.ReceiptPublicKey]; blocked {
		return "", ErrDenied
	}
	state, err := verifyReceipt(a, r)
	if err != nil {
		return "", ErrDenied
	}
	hash := receipt.Digest(r)
	if a.State == state && a.ReceiptHash == hash {
		return state, nil
	}
	if a.State != Unknown {
		return "", ErrDenied
	}
	a.State = state
	a.ReceiptHash = hash
	if err = s.appendEvent(event{Kind: "reconcile", Key: k, Grant: &a, Receipt: &r}); err != nil {
		return "", err
	}
	return state, nil
}
