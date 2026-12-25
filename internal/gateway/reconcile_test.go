package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fenil210/security-OS/internal/testkit/witness"
	"github.com/fenil210/security-OS/receipt"
)

func TestIndependentSignedReconciliationAfterLostReply(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, untrusted, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := witness.NewLedger(false)
	signed := make(chan receipt.Signed, 2)
	target := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var req witness.Request
		if err = json.Unmarshal(body, &req); err != nil {
			t.Error(err)
			return
		}
		outcome := receipt.NotApplied
		evidence := []byte("target rejected before commit")
		if req.OperationID == "apply" {
			result, err := w.Commit(req)
			if err != nil {
				t.Error(err)
				return
			}
			evidence, err = json.Marshal(result)
			if err != nil {
				t.Error(err)
				return
			}
			outcome = receipt.Applied
		}
		// Independent target owns the key and computes the argument digest
		// from its actual request, not from the gateway's assertion.
		rct, err := receipt.Sign(priv, receipt.Statement{
			OperationID:  r.Header.Get("Proofgate-Operation-ID"),
			ArgsSHA256:   receipt.SHA256(body),
			PolicySHA256: r.Header.Get("Proofgate-Policy-SHA256"),
			Outcome:      outcome, EvidenceSHA256: receipt.SHA256(evidence),
			ObservedAtUnixNano: time.Now().UnixNano(),
		})
		if err != nil {
			t.Error(err)
			return
		}
		signed <- rct
		panic(http.ErrAbortHandler)
	}))
	defer target.Close()
	p := policyForTest(target.URL)
	p.ReceiptPublicKey = base64.StdEncoding.EncodeToString(pub)
	policies := map[string]Policy{"write": p}
	path := filepath.Join(t.TempDir(), "events.ndjson")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(s, policies, Options{})
	if err != nil {
		t.Fatal(err)
	}
	type call struct {
		token  string
		args   json.RawMessage
		signed receipt.Signed
	}
	var calls []call
	for _, args := range []json.RawMessage{
		json.RawMessage(`{"operation_id":"apply","value":1}`),
		json.RawMessage(`{"operation_id":"reject","value":1}`),
	} {
		token, err := g.Issue("alice", "write", args, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		r, err := g.Invoke(context.Background(), "alice", "write", token, args)
		if err != nil || r.State != Unknown || r.OperationID == "" {
			t.Fatalf("lost reply=%+v %v", r, err)
		}
		select {
		case rc := <-signed:
			calls = append(calls, call{token, args, rc})
			if rc.Statement.OperationID != r.OperationID {
				t.Fatal("operation correlation differs")
			}
		case <-time.After(time.Second):
			t.Fatal("target receipt missing")
		}
	}
	if got := w.Snapshot(); len(got) != 1 || got[0].OperationID != "apply" {
		t.Fatalf("independent effects: %v", got)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	g, err = New(s, policies, Options{})
	if err != nil {
		t.Fatal(err)
	}
	good := calls[0].signed
	badKey, err := receipt.Sign(untrusted, good.Statement)
	if err != nil {
		t.Fatal(err)
	}
	badBinding := good.Statement
	badBinding.ArgsSHA256 = calls[1].signed.Statement.ArgsSHA256
	wrongArgs, err := receipt.Sign(priv, badBinding)
	if err != nil {
		t.Fatal(err)
	}
	tamper := good
	tamper.Statement.Outcome = receipt.NotApplied
	cross := good.Statement
	cross.OperationID = calls[1].signed.Statement.OperationID
	crossReceipt, err := receipt.Sign(priv, cross)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []receipt.Signed{badKey, wrongArgs, tamper, crossReceipt} {
		if _, err = g.Reconcile(bad); !errors.Is(err, ErrDenied) {
			t.Fatalf("accepted invalid receipt: %v", err)
		}
	}
	wants := []State{ReconciledApplied, ReconciledNotApplied}
	for i, c := range calls {
		st, err := g.Reconcile(c.signed)
		if err != nil || st != wants[i] {
			t.Fatalf("reconcile=%s %v", st, err)
		}
		st, err = g.Reconcile(c.signed)
		if err != nil || st != wants[i] {
			t.Fatalf("idempotent reconcile=%s %v", st, err)
		}
		r, err := g.Invoke(context.Background(), "alice", "write", c.token, c.args)
		if err != nil || r.State != wants[i] || !r.Duplicate || r.ReceiptHash != receipt.Digest(c.signed) {
			t.Fatalf("reconciled repeat=%+v %v", r, err)
		}
	}
	if len(w.Snapshot()) != 1 {
		t.Fatal("reconciliation caused a new effect")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := Inspect(path)
	if err != nil || report.Grants[ReconciledApplied] != 1 || report.Grants[ReconciledNotApplied] != 1 {
		t.Fatalf("replayed report=%+v %v", report, err)
	}
	// A privileged file writer can recompute hashes, but cannot forge the
	// target signature. Modify the final reconciliation record in a copy.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	var last record
	if err = json.Unmarshal(lines[len(lines)-1], &last); err != nil {
		t.Fatal(err)
	}
	last.Event.Receipt.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	last.Event.Grant.ReceiptHash = receipt.Digest(*last.Event.Receipt)
	last.Hash = recordHash(last.Event)
	lines[len(lines)-1], err = json.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(t.TempDir(), "forged.ndjson")
	if err = os.WriteFile(copyPath, append(bytes.Join(lines, []byte("\n")), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Inspect(copyPath); err == nil {
		t.Fatal("replay accepted forged signature with recomputed chain")
	}
}

// Identical actor/request keys on two independent ledgers must not share a
// receipt identity. The target uses the same signing key and policy for both.
func TestReceiptCannotCrossIndependentLedgers(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed := make(chan receipt.Signed, 2)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		rc, err := receipt.Sign(priv, receipt.Statement{
			OperationID:        r.Header.Get("Proofgate-Operation-ID"),
			ArgsSHA256:         receipt.SHA256(body),
			PolicySHA256:       r.Header.Get("Proofgate-Policy-SHA256"),
			Outcome:            receipt.NotApplied,
			EvidenceSHA256:     receipt.SHA256([]byte("final target rejection")),
			ObservedAtUnixNano: time.Now().UnixNano(),
		})
		if err != nil {
			t.Error(err)
			return
		}
		signed <- rc
		panic(http.ErrAbortHandler)
	}))
	defer target.Close()
	p := policyForTest(target.URL)
	p.ReceiptPublicKey = base64.StdEncoding.EncodeToString(pub)
	policies := map[string]Policy{"write": p}
	args := json.RawMessage(`{"operation_id":"same","value":1}`)
	requestKey := make([]byte, 32)
	var receipts []receipt.Signed
	var gateways []*Gateway
	var ids []string
	for i := 0; i < 2; i++ {
		path := filepath.Join(t.TempDir(), "ledger.ndjson")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		g, err := New(s, policies, Options{RequestKey: requestKey})
		if err != nil {
			t.Fatal(err)
		}
		proposal, err := g.Propose("alice", "write", "same-client-key", args, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, proposal.ID)
		views, err := g.PendingRequests()
		if err != nil || len(views) != 1 {
			t.Fatalf("pending: %+v %v", views, err)
		}
		if _, err := g.Decide(proposal.ID, views[0].ArgsHash, views[0].PolicyHash, true); err != nil {
			t.Fatal(err)
		}
		response, err := g.Invoke(context.Background(), "alice", "write", proposal.ID, args)
		if err != nil || response.State != Unknown {
			t.Fatalf("invoke: %+v %v", response, err)
		}
		select {
		case rc := <-signed:
			if rc.Statement.OperationID != response.OperationID {
				t.Fatal("wrong correlation")
			}
			receipts = append(receipts, rc)
		case <-time.After(time.Second):
			t.Fatal("missing receipt")
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s, err = Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		g, err = New(s, policies, Options{RequestKey: requestKey})
		if err != nil {
			t.Fatal(err)
		}
		gateways = append(gateways, g)
	}
	if ids[0] != ids[1] {
		t.Fatal("test did not reproduce deterministic request identity")
	}
	if receipts[0].Statement.OperationID == receipts[1].Statement.OperationID {
		t.Fatal("receipt identity reused")
	}
	if _, err := gateways[1].Reconcile(receipts[0]); !errors.Is(err, ErrDenied) {
		t.Fatalf("cross-ledger receipt accepted: %v", err)
	}
	for i, g := range gateways {
		if state, err := g.Reconcile(receipts[i]); err != nil || state != ReconciledNotApplied {
			t.Fatalf("own receipt failed: %s %v", state, err)
		}
	}
}
