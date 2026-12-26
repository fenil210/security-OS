package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fenil210/security-OS/internal/testkit/witness"
)

func TestDurableEncryptedProposalRequiresExactReview(t *testing.T) {
	w := witness.NewLedger(false)
	target := httptest.NewServer(w)
	defer target.Close()
	path := filepath.Join(t.TempDir(), "events.ndjson")
	key := bytes.Repeat([]byte{12}, 32)
	policies := map[string]Policy{"write": policyForTest(target.URL + "/effect")}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(s, policies, Options{RequestKey: key})
	if err != nil {
		t.Fatal(err)
	}
	args := json.RawMessage(`{"operation_id":"private-review-marker","value":1}`)
	p, err := g.Propose("alice", "write", "stable-request", args, time.Hour)
	if err != nil || p.State != Pending {
		t.Fatalf("propose=%+v %v", p, err)
	}
	if repeated, err := g.Propose("alice", "write", "stable-request", args, time.Hour); err != nil || repeated != p {
		t.Fatalf("retry=%+v %v", repeated, err)
	}
	if _, err = g.Propose("alice", "write", "stable-request", json.RawMessage(`{"operation_id":"private-review-marker","value":2}`), time.Hour); !errors.Is(err, ErrDenied) {
		t.Fatalf("request key mutated: %v", err)
	}
	r, err := g.Invoke(context.Background(), "alice", "write", p.ID, args)
	if err != nil || r.State != Pending || len(w.Snapshot()) != 0 {
		t.Fatalf("pending call dispatched: %+v %v", r, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("private-review-marker")) {
		t.Fatal("pending arguments persisted in plaintext")
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	wrong, err := New(s, policies, Options{RequestKey: bytes.Repeat([]byte{13}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	wrongViews, err := wrong.PendingRequests()
	if err != nil || len(wrongViews) != 1 || !wrongViews[0].Unreadable || wrongViews[0].CanApprove || wrongViews[0].ArgsJSON != "" {
		t.Fatalf("wrong key read should degrade per item: %+v %v", wrongViews, err)
	}
	g, err = New(s, policies, Options{RequestKey: key})
	if err != nil {
		t.Fatal(err)
	}
	views, err := g.PendingRequests()
	if err != nil || len(views) != 1 || views[0].ArgsJSON != string(args) || !views[0].CanApprove {
		t.Fatalf("pending after restart=%+v %v", views, err)
	}
	v := views[0]
	if _, err = g.Decide(v.ID, "wrong", v.PolicyHash, true); !errors.Is(err, ErrDenied) {
		t.Fatalf("approval ignored reviewed args hash: %v", err)
	}
	if _, err = wrong.Decide(v.ID, v.ArgsHash, v.PolicyHash, true); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("wrong key approved: %v", err)
	}
	if st, err := g.Decide(v.ID, v.ArgsHash, v.PolicyHash, true); err != nil || st != Available {
		t.Fatalf("approve=%s %v", st, err)
	}
	if _, err = g.Invoke(context.Background(), "bob", "write", p.ID, args); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong actor used approval: %v", err)
	}
	r, err = g.Invoke(context.Background(), "alice", "write", p.ID, args)
	if err != nil || r.State != Acknowledged || len(w.Snapshot()) != 1 {
		t.Fatalf("authorized effect=%+v %v; witness=%v", r, err, w.Snapshot())
	}
	r, err = g.Invoke(context.Background(), "alice", "write", p.ID, args)
	if err != nil || !r.Duplicate || len(w.Snapshot()) != 1 {
		t.Fatalf("repeat=%+v %v", r, err)
	}
}

func TestRejectedOrExpiredProposalCannotBecomeAvailable(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "events.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g, err := New(s, map[string]Policy{"write": policyForTest("http://127.0.0.1:1/effect")}, Options{RequestKey: bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	g.now = func() time.Time { return now }
	p, err := g.Propose("alice", "write", "reject-key", goodArgs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	views, err := g.PendingRequests()
	if err != nil || len(views) != 1 {
		t.Fatal("pending request unavailable")
	}
	v := views[0]
	if st, err := g.Decide(p.ID, v.ArgsHash, v.PolicyHash, false); err != nil || st != Rejected {
		t.Fatalf("reject=%s %v", st, err)
	}
	if _, err = g.Decide(p.ID, v.ArgsHash, v.PolicyHash, true); !errors.Is(err, ErrDenied) {
		t.Fatalf("re-approved rejection: %v", err)
	}
	if _, err = g.Invoke(context.Background(), "alice", "write", p.ID, goodArgs); !errors.Is(err, ErrDenied) {
		t.Fatalf("rejection allowed invoke: %v", err)
	}
	p, err = g.Propose("alice", "write", "expiry-key", goodArgs, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	views, err = g.PendingRequests()
	if err != nil || len(views) != 1 {
		t.Fatal("pending request unavailable")
	}
	v = views[0]
	now = now.Add(time.Second)
	if _, err = g.Decide(p.ID, v.ArgsHash, v.PolicyHash, true); !errors.Is(err, ErrDenied) {
		t.Fatalf("approved expired request: %v", err)
	}
	if views, err = g.PendingRequests(); err != nil || len(views) != 0 {
		t.Fatalf("expired still listed: %+v %v", views, err)
	}
}

func TestUnreadableProposalDoesNotHideOthers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.ndjson")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	policies := map[string]Policy{"write": policyForTest("http://127.0.0.1:1/effect")}
	g, err := New(s, policies, Options{RequestKey: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	bad, err := g.Propose("alice", "write", "old-key-request", goodArgs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Reopen the real ledger under a rotated key, then accept a new request.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	g, err = New(s, policies, Options{RequestKey: bytes.Repeat([]byte{8}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	good, err := g.Propose("bob", "write", "still-readable", goodArgs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	views, err := g.PendingRequests()
	if err != nil || len(views) != 2 {
		t.Fatalf("pending=%+v %v", views, err)
	}
	byID := map[string]RequestView{}
	for _, v := range views {
		byID[v.ID] = v
	}
	bv, gv := byID[bad.ID], byID[good.ID]
	if !bv.Unreadable || bv.CanApprove || bv.ArgsJSON != "" || bv.ArgsHash == "" {
		t.Fatalf("corrupt view=%+v", bv)
	}
	if gv.Unreadable || !gv.CanApprove || gv.ArgsJSON != string(goodArgs) {
		t.Fatalf("readable view=%+v", gv)
	}
	if _, err = g.Decide(bad.ID, bv.ArgsHash, bv.PolicyHash, true); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unreadable approved: %v", err)
	}
	// The operator can still reject the unreadable item to clear the inbox.
	if st, err := g.Decide(bad.ID, bv.ArgsHash, bv.PolicyHash, false); err != nil || st != Rejected {
		t.Fatalf("reject unreadable=%s %v", st, err)
	}
	if views, err = g.PendingRequests(); err != nil || len(views) != 1 || views[0].ID != good.ID {
		t.Fatalf("after reject=%+v %v", views, err)
	}
}

func TestPendingCapacityIsPerActorAndGlobal(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "events.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	actors := []string{"alice", "bob", "carol", "dave", "erin"}
	policy := Policy{URL: "http://127.0.0.1:1/effect", Actors: actors, MaxTTLSeconds: 86400, MaxArgumentBytes: 65536}
	g, err := New(s, map[string]Policy{"write": policy}, Options{RequestKey: bytes.Repeat([]byte{9}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	propose := func(actor string, n int) error {
		_, err := g.Propose(actor, "write", actor+"-key-"+string(rune('a'+n)), goodArgs, time.Hour)
		return err
	}
	for i := 0; i < maxPendingPerActor; i++ {
		if err := propose("alice", i); err != nil {
			t.Fatalf("alice %d: %v", i, err)
		}
	}
	if err := propose("alice", 0); err != nil {
		t.Fatalf("idempotent retry at cap: %v", err)
	}
	if err := propose("alice", maxPendingPerActor); err == nil {
		t.Fatal("per-actor pending cap not enforced")
	}
	// Alice at her cap must not starve other actors.
	for _, actor := range actors[1:4] {
		for i := 0; i < maxPendingPerActor; i++ {
			if err := propose(actor, i); err != nil {
				t.Fatalf("%s %d: %v", actor, i, err)
			}
		}
	}
	// Global cap (4 actors x per-actor cap = maxPending) still binds.
	if err := propose("erin", 0); err == nil {
		t.Fatal("global pending cap not enforced")
	}
	views, err := g.PendingRequests()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range views {
		if v.Actor == "alice" {
			if _, err = g.Decide(v.ID, v.ArgsHash, v.PolicyHash, false); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if err := propose("erin", 0); err != nil {
		t.Fatalf("rejection did not free capacity: %v", err)
	}
}
