package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fenil210/security-OS/internal/testkit/witness"
)

var goodArgs = json.RawMessage(`{"operation_id":"sample","value":1}`)

func TestAuthorizationAndConcurrentReservation(t *testing.T) {
	ledger := witness.NewLedger(false)
	target := httptest.NewServer(ledger)
	defer target.Close()
	s, err := Open(filepath.Join(t.TempDir(), "ledger.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g, err := New(s, map[string]Policy{"write": policyForTest(target.URL + "/effect"), "another": policyForTest(target.URL + "/effect")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	token, err := g.Issue("alice", "write", goodArgs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, tc := range []struct {
		actor, tool, token string
		args               json.RawMessage
	}{
		{"bob", "write", token, goodArgs},
		{"alice", "another", token, goodArgs},
		{"alice", "write", "unissued", goodArgs},
		{"alice", "write", token, json.RawMessage(`{"operation_id":"sample","value":2}`)},
		{"alice", "write", token, json.RawMessage(`{"operation_id":"sample","value":1,"value":2}`)},
	} {
		if _, err = g.Invoke(ctx, tc.actor, tc.tool, tc.token, tc.args); !errors.Is(err, ErrDenied) {
			t.Fatalf("invalid invocation: %v", err)
		}
	}
	if len(ledger.Snapshot()) != 0 {
		t.Fatal("denied requests changed target")
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r, err := g.Invoke(ctx, "alice", "write", token, goodArgs)
			if err != nil || (r.State != Reserved && r.State != Acknowledged) {
				t.Errorf("invoke=%+v err=%v", r, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := ledger.Snapshot(); len(got) != 1 || got[0].Value != 1 {
		t.Fatalf("downstream effects=%v", got)
	}
	got, err := g.Invoke(ctx, "alice", "write", token, goodArgs)
	if err != nil || got.State != Acknowledged || !got.Duplicate || got.ResponseHash == "" {
		t.Fatalf("retry=%+v err=%v", got, err)
	}
}

func TestExpiryRevocationAndPolicyChange(t *testing.T) {
	ledger := witness.NewLedger(false)
	target := httptest.NewServer(ledger)
	defer target.Close()
	s, err := Open(filepath.Join(t.TempDir(), "ledger.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g, err := New(s, map[string]Policy{"write": policyForTest(target.URL + "/effect")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	g.now = func() time.Time { return clock }
	expired, err := g.Issue("alice", "write", goodArgs, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Second)
	revoked, err := g.Issue("alice", "write", goodArgs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = g.Revoke(revoked); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{expired, revoked} {
		if _, err = g.Invoke(context.Background(), "alice", "write", token, goodArgs); !errors.Is(err, ErrDenied) {
			t.Fatalf("expected denial, got %v", err)
		}
	}
	other, err := g.Issue("alice", "write", goodArgs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := New(s, map[string]Policy{"write": policyForTest(target.URL + "/effect?changed=1")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = changed.Invoke(context.Background(), "alice", "write", other, goodArgs); !errors.Is(err, ErrDenied) {
		t.Fatalf("changed policy: %v", err)
	}
	if len(ledger.Snapshot()) != 0 {
		t.Fatal("denial reached target")
	}
}

func TestCommitBeforeLostReplyAndRestart(t *testing.T) {
	ledger := witness.NewLedger(false)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		ledger.ServeHTTP(rec, r)
		if rec.Code != 200 {
			t.Errorf("target rejected: %d", rec.Code)
		}
		panic(http.ErrAbortHandler)
	}))
	defer target.Close()
	path := filepath.Join(t.TempDir(), "ledger.ndjson")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(s, map[string]Policy{"write": policyForTest(target.URL + "/effect")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	token, err := g.Issue("alice", "write", goodArgs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got, err := g.Invoke(context.Background(), "alice", "write", token, goodArgs)
	if err != nil || got.State != Unknown {
		t.Fatalf("lost reply should be unknown: %+v %v", got, err)
	}
	if len(ledger.Snapshot()) != 1 {
		t.Fatal("expected committed side effect")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g, err = New(s, map[string]Policy{"write": policyForTest(target.URL + "/effect")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got, err = g.Invoke(context.Background(), "alice", "write", token, goodArgs)
	if err != nil || got.State != Unknown || !got.Duplicate || len(ledger.Snapshot()) != 1 {
		t.Fatalf("unknown retry changed status/effects: %+v %v", got, err)
	}
}

func policyForTest(url string) Policy {
	return Policy{URL: url, Actors: []string{"alice", "bob"}, MaxTTLSeconds: 86400, MaxArgumentBytes: 65536}
}

func TestPolicyLimitsAndPolicyVersion(t *testing.T) {
	ledger := witness.NewLedger(false)
	target := httptest.NewServer(ledger)
	defer target.Close()
	path := filepath.Join(t.TempDir(), "ledger.ndjson")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{URL: target.URL + "/effect", Actors: []string{"alice"}, MaxTTLSeconds: 60, MaxArgumentBytes: 128}
	g, err := New(s, map[string]Policy{"write": p}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		actor string
		args  json.RawMessage
		ttl   time.Duration
	}{
		{"bob", goodArgs, time.Second},
		{"alice", goodArgs, time.Minute + time.Second},
		{"alice", json.RawMessage(`{"value":"` + strings.Repeat("x", 129) + `"}`), time.Second},
	} {
		if _, err = g.Issue(tc.actor, "write", tc.args, tc.ttl); !errors.Is(err, ErrDenied) {
			t.Fatalf("policy allowed issue: %v", err)
		}
	}
	token, err := g.Issue("alice", "write", goodArgs, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	p.MaxTTLSeconds = 61
	changed, err := New(s, map[string]Policy{"write": p}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = changed.Invoke(context.Background(), "alice", "write", token, goodArgs); !errors.Is(err, ErrDenied) {
		t.Fatalf("changed policy allowed prior grant: %v", err)
	}
	if len(ledger.Snapshot()) != 0 {
		t.Fatal("policy denial reached target")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	if report.Denials[DeniedBinding] != 1 || report.Grants[Available] != 1 {
		t.Fatalf("unexpected persisted audit: %+v", report)
	}
}
