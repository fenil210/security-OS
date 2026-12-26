package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestUnknownPageStableCursorAfterRestart(t *testing.T) {
	// A cooperating HTTP endpoint returns an ambiguous non-2xx. Every
	// reservation remains unknown; no receipt signer is configured.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer target.Close()
	path := filepath.Join(t.TempDir(), "ledger.ndjson")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	policies := map[string]Policy{"write": policyForTest(target.URL)}
	g, err := New(s, policies, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < unknownPageSize+1; i++ {
		token, err := g.Issue("alice", "write", goodArgs, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		r, err := g.Invoke(context.Background(), "alice", "write", token, goodArgs)
		if err != nil || r.State != Unknown {
			t.Fatalf("invoke %d: %+v %v", i, r, err)
		}
	}
	first, err := g.Unknowns(0)
	if err != nil || len(first.Operations) != unknownPageSize || first.NextAfter == 0 {
		t.Fatalf("first page: %+v %v", first, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g, err = New(s, policies, Options{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := g.Unknowns(first.NextAfter)
	if err != nil || len(second.Operations) != 1 || second.NextAfter != 0 {
		t.Fatalf("second page: %+v %v", second, err)
	}
	if second.Operations[0].Sequence <= first.NextAfter || second.Operations[0].ReceiptStatus != ReceiptNotConfigured {
		t.Fatalf("cursor or status: %+v", second)
	}
}
