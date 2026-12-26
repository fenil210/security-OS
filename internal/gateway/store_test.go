package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fenil210/security-OS/internal/testkit/witness"
)

func TestLedgerLockAndCorruptRecordFailClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.ndjson")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(s, map[string]Policy{"write": policyForTest("http://127.0.0.1:1/effect")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.Issue("alice", "write", goodArgs, time.Hour); err != nil {
		t.Fatal(err)
	}
	if other, err := Open(path); err == nil {
		other.Close()
		t.Fatal("second writer acquired the ledger")
	}
	if _, err = Inspect(path); err == nil {
		t.Fatal("inspection accepted a live writer")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	// Change a byte in a valid JSON string, retaining the original record hash.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+5 < len(data); i++ {
		if string(data[i:i+5]) == "alice" {
			data[i] = 'm'
			break
		}
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Inspect(path); err == nil {
		t.Fatal("inspect accepted altered record")
	}
	if other, err := Open(path); err == nil {
		other.Close()
		t.Fatal("gateway accepted altered record")
	}
}

func TestRevocationAfterReservationDoesNotPretendCancellation(t *testing.T) {
	ledger := witness.NewLedger(false)
	reached, release := make(chan struct{}), make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(reached)
		<-release
		ledger.ServeHTTP(w, r)
	}))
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
	token, err := g.Issue("alice", "write", goodArgs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		r, err := g.Invoke(context.Background(), "alice", "write", token, goodArgs)
		if err == nil && r.State != Acknowledged {
			err = errors.New("expected acknowledged")
		}
		done <- err
	}()
	select {
	case <-reached:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("target not reached")
	}
	err = g.Revoke(token)
	close(release)
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("revocation after reserve=%v", err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if len(ledger.Snapshot()) != 1 {
		t.Fatal("reservation did not finish")
	}
}

// The hash chain alone is not a semantic validator. Even with a recomputed
// final hash, impossible acknowledgment and unused-grant evidence must fail.
func TestLedgerRejectsImpossibleOutcomeAndUnhashedFields(t *testing.T) {
	target := httptest.NewServer(witness.NewLedger(false))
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
	grant, err := g.Issue("alice", "write", goodArgs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := g.Invoke(context.Background(), "alice", "write", grant, goodArgs); err != nil || result.State != Acknowledged {
		t.Fatalf("baseline: %+v %v", result, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	if len(lines) != 3 {
		t.Fatalf("unexpected baseline records: %d", len(lines))
	}
	tests := []struct {
		name   string
		index  int
		change func(*Grant)
	}{
		{"unused grant has response", 0, func(g *Grant) { g.HTTPStatus = 200 }},
		{"missing acknowledged digest", 2, func(g *Grant) { g.ResponseHash = "" }},
		{"acknowledged non-2xx", 2, func(g *Grant) { g.HTTPStatus = 503 }},
		{"unknown with response digest", 2, func(g *Grant) { g.State = Unknown }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			candidate := make([][]byte, len(lines))
			previous := ""
			for i, line := range lines {
				var r record
				if err := json.Unmarshal(line, &r); err != nil {
					t.Fatal(err)
				}
				if i == tc.index {
					tc.change(r.Event.Grant)
				}
				r.Event.Previous = previous
				r.Hash = recordHash(r.Event)
				previous = r.Hash
				b, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				candidate[i] = b
			}
			copyPath := filepath.Join(t.TempDir(), "ledger.ndjson")
			if err := os.WriteFile(copyPath, append(bytes.Join(candidate, []byte("\n")), '\n'), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Inspect(copyPath); err == nil {
				t.Fatal("accepted impossible state with recomputed chain")
			}
		})
	}
	// An extra field isn't part of the canonical event struct. It must not
	// sneak into an otherwise hash-valid record.
	last := append(bytes.Clone(lines[2][:len(lines[2])-1]), []byte(`,"unhashed":"extra"}`)...)
	copyPath := filepath.Join(t.TempDir(), "ledger.ndjson")
	candidate := append(bytes.Join([][]byte{lines[0], lines[1], last}, []byte("\n")), '\n')
	if err = os.WriteFile(copyPath, candidate, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Inspect(copyPath); err == nil {
		t.Fatal("accepted unrecognized field outside hash")
	}
}
