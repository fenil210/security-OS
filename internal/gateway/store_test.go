package gateway

import (
	"context"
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
