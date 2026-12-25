package witness

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestHTTPWitnessConcurrentDuplicateAndConflict(t *testing.T) {
	ledger := NewLedger(true)
	server := httptest.NewServer(ledger)
	defer server.Close()
	send := func(req Request) int {
		data, _ := json.Marshal(req)
		resp, err := server.Client().Post(server.URL+"/effect", "application/json", bytes.NewReader(data))
		if err != nil {
			t.Error(err)
			return 0
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	const n = 20
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if got := send(Request{OperationID: "run-1", Value: 1}); got != http.StatusOK {
				t.Errorf("status = %d", got)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := ledger.Snapshot(); len(got) != 1 {
		t.Fatalf("expected one observed effect, got %v", got)
	}
	if got := send(Request{OperationID: "run-1", Value: 2}); got != http.StatusConflict {
		t.Fatalf("changed input status = %d", got)
	}
	if got := ledger.Snapshot(); len(got) != 1 || got[0].Value != 1 {
		t.Fatalf("conflict changed effects: %v", got)
	}
}

func TestUnsafeFixtureExposesDuplicateEffects(t *testing.T) {
	ledger := NewLedger(false)
	for i := 0; i < 2; i++ {
		if _, err := ledger.Commit(Request{OperationID: "run-1", Value: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if got := ledger.Snapshot(); len(got) != 2 {
		t.Fatalf("negative control failed to observe duplicate effects: %v", got)
	}
}

func TestLostReplyThenRetryShowsActualEffectCount(t *testing.T) {
	for _, tc := range []struct {
		name  string
		dedup bool
		want  int
	}{
		{"idempotent", true, 1},
		{"unsafe negative control", false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ledger := NewLedger(tc.dedup)
			var calls atomic.Uint64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					recorder := httptest.NewRecorder()
					ledger.ServeHTTP(recorder, r)
					if recorder.Code != http.StatusOK {
						t.Errorf("first commit status = %d", recorder.Code)
					}
					// Commit has succeeded, but the actual HTTP caller receives no reply.
					panic(http.ErrAbortHandler)
				}
				ledger.ServeHTTP(w, r)
			}))
			defer server.Close()
			payload := []byte(`{"operation_id":"lost-reply","value":1}`)
			resp, err := server.Client().Post(server.URL+"/effect", "application/json", bytes.NewReader(payload))
			if resp != nil {
				resp.Body.Close()
			}
			if err == nil {
				t.Fatal("expected the reply to be interrupted")
			}
			if got := ledger.Snapshot(); len(got) != 1 {
				t.Fatalf("effect committed before lost response: got %v", got)
			}
			resp, err = server.Client().Post(server.URL+"/effect", "application/json", bytes.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("retry status = %d", resp.StatusCode)
			}
			if got := ledger.Snapshot(); len(got) != tc.want {
				t.Fatalf("retry effects: got %v, want %d", got, tc.want)
			}
		})
	}
}
