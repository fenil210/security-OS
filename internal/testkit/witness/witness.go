// Package witness provides a deliberately small downstream resource for
// integration tests. Its observed effects are independent of gateway logs.
package witness

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
)

type Request struct {
	OperationID string `json:"operation_id"`
	Value       int    `json:"value"`
}

type Receipt struct {
	Request
	Effect uint64 `json:"effect"`
}

// Ledger is owned by the test target, not the gateway under test. It stays
// alive when the gateway restarts. It makes no claim of crash durability itself.
type Ledger struct {
	mu      sync.Mutex
	effects []Receipt
	byID    map[string]Receipt
	dedup   bool
}

func NewLedger(dedup bool) *Ledger {
	return &Ledger{dedup: dedup, byID: make(map[string]Receipt)}
}

var ErrConflict = errors.New("operation ID reused with different value")

func (l *Ledger) Commit(r Request) (Receipt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dedup {
		if old, ok := l.byID[r.OperationID]; ok {
			if old.Value != r.Value {
				return Receipt{}, ErrConflict
			}
			return old, nil
		}
	}
	receipt := Receipt{Request: r, Effect: uint64(len(l.effects) + 1)}
	l.effects = append(l.effects, receipt)
	l.byID[r.OperationID] = receipt
	return receipt, nil
}

func (l *Ledger) Snapshot() []Receipt {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Receipt(nil), l.effects...)
}

// ServeHTTP is a private, synthetic test endpoint. A test can use the ledger's
// Snapshot directly as independent evidence instead of trusting HTTP status.
func (l *Ledger) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/effect" {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req Request
	if err := decoder.Decode(&req); err != nil || req.OperationID == "" || req.Value < 1 {
		http.Error(w, "invalid synthetic effect", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "invalid trailing data", http.StatusBadRequest)
		return
	}
	receipt, err := l.Commit(req)
	if err != nil {
		http.Error(w, "operation conflict", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(receipt)
}
