// Package gateway enforces one durable reservation per operator-issued grant.
// A reservation is not proof that the downstream effect happened.
package gateway

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fenil210/security-OS/receipt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type State string

const (
	Pending              State = "pending"
	Rejected             State = "rejected"
	Available            State = "available"
	Revoked              State = "revoked"
	Reserved             State = "reserved"
	Acknowledged         State = "acknowledged"
	Unknown              State = "unknown"
	ReconciledApplied    State = "reconciled_applied"
	ReconciledNotApplied State = "reconciled_not_applied"
)

type Grant struct {
	Actor              string `json:"actor"`
	Tool               string `json:"tool"`
	ArgsHash           string `json:"args_sha256"`
	PolicyHash         string `json:"policy_sha256"`
	ExpiresAt          int64  `json:"expires_at_unix_nano"`
	State              State  `json:"state"`
	HTTPStatus         int    `json:"http_status,omitempty"`
	ResponseHash       string `json:"response_sha256,omitempty"`
	ResponseSuppressed bool   `json:"response_suppressed,omitempty"`
	ReceiptPublicKey   string `json:"receipt_public_key,omitempty"`
	ReceiptHash        string `json:"receipt_sha256,omitempty"`
	OperationID        string `json:"operation_id,omitempty"`
}

type event struct {
	Sequence   uint64          `json:"sequence"`
	Previous   string          `json:"previous"`
	Kind       string          `json:"kind"`
	Key        string          `json:"grant_sha256,omitempty"`
	Grant      *Grant          `json:"grant,omitempty"`
	AtUnixNano int64           `json:"at_unix_nano"`
	Denial     *Denial         `json:"denial,omitempty"`
	Proposal   *proposal       `json:"proposal,omitempty"`
	Receipt    *receipt.Signed `json:"receipt,omitempty"`
}

type record struct {
	Event event  `json:"event"`
	Hash  string `json:"sha256"`
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func recordHash(e event) string {
	b, _ := json.Marshal(e) // struct contains only JSON scalar fields
	return digest(b)
}

type Store struct {
	mu         sync.Mutex
	file       *os.File
	grants     map[string]Grant
	seq        uint64
	head       string
	poisoned   bool
	denials    map[DenialReason]int
	proposals  map[string]proposal
	operations map[string]string
	unknowns   map[string]unknownMarker
}

// Open acquires an exclusive OS file lock. The ledger belongs to one gateway
// process, on a local filesystem which supports fsync and flock.
func Open(path string) (*Store, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, errors.New("ledger must be a private regular file (mode 0600)")
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("ledger already open or cannot lock: %w", err)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		f.Close()
		return nil, err
	}
	err = dir.Sync()
	dir.Close()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("sync ledger directory: %w", err)
	}
	s := &Store{file: f, grants: make(map[string]Grant), denials: make(map[DenialReason]int), proposals: make(map[string]proposal), operations: make(map[string]string), unknowns: make(map[string]unknownMarker)}
	if err = s.replay(nil); err != nil {
		f.Close()
		return nil, err
	}
	// A previously reserved call may have reached the target. Never dispatch it again.
	for k, g := range s.grants {
		if g.State == Reserved {
			g.State = Unknown
			if err = s.append("finish", k, g); err != nil {
				f.Close()
				return nil, err
			}
		}
	}
	return s, nil
}

func (s *Store) replay(visit func(record) error) error {
	info, err := s.file.Stat()
	if err != nil {
		return err
	}
	if info.Size() > 0 {
		var tail [1]byte
		if _, err = s.file.ReadAt(tail[:], info.Size()-1); err != nil {
			return err
		}
		if tail[0] != '\n' {
			return errors.New("incomplete ledger record; refusing to open")
		}
	}
	if _, err = s.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	scan := bufio.NewScanner(s.file)
	scan.Buffer(make([]byte, 4096), 256*1024)
	// ScanLines would strip carriage returns and hide changes to bytes.
	scan.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF && len(data) > 0 {
			return 0, nil, errors.New("incomplete ledger record")
		}
		return 0, nil, nil
	})
	for scan.Scan() {
		var r record
		if err = json.Unmarshal(scan.Bytes(), &r); err != nil {
			return fmt.Errorf("decode ledger: %w", err)
		}
		canonical, err := json.Marshal(r)
		if err != nil || !bytes.Equal(canonical, scan.Bytes()) {
			return errors.New("noncanonical ledger record")
		}
		e := r.Event
		if e.Sequence != s.seq+1 || e.Previous != s.head || r.Hash != recordHash(e) {
			return errors.New("ledger chain mismatch")
		}
		if err = s.validateEvent(e); err != nil {
			return fmt.Errorf("invalid ledger transition: %w", err)
		}
		s.apply(r)
		if visit != nil {
			if err = visit(r); err != nil {
				return err
			}
		}
	}
	return scan.Err()
}

// Ledger hashes use canonical lowercase SHA-256 text.
func validDigest(v string) bool {
	b, err := hex.DecodeString(v)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == v
}

// validateGrantShape makes impossible combinations fail before append or on
// replay. The chain proves consistency, not that an impossible state is true.
func validateGrantShape(g Grant) error {
	if g.Actor == "" || len(g.Actor) > 256 || g.Tool == "" || len(g.Tool) > 256 || !validDigest(g.ArgsHash) || !validDigest(g.PolicyHash) || g.ExpiresAt <= 0 {
		return errors.New("invalid bound grant")
	}
	if g.ReceiptPublicKey != "" {
		if _, err := receipt.PublicKey(g.ReceiptPublicKey); err != nil {
			return err
		}
	}
	if g.HTTPStatus != 0 && (g.HTTPStatus < 100 || g.HTTPStatus > 999) {
		return errors.New("invalid HTTP status")
	}
	if g.State != Acknowledged && g.ResponseSuppressed {
		return errors.New("only acknowledged responses may be withheld")
	}
	switch g.State {
	case Pending, Available, Rejected, Revoked, Reserved:
		if g.HTTPStatus != 0 || g.ResponseHash != "" || g.ReceiptHash != "" {
			return errors.New("undispatched or reserved grant has outcome evidence")
		}
	case Acknowledged:
		if g.HTTPStatus < 200 || g.HTTPStatus >= 300 || (g.ResponseSuppressed && g.ResponseHash != "") || (!g.ResponseSuppressed && !validDigest(g.ResponseHash)) || g.ReceiptHash != "" {
			return errors.New("acknowledged grant lacks complete response evidence")
		}
	case Unknown:
		if g.ResponseHash != "" || g.ReceiptHash != "" {
			return errors.New("unknown grant has definitive outcome evidence")
		}
	case ReconciledApplied, ReconciledNotApplied:
		if g.ResponseHash != "" || !validDigest(g.ReceiptHash) || g.ReceiptPublicKey == "" {
			return errors.New("reconciled grant lacks signed evidence")
		}
	default:
		return errors.New("unknown grant state")
	}
	switch g.State {
	case Reserved, Acknowledged, Unknown, ReconciledApplied, ReconciledNotApplied:
		if g.ReceiptPublicKey != "" {
			if !validDigest(g.OperationID) {
				return errors.New("receipt-enabled reservation lacks operation identifier")
			}
		} else if g.OperationID != "" {
			return errors.New("operation identifier without receipt policy")
		}
	default:
		if g.OperationID != "" {
			return errors.New("unused grant has operation identifier")
		}
	}
	return nil
}

func (s *Store) validateTransition(kind, key string, g Grant) error {
	old, exists := s.grants[key]
	if kind == "issue" || kind == "propose" {
		expected := Available
		if kind == "propose" {
			expected = Pending
		}
		if exists || g.State != expected {
			return errors.New("invalid issue")
		}
		return nil
	}
	if !exists || old.Actor != g.Actor || old.Tool != g.Tool || old.ArgsHash != g.ArgsHash || old.PolicyHash != g.PolicyHash || old.ExpiresAt != g.ExpiresAt || old.ReceiptPublicKey != g.ReceiptPublicKey {
		return errors.New("grant binding changed")
	}
	if kind == "reserve" && g.ReceiptPublicKey != "" {
		if s.operations[g.OperationID] != "" {
			return errors.New("invalid or reused operation identifier")
		}
	} else if old.OperationID != g.OperationID {
		return errors.New("operation identifier changed")
	}
	if kind != "reconcile" && old.ReceiptHash != g.ReceiptHash {
		return errors.New("receipt hash changed outside reconciliation")
	}
	switch kind {
	case "reconcile":
		if old.State == Unknown && (g.State == ReconciledApplied || g.State == ReconciledNotApplied) && old.HTTPStatus == g.HTTPStatus && old.ResponseHash == g.ResponseHash {
			return nil
		}
	case "approve":
		if old.State == Pending && g.State == Available {
			return nil
		}
	case "reject":
		if old.State == Pending && g.State == Rejected {
			return nil
		}
	case "revoke":
		if old.State == Available && g.State == Revoked {
			return nil
		}
	case "reserve":
		if old.State == Available && g.State == Reserved {
			return nil
		}
	case "finish":
		if old.State == Reserved && (g.State == Acknowledged || g.State == Unknown) {
			return nil
		}
	}
	return errors.New("invalid grant state transition")
}

// append is called under s.mu or before Open returns. State becomes visible
// only after the record is synced. Write/sync errors poison the store.
func (s *Store) append(kind, key string, g Grant) error {
	return s.appendEvent(event{Kind: kind, Key: key, Grant: &g})
}

func (s *Store) appendEvent(e event) error {
	if s.poisoned {
		return ErrUnavailable
	}
	e.Sequence = s.seq + 1
	e.Previous = s.head
	e.AtUnixNano = time.Now().UnixNano()
	if err := s.validateEvent(e); err != nil {
		return err
	}
	r := record{Event: e, Hash: recordHash(e)}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	n, err := s.file.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = s.file.Sync()
	}
	if err != nil {
		s.poisoned = true
		return fmt.Errorf("persist ledger: %w", err)
	}
	s.apply(r)
	return nil
}

func (s *Store) validateEvent(e event) error {
	if e.AtUnixNano <= 0 {
		return errors.New("missing event timestamp")
	}
	if e.Kind == "deny" {
		if e.Denial == nil || !e.Denial.Reason.valid() || e.Denial.Actor == "" || len(e.Denial.Actor) > 256 || len(e.Denial.Tool) > 256 || (e.Denial.GrantHash != "" && !validDigest(e.Denial.GrantHash)) || e.Grant != nil || e.Key != "" || e.Proposal != nil || e.Receipt != nil {
			return errors.New("invalid denial")
		}
		return nil
	}
	if e.Denial != nil || e.Grant == nil {
		return errors.New("invalid grant event")
	}
	if !validDigest(e.Key) {
		return errors.New("invalid grant identifier")
	}
	if err := validateGrantShape(*e.Grant); err != nil {
		return err
	}
	if e.Kind == "propose" {
		if e.Proposal == nil || !validDigest(e.Proposal.ID) || digest([]byte(e.Proposal.ID)) != e.Key || len(e.Proposal.Sealed) < 29 || len(e.Proposal.Sealed) > maxBody+28 || e.Proposal.TTLSeconds <= 0 || e.Proposal.TTLSeconds > 86400 {
			return errors.New("invalid proposal")
		}
	} else if e.Proposal != nil {
		return errors.New("unexpected proposal")
	}
	if e.Kind == "reconcile" {
		if e.Receipt == nil {
			return errors.New("missing reconciliation receipt")
		}
		old, ok := s.grants[e.Key]
		if !ok {
			return errors.New("unknown reconciliation grant")
		}
		state, err := verifyReceipt(old, *e.Receipt)
		if err != nil || e.Grant.State != state || e.Grant.ReceiptHash != receipt.Digest(*e.Receipt) {
			return errors.New("invalid reconciliation receipt")
		}
	} else if e.Receipt != nil {
		return errors.New("unexpected receipt")
	}
	return s.validateTransition(e.Kind, e.Key, *e.Grant)
}

func (s *Store) apply(r record) {
	e := r.Event
	if e.Denial != nil {
		s.denials[e.Denial.Reason]++
	} else {
		s.grants[e.Key] = *e.Grant
		if e.Grant.State == Unknown {
			s.unknowns[e.Key] = unknownMarker{sequence: e.Sequence, at: e.AtUnixNano}
		} else {
			delete(s.unknowns, e.Key)
		}
		if e.Kind == "reserve" && e.Grant.OperationID != "" {
			s.operations[e.Grant.OperationID] = e.Key
		}
		if e.Proposal != nil {
			s.proposals[e.Key] = *e.Proposal
		}
		if e.Kind == "approve" || e.Kind == "reject" {
			p := s.proposals[e.Key]
			p.Sealed = nil
			s.proposals[e.Key] = p
		}
	}
	s.seq = e.Sequence
	s.head = r.Hash
}

type DenialReason string

const (
	DeniedUnknownTool      DenialReason = "unknown_tool"
	DeniedInvalidArguments DenialReason = "invalid_arguments"
	DeniedPolicy           DenialReason = "policy"
	DeniedMissingGrant     DenialReason = "missing_grant"
	DeniedBinding          DenialReason = "binding_mismatch"
	DeniedRevoked          DenialReason = "revoked"
	DeniedRejected         DenialReason = "rejected"
	DeniedExpired          DenialReason = "expired"
)

func (r DenialReason) valid() bool {
	switch r {
	case DeniedUnknownTool, DeniedInvalidArguments, DeniedPolicy, DeniedMissingGrant, DeniedBinding, DeniedRevoked, DeniedRejected, DeniedExpired:
		return true
	}
	return false
}

type Denial struct {
	Actor     string       `json:"actor"`
	Tool      string       `json:"tool,omitempty"`
	GrantHash string       `json:"grant_sha256,omitempty"`
	Reason    DenialReason `json:"reason"`
}

func (s *Store) reject(actor, tool, token string, reason DenialReason) error {
	var hash string
	if b, err := hex.DecodeString(token); err == nil && len(b) == 32 {
		hash = digest([]byte(token))
	}
	if err := s.appendEvent(event{Kind: "deny", Denial: &Denial{Actor: actor, Tool: tool, GrantHash: hash, Reason: reason}}); err != nil {
		return err
	}
	return ErrDenied
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.poisoned = true
	return s.file.Close()
}

// Report is an inspection of locally persisted decisions, not independent
// evidence that a downstream effect actually happened.
type Report struct {
	Records uint64               `json:"records"`
	Head    string               `json:"head_sha256"`
	Grants  map[State]int        `json:"grants_by_state"`
	Denials map[DenialReason]int `json:"denials_by_reason"`
}

// Inspect does not create or repair the ledger. Stop the writer first.
func Inspect(path string) (Report, error) {
	return inspect(path, nil)
}

func inspect(path string, visit func(record) error) (Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return Report{}, err
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return Report{}, fmt.Errorf("stop the gateway before inspection: %w", err)
	}
	s := &Store{file: f, grants: make(map[string]Grant), denials: make(map[DenialReason]int), proposals: make(map[string]proposal), operations: make(map[string]string), unknowns: make(map[string]unknownMarker)}
	if err = s.replay(visit); err != nil {
		return Report{}, err
	}
	out := Report{Records: s.seq, Head: s.head, Grants: make(map[State]int), Denials: s.denials}
	for _, g := range s.grants {
		out.Grants[g.State]++
	}
	return out, nil
}
