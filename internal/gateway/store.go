// Package gateway enforces one durable reservation per operator-issued grant.
// A reservation is not proof that the downstream effect happened.
package gateway

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

type State string

const (
	Available    State = "available"
	Revoked      State = "revoked"
	Reserved     State = "reserved"
	Acknowledged State = "acknowledged"
	Unknown      State = "unknown"
)

type Grant struct {
	Actor        string `json:"actor"`
	Tool         string `json:"tool"`
	ArgsHash     string `json:"args_sha256"`
	PolicyHash   string `json:"policy_sha256"`
	ExpiresAt    int64  `json:"expires_at_unix_nano"`
	State        State  `json:"state"`
	HTTPStatus   int    `json:"http_status,omitempty"`
	ResponseHash string `json:"response_sha256,omitempty"`
}

type event struct {
	Sequence uint64 `json:"sequence"`
	Previous string `json:"previous"`
	Kind     string `json:"kind"`
	Key      string `json:"grant_sha256"`
	Grant    Grant  `json:"grant"`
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
	mu       sync.Mutex
	file     *os.File
	grants   map[string]Grant
	seq      uint64
	head     string
	poisoned bool
}

// Open acquires an exclusive OS file lock. The ledger belongs to one gateway
// process, on a local filesystem which supports fsync and flock.
func Open(path string) (*Store, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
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
	s := &Store{file: f, grants: make(map[string]Grant)}
	if err = s.replay(); err != nil {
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

func (s *Store) replay() error {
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
	scan.Buffer(make([]byte, 4096), 64*1024)
	for scan.Scan() {
		var r record
		if err = json.Unmarshal(scan.Bytes(), &r); err != nil {
			return fmt.Errorf("decode ledger: %w", err)
		}
		e := r.Event
		if e.Sequence != s.seq+1 || e.Previous != s.head || r.Hash != recordHash(e) {
			return errors.New("ledger chain mismatch")
		}
		if err = s.validateTransition(e.Kind, e.Key, e.Grant); err != nil {
			return fmt.Errorf("invalid ledger transition: %w", err)
		}
		s.grants[e.Key] = e.Grant
		s.seq = e.Sequence
		s.head = r.Hash
	}
	return scan.Err()
}

func (s *Store) validateTransition(kind, key string, g Grant) error {
	old, exists := s.grants[key]
	if kind == "issue" {
		if exists || g.State != Available || g.Actor == "" || g.Tool == "" || g.ArgsHash == "" || g.PolicyHash == "" || g.ExpiresAt <= 0 {
			return errors.New("invalid issue")
		}
		return nil
	}
	if !exists || old.Actor != g.Actor || old.Tool != g.Tool || old.ArgsHash != g.ArgsHash || old.PolicyHash != g.PolicyHash || old.ExpiresAt != g.ExpiresAt {
		return errors.New("grant binding changed")
	}
	switch kind {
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
// only after the record is synced. Any write/sync error poisons the store:
// the process cannot know whether the write reached durable storage.
func (s *Store) append(kind, key string, g Grant) error {
	if s.poisoned {
		return errors.New("ledger unavailable; restart and inspect")
	}
	if err := s.validateTransition(kind, key, g); err != nil {
		return err
	}
	e := event{Sequence: s.seq + 1, Previous: s.head, Kind: kind, Key: key, Grant: g}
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
	s.grants[key] = g
	s.seq = e.Sequence
	s.head = r.Hash
	return nil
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
	Records uint64        `json:"records"`
	Head    string        `json:"head_sha256"`
	Grants  map[State]int `json:"grants_by_state"`
}

// Inspect does not create or repair the ledger. Stop the writer first.
func Inspect(path string) (Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return Report{}, err
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return Report{}, fmt.Errorf("stop the gateway before inspection: %w", err)
	}
	s := &Store{file: f, grants: make(map[string]Grant)}
	if err = s.replay(); err != nil {
		return Report{}, err
	}
	out := Report{Records: s.seq, Head: s.head, Grants: make(map[State]int)}
	for _, g := range s.grants {
		out.Grants[g.State]++
	}
	return out, nil
}
