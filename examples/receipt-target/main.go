// receipt-target is a disposable loopback-only example, not a production
// service. It commits a counter increment and signs the evidence in one
// synced local record, then can simulate losing the HTTP response.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fenil210/security-OS/receipt"
)

type Evidence struct {
	Sequence     int    `json:"sequence"`
	OperationID  string `json:"operation_id"`
	ArgsSHA256   string `json:"args_sha256"`
	PolicySHA256 string `json:"policy_sha256"`
	Delta        int64  `json:"delta"`
	Total        int64  `json:"total"`
	AtUnixNano   int64  `json:"at_unix_nano"`
}
type Record struct {
	Evidence Evidence       `json:"evidence"`
	Receipt  receipt.Signed `json:"receipt"`
}
type Ledger struct {
	mu       sync.Mutex
	file     *os.File
	private  ed25519.PrivateKey
	records  map[string]Record
	total    int64
	poisoned bool
}

func evidenceBytes(e Evidence) []byte { b, _ := json.Marshal(e); return b }
func openLedger(path string, private ed25519.PrivateKey) (*Ledger, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Ledger, error) { f.Close(); return nil, err }
	info, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return fail(errors.New("target ledger must be a private regular file"))
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fail(err)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fail(err)
	}
	err = dir.Sync()
	dir.Close()
	if err != nil {
		return fail(err)
	}
	if info.Size() > 0 {
		var last [1]byte
		if _, err = f.ReadAt(last[:], info.Size()-1); err != nil || last[0] != '\n' {
			return fail(errors.New("incomplete target ledger"))
		}
	}
	l := &Ledger{file: f, private: private, records: make(map[string]Record)}
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		var r Record
		if err = json.Unmarshal(scan.Bytes(), &r); err != nil {
			return fail(err)
		}
		e, st := r.Evidence, r.Receipt.Statement
		if e.Sequence != len(l.records)+1 || e.Delta < 1 || e.Delta > 1000 || l.total > math.MaxInt64-e.Delta || e.Total != l.total+e.Delta ||
			e.OperationID != st.OperationID || e.ArgsSHA256 != st.ArgsSHA256 || e.PolicySHA256 != st.PolicySHA256 ||
			st.Outcome != receipt.Applied || st.EvidenceSHA256 != receipt.SHA256(evidenceBytes(e)) || st.ObservedAtUnixNano != e.AtUnixNano ||
			receipt.Verify(private.Public().(ed25519.PublicKey), r.Receipt) != nil {
			return fail(errors.New("target evidence or receipt invalid"))
		}
		if _, exists := l.records[e.OperationID]; exists {
			return fail(errors.New("duplicate target operation"))
		}
		l.records[e.OperationID] = r
		l.total = e.Total
	}
	if err = scan.Err(); err != nil {
		return fail(err)
	}
	return l, nil
}
func (l *Ledger) commit(operation, policy string, body []byte, delta int64) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.poisoned {
		return Record{}, errors.New("target ledger unavailable")
	}
	args := receipt.SHA256(body)
	if old, ok := l.records[operation]; ok {
		if old.Evidence.ArgsSHA256 != args || old.Evidence.PolicySHA256 != policy {
			return Record{}, errors.New("target operation binding conflict")
		}
		return old, nil
	}
	if delta < 1 || delta > 1000 || l.total > math.MaxInt64-delta {
		return Record{}, errors.New("invalid increment")
	}
	e := Evidence{Sequence: len(l.records) + 1, OperationID: operation, ArgsSHA256: args, PolicySHA256: policy, Delta: delta, Total: l.total + delta, AtUnixNano: time.Now().UnixNano()}
	signed, err := receipt.Sign(l.private, receipt.Statement{OperationID: operation, ArgsSHA256: args, PolicySHA256: policy, Outcome: receipt.Applied, EvidenceSHA256: receipt.SHA256(evidenceBytes(e)), ObservedAtUnixNano: e.AtUnixNano})
	if err != nil {
		return Record{}, err
	}
	r := Record{Evidence: e, Receipt: signed}
	data, err := json.Marshal(r)
	if err != nil {
		return Record{}, err
	}
	data = append(data, '\n')
	if n, err := l.file.Write(data); err != nil || n != len(data) {
		l.poisoned = true
		return Record{}, errors.New("target append failed")
	}
	if err = l.file.Sync(); err != nil {
		l.poisoned = true
		return Record{}, errors.New("target sync failed")
	}
	l.records[operation] = r
	l.total = e.Total
	return r, nil
}
func (l *Ledger) handler(writeToken, readToken string, dropReply bool) http.Handler {
	m := http.NewServeMux()
	auth := func(r *http.Request, token string) bool {
		return subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) == 1
	}
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(v)
	}
	m.HandleFunc("POST /effect", func(w http.ResponseWriter, r *http.Request) {
		if !auth(r, writeToken) {
			http.Error(w, "unauthorized", 401)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		r.Body.Close()
		if err != nil {
			http.Error(w, "invalid body", 400)
			return
		}
		// Accept exactly {"delta": integer}; reject duplicate or extra
		// fields even if the caller bypasses the gateway with its token.
		d := json.NewDecoder(bytes.NewReader(raw))
		start, err := d.Token()
		if err != nil || start != json.Delim('{') {
			http.Error(w, "invalid increment", 400)
			return
		}
		key, err := d.Token()
		if err != nil || key != "delta" {
			http.Error(w, "invalid increment", 400)
			return
		}
		var delta int64
		if err = d.Decode(&delta); err != nil || d.More() || delta < 1 || delta > 1000 {
			http.Error(w, "invalid increment", 400)
			return
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') || d.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid increment", 400)
			return
		}

		rec, err := l.commit(r.Header.Get("Proofgate-Operation-ID"), r.Header.Get("Proofgate-Policy-SHA256"), raw, delta)
		if err != nil {
			http.Error(w, "target could not establish outcome", 503)
			return
		}
		if dropReply {
			panic(http.ErrAbortHandler)
		}
		reply(w, rec.Evidence)
	})
	m.HandleFunc("GET /receipt/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !auth(r, readToken) {
			http.Error(w, "unauthorized", 401)
			return
		}
		l.mu.Lock()
		rec, ok := l.records[r.PathValue("id")]
		poisoned := l.poisoned
		l.mu.Unlock()
		if poisoned {
			http.Error(w, "target unavailable", 503)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		reply(w, rec)
	})
	return m
}
func initKey(path string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if n, writeErr := f.Write(priv); writeErr != nil {
		return writeErr
	} else if n != len(priv) {
		return io.ErrShortWrite
	}
	if err = f.Sync(); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	err = dir.Sync()
	dir.Close()
	if err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(pub))
	return nil
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: receipt-target init|serve")
	}
	fl := flag.NewFlagSet(args[0], flag.ContinueOnError)
	key := fl.String("key", "target.key", "private Ed25519 key file")
	switch args[0] {
	case "init":
		if err := fl.Parse(args[1:]); err != nil {
			return err
		}
		if fl.NArg() != 0 {
			return errors.New("unexpected arguments")
		}
		return initKey(*key)
	case "serve":
		state := fl.String("ledger", "target.ndjson", "private target ledger")
		addr := fl.String("listen", "127.0.0.1:9090", "loopback address")
		drop := fl.Bool("drop-reply", false, "drop response after durable effect, for demo only")
		if err := fl.Parse(args[1:]); err != nil {
			return err
		}
		if fl.NArg() != 0 {
			return errors.New("unexpected arguments")
		}
		host, _, err := net.SplitHostPort(*addr)
		if err != nil {
			return err
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return errors.New("example permits loopback only")
		}
		write, read := os.Getenv("PG_DEMO_WRITE_TOKEN"), os.Getenv("PG_DEMO_READ_TOKEN")
		if len(write) < 32 || len(read) < 32 || write == read || strings.ContainsAny(write+read, "\r\n") {
			return errors.New("distinct write/read tokens required")
		}
		info, err := os.Stat(*key)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != ed25519.PrivateKeySize {
			return errors.New("invalid private key file")
		}
		private, err := os.ReadFile(*key)
		if err != nil {
			return err
		}
		derived := ed25519.NewKeyFromSeed(private[:ed25519.SeedSize])
		if !bytes.Equal(private, derived) {
			return errors.New("invalid private key")
		}
		l, err := openLedger(*state, derived)
		if err != nil {
			return err
		}
		defer l.file.Close()
		listener, err := net.Listen("tcp", *addr)
		if err != nil {
			return err
		}
		defer listener.Close()
		fmt.Fprintln(os.Stderr, "Receipt target listening on", listener.Addr())
		server := http.Server{Handler: l.handler(write, read, *drop), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
		return server.Serve(listener)
	default:
		return errors.New("unknown command")
	}
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
