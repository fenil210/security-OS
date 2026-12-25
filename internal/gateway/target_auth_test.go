package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTargetCredentialIsolationAndPolicyVersion(t *testing.T) {
	var redirected atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		w.WriteHeader(200)
	}))
	defer destination.Close()
	targetToken := "synthetic-target-credential-123456789"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+targetToken {
			http.Error(w, "unauthorized", 401)
			return
		}
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}))
	defer target.Close()
	s, err := Open(filepath.Join(t.TempDir(), "ledger.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	policy := policyForTest(target.URL)
	policy.AuthTokenEnv = "TEST_TARGET"
	policy.CredentialVersion = "v1"
	policies := map[string]Policy{"write": policy}
	if _, err := New(s, policies, Options{}); err == nil {
		t.Fatal("accepted missing target credential")
	}
	if _, err := New(s, policies, Options{TargetTokens: map[string]string{"TEST_TARGET": "bad\nheader"}}); err == nil {
		t.Fatal("accepted invalid token")
	}
	opts := Options{TargetTokens: map[string]string{"TEST_TARGET": targetToken}}
	g, err := New(s, policies, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Handler(Credentials{Admin: strings.Repeat("a", 32), Agents: map[string]string{"alice": targetToken}}); err == nil {
		t.Fatal("shared downstream credential was accepted")
	}
	args := json.RawMessage(`{"operation_id":"redirect","value":1}`)
	token, err := g.Issue("alice", "write", args, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	policy.CredentialVersion = "v2"
	policies["write"] = policy
	rotated, err := New(s, policies, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotated.Invoke(context.Background(), "alice", "write", token, args); !errors.Is(err, ErrDenied) {
		t.Fatalf("old credential scope approved: %v", err)
	}
	result, err := g.Invoke(context.Background(), "alice", "write", token, args)
	if err != nil || result.State != Unknown || result.HTTPStatus != 307 || redirected.Load() != 0 {
		t.Fatalf("redirect followed or wrong result: %+v %v", result, err)
	}
}
