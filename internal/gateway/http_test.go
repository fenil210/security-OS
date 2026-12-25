package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fenil210/security-OS/internal/testkit/witness"
)

func TestHTTPAgentCannotApproveOrImpersonate(t *testing.T) {
	witnessLedger := witness.NewLedger(false)
	target := httptest.NewServer(witnessLedger)
	defer target.Close()
	s, err := Open(filepath.Join(t.TempDir(), "events.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g, err := New(s, map[string]Policy{"write": policyForTest(target.URL + "/effect")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	admin, alice, bob := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	handler, err := g.Handler(Credentials{Admin: admin, Agents: map[string]string{"alice": alice, "bob": bob}})
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(handler)
	defer proxy.Close()
	post := func(path, token string, body any) (int, []byte) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest("POST", proxy.URL+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := proxy.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, b
	}
	issue := map[string]any{"actor": "alice", "tool": "write", "args": goodArgs, "ttl_seconds": 3600}
	if code, _ := post("/v1/grants", alice, issue); code != 401 {
		t.Fatalf("agent issued approval: %d", code)
	}
	code, b := post("/v1/grants", admin, issue)
	if code != 200 {
		t.Fatalf("issue: %d", code)
	}
	var grant struct {
		Grant string `json:"grant"`
	}
	if err = json.Unmarshal(b, &grant); err != nil || grant.Grant == "" {
		t.Fatal("missing issued grant")
	}
	invoke := map[string]any{"tool": "write", "grant": grant.Grant, "args": goodArgs}
	if code, _ = post("/v1/invoke", bob, invoke); code != 403 {
		t.Fatalf("wrong actor: %d", code)
	}
	if code, _ = post("/v1/invoke", admin, invoke); code != 401 {
		t.Fatalf("admin should not be agent: %d", code)
	}
	invoke["actor"] = "alice"
	if code, _ = post("/v1/invoke", bob, invoke); code != 400 {
		t.Fatalf("accepted caller-supplied actor: %d", code)
	}
	delete(invoke, "actor")
	code, b = post("/v1/invoke", alice, invoke)
	if code != 200 {
		t.Fatalf("invoke: %d", code)
	}
	var result Result
	if err = json.Unmarshal(b, &result); err != nil || result.State != Acknowledged {
		t.Fatalf("response: %+v %v", result, err)
	}
	if len(witnessLedger.Snapshot()) != 1 {
		t.Fatal("authorized effect not observed exactly once")
	}
}
