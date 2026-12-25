package mcpadapter

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fenil210/security-OS/internal/gateway"
	"github.com/fenil210/security-OS/internal/testkit/witness"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The helper runs the same stdio server as the executable. No stdout logging
// is allowed while the official client exchanges JSON-RPC frames.
func TestMCPStdioChild(t *testing.T) {
	base := os.Getenv("PROOFGATE_TEST_ORIGIN")
	if base == "" {
		return
	}
	err := Run(context.Background(), base, os.Getenv("PROOFGATE_TEST_AGENT"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestOfficialMCPClientApprovalAndReadOnlyStatus(t *testing.T) {
	ledger := witness.NewLedger(false)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("lost") == "1" {
			rec := httptest.NewRecorder()
			ledger.ServeHTTP(rec, r)
			if rec.Code != 200 {
				t.Errorf("lost target status: %d", rec.Code)
			}
			panic(http.ErrAbortHandler)
		}
		ledger.ServeHTTP(w, r)
	}))
	defer target.Close()
	store, err := gateway.Open(filepath.Join(t.TempDir(), "events.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	policy := func(url string) gateway.Policy {
		return gateway.Policy{URL: url, Actors: []string{"alice", "bob"}, MaxTTLSeconds: 3600, MaxArgumentBytes: 4096}
	}
	g, err := gateway.New(store, map[string]gateway.Policy{"write": policy(target.URL + "/effect"), "lost": policy(target.URL + "/effect?lost=1")})
	if err != nil {
		t.Fatal(err)
	}
	admin, alice, bob := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	h, err := g.Handler(gateway.Credentials{Admin: admin, Agents: map[string]string{"alice": alice, "bob": bob}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connect := func(token string) *mcp.ClientSession {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestMCPStdioChild$")
		if binary := os.Getenv("PROOFGATE_TEST_BINARY"); binary != "" {
			cmd = exec.Command(binary, "mcp", "--gateway", server.URL)
		}
		cmd.Env = append(os.Environ(), "PROOFGATE_TEST_ORIGIN="+server.URL, "PROOFGATE_TEST_AGENT="+token, "PROOFGATE_AGENT_TOKEN="+token)
		cmd.Stderr = os.Stderr
		client := mcp.NewClient(&mcp.Implementation{Name: "proofgate-e2e", Version: "1"}, nil)
		s, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	a, b := connect(alice), connect(bob)
	tools, err := a.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 2 {
		t.Fatalf("agent exposed unexpected tools: %+v", tools.Tools)
	}
	for _, tool := range tools.Tools {
		if tool.Name != "proofgate_invoke" && tool.Name != "proofgate_status" {
			t.Fatalf("agent exposed privileged tool: %s", tool.Name)
		}
	}
	call := func(s *mcp.ClientSession, name string, args any, wantError bool) *mcp.CallToolResult {
		t.Helper()
		r, err := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		if r.IsError != wantError {
			t.Fatalf("tool %s error=%v want %v: %v", name, r.IsError, wantError, r.Content)
		}
		return r
	}
	// Markup in the exact approved string catches accidental HTML escaping
	// or object reserialization between MCP and the HTTP authorization boundary.
	input := json.RawMessage(`{"operation_id":"mcp<sample>","value":1}`)
	token, err := g.Issue("alice", "write", input, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	statusArgs := StatusInput{Grant: token}
	parseStatus := func(r *mcp.CallToolResult) gateway.GrantStatus {
		t.Helper()
		var s gateway.GrantStatus
		b, err := json.Marshal(r.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	parseResult := func(r *mcp.CallToolResult) InvokeOutput {
		t.Helper()
		var o InvokeOutput
		b, err := json.Marshal(r.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b, &o); err != nil {
			t.Fatal(err)
		}
		return o
	}
	if s := parseStatus(call(a, "proofgate_status", statusArgs, false)); s.State != gateway.Available || !s.Eligible {
		t.Fatalf("available status=%+v", s)
	}
	call(b, "proofgate_status", statusArgs, true)
	if len(ledger.Snapshot()) != 0 {
		t.Fatal("read-only status dispatched")
	}
	call(b, "proofgate_invoke", InvokeInput{Tool: "write", Grant: token, ArgsJSON: string(input)}, true)
	call(a, "proofgate_invoke", InvokeInput{Tool: "write", Grant: token, ArgsJSON: `{"operation_id":"mcp<sample>","value":2}`}, true)
	if len(ledger.Snapshot()) != 0 {
		t.Fatal("denied tool reached target")
	}
	out := parseResult(call(a, "proofgate_invoke", InvokeInput{Tool: "write", Grant: token, ArgsJSON: string(input)}, false))
	if out.State != gateway.Acknowledged || out.ResponseText == "" || out.Duplicate {
		t.Fatalf("acknowledged result=%+v", out)
	}
	out = parseResult(call(a, "proofgate_invoke", InvokeInput{Tool: "write", Grant: token, ArgsJSON: string(input)}, false))
	if out.State != gateway.Acknowledged || !out.Duplicate || out.ResponseText != "" {
		t.Fatalf("repeat=%+v", out)
	}
	if s := parseStatus(call(a, "proofgate_status", statusArgs, false)); s.State != gateway.Acknowledged || s.Eligible {
		t.Fatalf("consumed status=%+v", s)
	}
	lost := json.RawMessage(`{"operation_id":"lost","value":1}`)
	lostToken, err := g.Issue("alice", "lost", lost, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	out = parseResult(call(a, "proofgate_invoke", InvokeInput{Tool: "lost", Grant: lostToken, ArgsJSON: string(lost)}, false))
	if out.State != gateway.Unknown {
		t.Fatalf("lost reply result=%+v", out)
	}
	if s := parseStatus(call(a, "proofgate_status", StatusInput{Grant: lostToken}, false)); s.State != gateway.Unknown || s.Eligible {
		t.Fatalf("unknown status=%+v", s)
	}
	if got := ledger.Snapshot(); len(got) != 2 || got[0].OperationID != "mcp<sample>" || got[1].OperationID != "lost" {
		t.Fatalf("independent target effects=%v", got)
	}
}
