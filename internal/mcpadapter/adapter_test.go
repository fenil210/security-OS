package mcpadapter

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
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
	"github.com/fenil210/security-OS/receipt"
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
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed := make(chan receipt.Signed, 1)
	targetToken := strings.Repeat("target-credential-", 3)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+targetToken {
			http.Error(w, "unauthorized", 401)
			return
		}
		if r.URL.Query().Get("echo") == "1" {
			rec := httptest.NewRecorder()
			ledger.ServeHTTP(rec, r)
			if rec.Code != 200 {
				t.Error("echo fixture did not commit")
				http.Error(w, "fixture failed", 503)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"diagnostic": "Bearer " + targetToken})
			return
		}
		if r.URL.Query().Get("lost") == "1" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			rec := httptest.NewRecorder()
			ledger.ServeHTTP(rec, r)
			if rec.Code != 200 {
				t.Errorf("lost target status: %d", rec.Code)
				return
			}
			sig, err := receipt.Sign(private, receipt.Statement{OperationID: r.Header.Get("Proofgate-Operation-ID"), ArgsSHA256: receipt.SHA256(body), PolicySHA256: r.Header.Get("Proofgate-Policy-SHA256"), Outcome: receipt.Applied, EvidenceSHA256: receipt.SHA256(rec.Body.Bytes()), ObservedAtUnixNano: time.Now().UnixNano()})
			if err != nil {
				t.Error(err)
				return
			}
			signed <- sig
			panic(http.ErrAbortHandler)
		}
		ledger.ServeHTTP(w, r)
	}))
	defer target.Close()
	ledgerPath := filepath.Join(t.TempDir(), "events.ndjson")
	store, err := gateway.Open(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	policy := func(url string) gateway.Policy {
		return gateway.Policy{URL: url, Actors: []string{"alice", "bob"}, MaxTTLSeconds: 3600, MaxArgumentBytes: 4096, AuthTokenEnv: "TEST_TARGET", CredentialVersion: "v1"}
	}
	lostPolicy := policy(target.URL + "/effect?lost=1")
	lostPolicy.ReceiptPublicKey = base64.StdEncoding.EncodeToString(pub)
	lostPolicy.Actors = []string{"alice"}
	lostPolicy.Description = "Write to the synthetic target and lose the reply."
	echoPolicy := policy(target.URL + "/effect?echo=1")
	echoPolicy.Actors = []string{"alice"}
	g, err := gateway.New(store, map[string]gateway.Policy{"write": policy(target.URL + "/effect"), "lost": lostPolicy, "echo": echoPolicy}, gateway.Options{RequestKey: bytes.Repeat([]byte{5}, 32), TargetTokens: map[string]string{"TEST_TARGET": targetToken}})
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
	if len(tools.Tools) != 4 {
		t.Fatalf("agent exposed unexpected tools: %+v", tools.Tools)
	}
	for _, tool := range tools.Tools {
		if tool.Name != "proofgate_invoke" && tool.Name != "proofgate_status" && tool.Name != "proofgate_request" && tool.Name != "proofgate_tools" {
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
	// Discover authenticated actor-specific entries through the actual SDK.
	for _, tc := range []struct {
		session  *mcp.ClientSession
		expected []string
	}{{a, []string{"echo", "lost", "write"}}, {b, []string{"write"}}} {
		result := call(tc.session, "proofgate_tools", struct{}{}, false)
		raw, err := json.Marshal(result.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		var catalog gateway.ToolCatalog
		if err := json.Unmarshal(raw, &catalog); err != nil {
			t.Fatal(err)
		}
		if !catalog.RequestsEnabled || len(catalog.Tools) != len(tc.expected) {
			t.Fatalf("catalog mismatch: %+v", catalog)
		}
		for i, entry := range catalog.Tools {
			if entry.Name != tc.expected[i] || entry.MaxTTLSeconds != 3600 || entry.MaxArgumentBytes != 4096 {
				t.Fatalf("unexpected entry: %+v", entry)
			}
		}
		for _, secret := range []string{targetToken, target.URL, "TEST_TARGET", base64.StdEncoding.EncodeToString(pub)} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatal("catalog exposed operator configuration")
			}
		}
	}
	if got := ledger.Snapshot(); len(got) != 0 {
		t.Fatal("catalog caused a target effect")
	}
	// Markup in the exact approved string catches accidental HTML escaping
	// or object reserialization between MCP and the HTTP authorization boundary.
	input := json.RawMessage(`{"operation_id":"mcp<sample>","value":1}`)
	requestArgs := RequestInput{Tool: "write", RequestKey: "review-mcp-write", ArgsJSON: string(input), TTLSeconds: 3600}
	created := call(a, "proofgate_request", requestArgs, false)
	var pending gateway.Proposed
	raw, err := json.Marshal(created.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &pending); err != nil || pending.State != gateway.Pending || pending.ID == "" {
		t.Fatalf("proposal=%+v %v", pending, err)
	}
	token := pending.ID
	repeat := call(a, "proofgate_request", requestArgs, false)
	raw, err = json.Marshal(repeat.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var same gateway.Proposed
	if err = json.Unmarshal(raw, &same); err != nil || same != pending {
		t.Fatalf("proposal retry=%+v %v", same, err)
	}
	changed := requestArgs
	changed.ArgsJSON = `{"operation_id":"mcp<sample>","value":2}`
	call(a, "proofgate_request", changed, true)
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
	if s := parseStatus(call(a, "proofgate_status", statusArgs, false)); s.State != gateway.Pending || s.Eligible {
		t.Fatalf("pending status=%+v", s)
	}
	if out := parseResult(call(a, "proofgate_invoke", InvokeInput{Tool: "write", Grant: token, ArgsJSON: string(input)}, false)); out.State != gateway.Pending {
		t.Fatalf("pending invocation=%+v", out)
	}
	if len(ledger.Snapshot()) != 0 {
		t.Fatal("pending request caused effect")
	}
	operatorRequest := func(method, path, cred string, body any) (int, []byte) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(method, server.URL+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+cred)
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		result, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, result
	}
	if code, _ := operatorRequest("GET", "/v1/requests", alice, nil); code != 401 {
		t.Fatalf("agent read operator inbox: %d", code)
	}
	code, body := operatorRequest("GET", "/v1/requests", admin, nil)
	var views []gateway.RequestView
	if code != 200 || json.Unmarshal(body, &views) != nil || len(views) != 1 || views[0].ArgsJSON != string(input) {
		t.Fatalf("operator review=%d %v", code, views)
	}
	review := views[0]
	decision := map[string]string{"request_id": review.ID, "args_sha256": review.ArgsHash, "policy_sha256": review.PolicyHash, "decision": "approve"}
	if code, _ = operatorRequest("POST", "/v1/decide", alice, decision); code != 401 {
		t.Fatalf("agent approved itself: %d", code)
	}
	if binary := os.Getenv("PROOFGATE_TEST_BINARY"); binary != "" {
		cmd := exec.Command(binary, "approve", "--gateway", server.URL, "--request-id", token)
		cmd.Env = append(os.Environ(), "PROOFGATE_ADMIN_TOKEN="+admin)
		cmd.Stdin = strings.NewReader("cancel\n")
		if err := cmd.Run(); err == nil {
			t.Fatal("operator approved without confirmation")
		}
		if s := parseStatus(call(a, "proofgate_status", statusArgs, false)); s.State != gateway.Pending {
			t.Fatalf("cancelled decision changed state: %+v", s)
		}
		cmd = exec.Command(binary, "approve", "--gateway", server.URL, "--request-id", token)
		cmd.Env = append(os.Environ(), "PROOFGATE_ADMIN_TOKEN="+admin)
		cmd.Stdin = strings.NewReader("approve\n")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("operator CLI failed: %v %s", err, output)
		}
	} else if code, _ = operatorRequest("POST", "/v1/decide", admin, decision); code != 200 {
		t.Fatalf("operator approval failed: %d", code)
	}
	if s := parseStatus(call(a, "proofgate_status", statusArgs, false)); s.State != gateway.Available || !s.Eligible {
		t.Fatalf("approved status=%+v", s)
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
	var signedReceipt receipt.Signed
	select {
	case signedReceipt = <-signed:
	case <-time.After(time.Second):
		t.Fatal("independent receipt missing")
	}
	if code, _ := operatorRequest("POST", "/v1/reconcile", alice, signedReceipt); code != 401 {
		t.Fatalf("agent reconciled without operator: %d", code)
	}
	if binary := os.Getenv("PROOFGATE_TEST_BINARY"); binary != "" {
		path := filepath.Join(t.TempDir(), "receipt.json")
		data, err := json.Marshal(signedReceipt)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(binary, "reconcile", "--gateway", server.URL, "--receipt", path)
		cmd.Env = append(os.Environ(), "PROOFGATE_ADMIN_TOKEN="+admin)
		cmd.Stdin = strings.NewReader("reconcile\n")
		if result, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("operator reconcile: %v %s", err, result)
		}
	} else if code, _ := operatorRequest("POST", "/v1/reconcile", admin, signedReceipt); code != 200 {
		t.Fatalf("operator reconcile: %d", code)
	}
	if s := parseStatus(call(a, "proofgate_status", StatusInput{Grant: lostToken}, false)); s.State != gateway.ReconciledApplied || s.Eligible || s.ReceiptHash != receipt.Digest(signedReceipt) {
		t.Fatalf("reconciled status=%+v", s)
	}
	out = parseResult(call(a, "proofgate_invoke", InvokeInput{Tool: "lost", Grant: lostToken, ArgsJSON: string(lost)}, false))
	if out.State != gateway.ReconciledApplied || !out.Duplicate || out.ReceiptHash == "" {
		t.Fatalf("reconciled retry=%+v", out)
	}

	echoArgs := json.RawMessage(`{"operation_id":"echo","value":1}`)
	echoToken, err := g.Issue("alice", "echo", echoArgs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	echoed := call(a, "proofgate_invoke", InvokeInput{Tool: "echo", Grant: echoToken, ArgsJSON: string(echoArgs)}, false)
	encoded, err := json.Marshal(echoed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(targetToken)) {
		t.Fatal("target credential escaped through the SDK response")
	}
	suppressed := parseResult(echoed)
	if suppressed.State != gateway.Acknowledged || !suppressed.ResponseSuppressed || suppressed.ResponseHash != "" || suppressed.ResponseText != "" || suppressed.ResponseBase64 != "" {
		t.Fatal("credential-bearing result not withheld")
	}
	repeated := parseResult(call(a, "proofgate_invoke", InvokeInput{Tool: "echo", Grant: echoToken, ArgsJSON: string(echoArgs)}, false))
	if !repeated.Duplicate || !repeated.ResponseSuppressed {
		t.Fatal("withheld acknowledgment was lost on retry")
	}
	status := parseStatus(call(a, "proofgate_status", StatusInput{Grant: echoToken}, false))
	if !status.ResponseSuppressed || status.ResponseHash != "" || status.Eligible {
		t.Fatal("withheld outcome not persisted")
	}
	if got := ledger.Snapshot(); len(got) != 3 || got[0].OperationID != "mcp<sample>" || got[1].OperationID != "lost" || got[2].OperationID != "echo" {
		t.Fatalf("independent target effects=%v", got)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	inspection, err := gateway.InspectTimeline(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	last := inspection.Events[len(inspection.Events)-1]
	if last.Tool != "echo" || last.State != gateway.Acknowledged || !last.ResponseSuppressed || last.ResponseHash != "" {
		t.Fatal("persisted timeline did not retain withheld-response outcome")
	}
	data, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	// The precise echo is JSON-encoded by the independent target.
	echoBody, _ := json.Marshal(map[string]string{"diagnostic": "Bearer " + targetToken})
	echoBody = append(echoBody, '\n')
	if bytes.Contains(data, []byte(targetToken)) || bytes.Contains(data, []byte(receipt.SHA256(echoBody))) {
		t.Fatal("credential or credential-bearing response digest persisted")
	}

}
