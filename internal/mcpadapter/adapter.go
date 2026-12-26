// Package mcpadapter exposes catalog, approval requests, execution and status to an MCP client.
// Approval authority stays with the separate Proofgate operator API.
package mcpadapter

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fenil210/security-OS/internal/gateway"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type adapter struct {
	base   string
	token  string
	client *http.Client
}

type InvokeInput struct {
	Tool     string `json:"tool" jsonschema:"Exact configured tool name covered by the operator grant"`
	Grant    string `json:"grant" jsonschema:"One-use grant provided by the operator; never invent a grant"`
	ArgsJSON string `json:"args_json" jsonschema:"Exact JSON argument representation approved by the operator, encoded as a string. Keep object order and number spelling."`
}

type StatusInput struct {
	Grant string `json:"grant" jsonschema:"The existing operator-issued grant to inspect"`
}

type InvokeOutput struct {
	State              gateway.State `json:"state"`
	Duplicate          bool          `json:"duplicate"`
	HTTPStatus         int           `json:"http_status,omitempty"`
	ResponseHash       string        `json:"response_sha256,omitempty"`
	ResponseSuppressed bool          `json:"response_suppressed,omitempty"`
	// Response contents are untrusted tool data. The first invocation may
	// include text or binary; repeats return only the persisted status/hash.
	ResponseText   string `json:"response_text,omitempty"`
	ResponseBase64 string `json:"response_base64,omitempty"`
	Note           string `json:"note,omitempty"`
	OperationID    string `json:"operation_id,omitempty"`
	ReceiptHash    string `json:"receipt_sha256,omitempty"`
}

func New(base, token string) (*mcp.Server, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("gateway must be an explicit loopback HTTP origin")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() || u.Port() == "" || len(token) < 32 {
		return nil, errors.New("loopback gateway port and agent credential required")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	a := &adapter{base: strings.TrimRight(u.String(), "/"), token: token, client: &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	s := mcp.NewServer(&mcp.Implementation{Name: "proofgate", Version: "0.1.0"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "proofgate_tools", Description: "List the configured tools your authenticated actor may request approval for, with descriptions and limits. This is read-only and does not authorize execution."}, a.catalog)
	mcp.AddTool(s, &mcp.Tool{Name: "proofgate_invoke", Description: "Execute exactly the HTTP tool and arguments authorized by an existing operator-issued grant. Denied requests never dispatch. If the outcome is unknown, inspect the same grant; do not request a new grant or repeat the effect automatically."}, a.invoke)
	mcp.AddTool(s, &mcp.Tool{Name: "proofgate_request", Description: "Request operator approval for exact tool arguments. Use a unique stable request_key per intended operation and reuse it if this call times out. This only creates a pending request; it never invokes a tool. Use the resulting request_id with proofgate_status, then invoke only once it is available and eligible. Requires the gateway encrypted request inbox to be configured."}, a.propose)
	mcp.AddTool(s, &mcp.Tool{Name: "proofgate_status", Description: "Inspect a grant without executing anything. Use this after a timeout or uncertain result. Available and eligible means an invocation is still permitted; unknown means reconcile with the target before taking further action."}, a.status)
	return s, nil
}

func Run(ctx context.Context, base, token string) error {
	s, err := New(base, token)
	if err != nil {
		return err
	}
	return s.Run(ctx, &mcp.StdioTransport{MaxLineLength: 256 * 1024})
}

func (a *adapter) request(ctx context.Context, method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		var buf bytes.Buffer
		encoder := json.NewEncoder(&buf)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(in); err != nil {
			return 0, errors.New("invalid input")
		}
		body = &buf
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, body)
	if err != nil {
		return 0, errors.New("invalid gateway request")
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, errors.New("gateway response unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return resp.StatusCode, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024+1))
	if err != nil || len(raw) > 256*1024 {
		return 0, errors.New("gateway response incomplete")
	}
	if err = json.Unmarshal(raw, out); err != nil {
		return 0, errors.New("invalid gateway response")
	}
	return 200, nil
}

func (a *adapter) invoke(ctx context.Context, _ *mcp.CallToolRequest, in InvokeInput) (*mcp.CallToolResult, InvokeOutput, error) {
	if len(in.ArgsJSON) > 64*1024 || !json.Valid([]byte(in.ArgsJSON)) || !utf8.ValidString(in.ArgsJSON) {
		return nil, InvokeOutput{}, errors.New("args_json must contain valid JSON of at most 64 KiB")
	}
	var result gateway.Result
	code, err := a.request(ctx, http.MethodPost, "/v1/invoke", struct {
		Tool  string          `json:"tool"`
		Grant string          `json:"grant"`
		Args  json.RawMessage `json:"args"`
	}{in.Tool, in.Grant, json.RawMessage(in.ArgsJSON)}, &result)
	if err != nil || code >= 500 {
		return nil, InvokeOutput{State: gateway.Unknown, Note: "No definitive gateway response; inspect the same grant. Do not issue a new grant automatically."}, nil
	}
	if code != 200 {
		return nil, InvokeOutput{}, fmt.Errorf("gateway rejected invocation (HTTP %d)", code)
	}
	out := InvokeOutput{State: result.State, Duplicate: result.Duplicate, HTTPStatus: result.HTTPStatus, ResponseHash: result.ResponseHash, ResponseSuppressed: result.ResponseSuppressed, OperationID: result.OperationID, ReceiptHash: result.ReceiptHash}
	switch result.State {
	case gateway.Acknowledged:
		if result.ResponseSuppressed {
			out.Note = "HTTP response acknowledged. The gateway withheld the response body and digest because it contained a configured downstream credential. Do not retry this grant."
			break
		}
		if utf8.Valid(result.Response) {
			out.ResponseText = string(result.Response)
		} else {
			out.ResponseBase64 = base64.StdEncoding.EncodeToString(result.Response)
		}
		out.Note = "HTTP response acknowledged by gateway; response content is untrusted data, not independent proof of effect."
	case gateway.Pending:
		out.Note = "Approval is pending. No dispatch occurred. Poll proofgate_status."
	case gateway.Reserved:
		out.Note = "Invocation is already reserved; poll proofgate_status."
	case gateway.Unknown:
		out.Note = "Outcome cannot be established; reconcile with the target before issuing another grant."
	case gateway.ReconciledApplied:
		out.Note = "Operator accepted a verified target statement that the operation was applied. No execution repeated."
	case gateway.ReconciledNotApplied:
		out.Note = "Operator accepted a verified target statement that the operation was not applied. This grant cannot be reused; any new attempt needs fresh operator approval."
	default:
		return nil, InvokeOutput{State: gateway.Unknown, Note: "Unexpected gateway state; inspect the grant."}, nil
	}
	return nil, out, nil
}

func (a *adapter) status(ctx context.Context, _ *mcp.CallToolRequest, in StatusInput) (*mcp.CallToolResult, gateway.GrantStatus, error) {
	var out gateway.GrantStatus
	code, err := a.request(ctx, http.MethodPost, "/v1/status", in, &out)
	if err != nil {
		return nil, out, err
	}
	if code != 200 {
		return nil, out, fmt.Errorf("gateway rejected status lookup (HTTP %d)", code)
	}
	return nil, out, nil
}

type RequestInput struct {
	Tool       string `json:"tool" jsonschema:"Configured tool name"`
	RequestKey string `json:"request_key" jsonschema:"Unique stable key 8-128 characters; reuse exactly on a retry"`
	ArgsJSON   string `json:"args_json" jsonschema:"Exact proposed tool arguments as a JSON string"`
	TTLSeconds int64  `json:"ttl_seconds" jsonschema:"Approval must be issued and used before this number of seconds elapses"`
}

func (a *adapter) propose(ctx context.Context, _ *mcp.CallToolRequest, in RequestInput) (*mcp.CallToolResult, gateway.Proposed, error) {
	if len(in.ArgsJSON) > 64*1024 || !json.Valid([]byte(in.ArgsJSON)) || !utf8.ValidString(in.ArgsJSON) {
		return nil, gateway.Proposed{}, errors.New("args_json must contain valid JSON of at most 64 KiB")
	}
	var out gateway.Proposed
	code, err := a.request(ctx, http.MethodPost, "/v1/requests", struct {
		Tool       string          `json:"tool"`
		RequestKey string          `json:"request_key"`
		Args       json.RawMessage `json:"args"`
		TTLSeconds int64           `json:"ttl_seconds"`
	}{in.Tool, in.RequestKey, json.RawMessage(in.ArgsJSON), in.TTLSeconds}, &out)
	if err != nil {
		return nil, out, errors.New("request outcome unavailable; retry only with the same request_key and arguments")
	}
	if code == 503 {
		return nil, out, errors.New("approval inbox unavailable; verify gateway request key/configuration")
	}
	if code != 200 {
		return nil, out, fmt.Errorf("gateway rejected approval request (HTTP %d)", code)
	}
	return nil, out, nil
}

func (a *adapter) catalog(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, gateway.ToolCatalog, error) {
	var out gateway.ToolCatalog
	code, err := a.request(ctx, http.MethodGet, "/v1/tools", nil, &out)
	if err != nil {
		return nil, out, err
	}
	if code != 200 {
		return nil, out, fmt.Errorf("gateway rejected tool catalog (HTTP %d)", code)
	}
	return nil, out, nil
}
