package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/fenil210/security-OS/internal/gateway"
	"github.com/fenil210/security-OS/receipt"
)

func operatorCommand(command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	base := flags.String("gateway", "http://127.0.0.1:8080", "running loopback gateway origin")
	id := flags.String("request-id", "", "request identifier")
	receiptPath := flags.String("receipt", "", "target-signed receipt JSON file")
	after := flags.Uint64("after", 0, "unknown list cursor")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	u, err := url.Parse(*base)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("gateway must be an explicit loopback HTTP origin")
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() || u.Port() == "" {
		return errors.New("gateway must be an explicit loopback HTTP origin")
	}
	token := os.Getenv("PROOFGATE_ADMIN_TOKEN")
	if len(token) < 32 {
		return errors.New("set PROOFGATE_ADMIN_TOKEN to the operator credential")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request := func(method, path string, payload, out any) error {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(u.String(), "/")+path, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			return errors.New("gateway response unavailable")
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return fmt.Errorf("gateway rejected operator request (HTTP %d)", res.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, (16<<20)+1))
		if err != nil || len(raw) > 16<<20 {
			return errors.New("operator response too large or incomplete")
		}
		return json.Unmarshal(raw, out)
	}
	confirm := func(v any) error {
		view, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, string(view))
		fmt.Fprintf(os.Stderr, "Type %s to confirm this exact statement: ", command)
		answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil || strings.TrimSpace(answer) != command {
			return errors.New("decision cancelled")
		}
		return nil
	}
	if command == "unknowns" {
		var page gateway.UnknownPage
		if err = request("GET", "/v1/unknowns?after="+strconv.FormatUint(*after, 10), nil, &page); err != nil {
			return err
		}
		return output(page)
	}
	if command == "reconcile" {
		if *receiptPath == "" {
			return errors.New("--receipt is required")
		}
		var r receipt.Signed
		if err := readJSON(*receiptPath, &r); err != nil {
			return err
		}
		if err := confirm(r); err != nil {
			return err
		}
		var result struct {
			State       gateway.State `json:"state"`
			ReceiptHash string        `json:"receipt_sha256"`
		}
		if err := request("POST", "/v1/reconcile", r, &result); err != nil {
			return err
		}
		return output(result)
	}

	var requests []gateway.RequestView
	if err = request("GET", "/v1/requests", nil, &requests); err != nil {
		return err
	}
	if command == "requests" {
		return output(requests)
	}
	if *id == "" {
		return errors.New("--request-id required")
	}
	var selected *gateway.RequestView
	for i := range requests {
		if requests[i].ID == *id {
			selected = &requests[i]
			break
		}
	}
	if selected == nil {
		return errors.New("pending request not found; it may be expired or already decided")
	}
	if command == "approve" && selected.Unreadable {
		return errors.New("request arguments are unreadable (request key mismatch or corrupted ciphertext); it can only be rejected")
	}
	if command == "approve" && !selected.CanApprove {
		return errors.New("request cannot be approved under current policy")
	}
	if err = confirm(selected); err != nil {
		return err
	}
	var result struct {
		State gateway.State `json:"state"`
	}
	if err = request("POST", "/v1/decide", map[string]string{"request_id": selected.ID, "args_sha256": selected.ArgsHash, "policy_sha256": selected.PolicyHash, "decision": command}, &result); err != nil {
		return err
	}
	return output(result)
}
