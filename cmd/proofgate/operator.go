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
	"strings"
	"time"

	"github.com/fenil210/security-OS/internal/gateway"
)

func operatorCommand(command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	base := flags.String("gateway", "http://127.0.0.1:8080", "running loopback gateway origin")
	id := flags.String("request-id", "", "request identifier")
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
	if command == "approve" && !selected.CanApprove {
		return errors.New("request cannot be approved under current policy")
	}
	// Encode the untrusted request text as JSON when displaying it; do not
	// interpret escape/control characters as terminal instructions.
	view, err := json.MarshalIndent(selected, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, string(view))
	fmt.Fprintf(os.Stderr, "Type %s to confirm this exact request: ", command)
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil || strings.TrimSpace(answer) != command {
		return errors.New("decision cancelled")
	}
	var result struct {
		State gateway.State `json:"state"`
	}
	if err = request("POST", "/v1/decide", map[string]string{"request_id": selected.ID, "args_sha256": selected.ArgsHash, "policy_sha256": selected.PolicyHash, "decision": command}, &result); err != nil {
		return err
	}
	return output(result)
}
