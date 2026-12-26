package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/fenil210/security-OS/internal/checkpoint"
	"github.com/fenil210/security-OS/internal/console"
	"github.com/fenil210/security-OS/internal/evidence"
	"github.com/fenil210/security-OS/internal/gateway"
	"github.com/fenil210/security-OS/internal/mcpadapter"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: proofgate serve|mcp|requests|unknowns|approve|reject|reconcile|inspect|report|anchor|verify-anchor|version")
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			return errors.New("version takes no arguments")
		}
		version := "(devel)"
		revision, modified := "unknown", "unknown"
		if info, ok := debug.ReadBuildInfo(); ok {
			if info.Main.Version != "" {
				version = info.Main.Version
			}
			for _, setting := range info.Settings {
				switch setting.Key {
				case "vcs.revision":
					revision = setting.Value
				case "vcs.modified":
					modified = setting.Value
				}
			}
		}
		fmt.Printf("proofgate %s revision=%s modified=%s\n", version, revision, modified)
		return nil
	case "serve":
		return serve(args[1:])
	case "requests", "unknowns", "approve", "reject", "reconcile":
		return operatorCommand(args[0], args[1:])
	case "mcp":
		flags := flag.NewFlagSet("mcp", flag.ContinueOnError)
		base := flags.String("gateway", "http://127.0.0.1:8080", "running loopback gateway origin")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("unexpected positional arguments")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return mcpadapter.Run(ctx, *base, os.Getenv("PROOFGATE_AGENT_TOKEN"))
	case "report":
		flags := flag.NewFlagSet("report", flag.ContinueOnError)
		path := flags.String("ledger", "proofgate.ndjson", "ledger file")
		format := flags.String("format", "html", "html or json")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || (*format != "html" && *format != "json") {
			return errors.New("report requires html or json format")
		}
		r, err := gateway.InspectTimeline(*path)
		if err != nil {
			return err
		}
		if *format == "json" {
			return output(r)
		}
		return evidence.WriteHTML(os.Stdout, r)
	case "inspect", "anchor", "verify-anchor":
		flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
		path := flags.String("ledger", "proofgate.ndjson", "ledger file")
		anchorPath := flags.String("anchor", "", "independently retained checkpoint file")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("unexpected positional arguments")
		}
		if args[0] == "inspect" {
			r, err := gateway.Inspect(*path)
			if err != nil {
				return err
			}
			return output(r)
		}
		// Only read committed, stable files. Acquire a shared lock so a live
		// gateway cannot append while the anchor is captured or checked.
		f, err := os.Open(*path)
		if err != nil {
			return err
		}
		defer f.Close()
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
			return errors.New("stop gateway before checkpoint operations")
		}
		if args[0] == "anchor" {
			a, err := checkpoint.Capture(f)
			if err != nil {
				return err
			}
			return output(a)
		}
		if *anchorPath == "" {
			return errors.New("--anchor is required")
		}
		var a checkpoint.Anchor
		if err = readJSON(*anchorPath, &a); err != nil {
			return err
		}
		if err = a.VerifyPrefix(f); err != nil {
			return err
		}
		return output(map[string]string{"anchored_prefix": "verified", "appended_records": "not checked"})
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
func output(v any) error {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
func readJSON(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return errors.New("configuration exceeds 1 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(v); err != nil {
		return err
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return errors.New("invalid trailing data")
	}
	return nil
}

type config struct {
	AdminTokenEnv      string                    `json:"admin_token_env"`
	AgentTokenEnvs     map[string]string         `json:"agent_token_envs"`
	Tools              map[string]gateway.Policy `json:"tools"`
	RequestKeyEnv      string                    `json:"request_key_env,omitempty"`
	RevokedReceiptKeys []string                  `json:"revoked_receipt_public_keys,omitempty"`
}

func serve(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	ledger := flags.String("ledger", "proofgate.ndjson", "ledger file")
	cfgPath := flags.String("config", "proofgate.json", "operator configuration")
	addr := flags.String("listen", "127.0.0.1:8080", "loopback listen address")
	operatorUI := flags.Bool("operator-ui", false, "enable the local approval console")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return errors.New("local release accepts only explicit loopback addresses")
	}
	var cfg config
	if err = readJSON(*cfgPath, &cfg); err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	c := gateway.Credentials{Admin: os.Getenv(cfg.AdminTokenEnv), Agents: make(map[string]string)}
	for actor, env := range cfg.AgentTokenEnvs {
		c.Agents[actor] = os.Getenv(env)
	}
	s, err := gateway.Open(*ledger)
	if err != nil {
		return err
	}
	defer s.Close()
	var requestKey []byte
	if cfg.RequestKeyEnv != "" {
		rawKey := os.Getenv(cfg.RequestKeyEnv)
		if rawKey == c.Admin {
			return errors.New("request encryption key must differ from operator credential")
		}
		for _, token := range c.Agents {
			if rawKey == token {
				return errors.New("request encryption key must differ from agent credentials")
			}
		}
		requestKey, err = hex.DecodeString(rawKey)
		if err != nil || len(requestKey) != 32 {
			return errors.New("request_key_env must provide a 32-byte hex key")
		}
	}
	targetTokens := make(map[string]string)
	for _, p := range cfg.Tools {
		if p.AuthTokenEnv != "" {
			token := os.Getenv(p.AuthTokenEnv)
			if cfg.RequestKeyEnv != "" && token == os.Getenv(cfg.RequestKeyEnv) {
				return errors.New("target credential must differ from request encryption key")
			}
			targetTokens[p.AuthTokenEnv] = token
		}
	}
	g, err := gateway.New(s, cfg.Tools, gateway.Options{RequestKey: requestKey, TargetTokens: targetTokens, RevokedReceiptKeys: cfg.RevokedReceiptKeys})
	if err != nil {
		return err
	}
	h, err := g.Handler(c)
	if err != nil {
		return err
	}
	if *operatorUI {
		h = console.Wrap(h)
	}
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	defer l.Close()
	server := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- server.Serve(l) }()
	fmt.Fprintln(os.Stderr, "Proofgate listening on", l.Addr())
	select {
	case err = <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		err = server.Shutdown(shutdown)
		if err != nil {
			_ = server.Close()
		}
		return err
	}
}
