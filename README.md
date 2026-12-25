# Proofgate

An approval boundary for HTTP tools used by AI agents. Proofgate records the authorization and execution attempt, even when an agent disconnects or the gateway restarts.

An approved tool call can be changed in flight, retried after a timeout, or delivered concurrently. A permission check at the start of that call is only useful if the same approval controls its dispatch.

## What works now

- A tool policy controls its allowed actors, maximum grant lifetime and argument size. An operator issues an expiring grant bound to that full policy, the authenticated agent and the exact JSON argument representation.
- Proofgate reserves the grant in a synced local ledger before dispatch. A concurrent request cannot acquire the same grant a second time.
- A successful HTTP response produces an `acknowledged` outcome. A lost reply, ambiguous error or interrupted reservation produces `unknown`, not an automatic retry.
- An operator can revoke an unused grant. Revocation cannot undo a call already reserved or dispatched.
- Authenticated invocation denials are recorded with bounded reasons, without raw arguments or bearer tokens. A read-only ledger inspector checks the record chain and state transitions. An independently retained byte-prefix checkpoint detects changes to that prefix.

This is a local, single-writer release for Linux. It is not a multi-tenant security service, an MCP server, or a claim of exactly-once remote execution. The target must be trusted, must enforce its own permissions, and must not be accessible around the gateway if those permissions depend on Proofgate.

## Run the actual fault test

Requires Go and Python 3. The test uses only loopback sockets, temporary files and synthetic effects. It compiles and exercises the same executable you would run locally.

```sh
go build -o proofgate ./cmd/proofgate
python3 scripts/e2e.py ./proofgate
```

The test denies a changed request, submits 12 concurrent repeats of one valid grant, then kills the gateway process while a second call has committed at an independent target but has not yet returned a reply. After restart, the second grant is unknown and retrying it does not add an effect. The script verifies the saved ledger prefix and rejects a truncated copy.

```sh
go vet ./...
go test -race ./...
```

## Use your own tool

Create a local operator configuration `proofgate.json`. Targets are fixed in this file, not supplied by agents. This example expects a tool listening on another local port and accepting POST requests with JSON bodies.

```json
{
  "admin_token_env": "PG_ADMIN",
  "agent_token_envs": {"alice": "PG_ALICE"},
  "tools": {
    "write": {
      "url": "http://127.0.0.1:9090/effect",
      "actors": ["alice"],
      "max_ttl_seconds": 600,
      "max_argument_bytes": 4096
    }
  }
}
```

Generate two separate credentials and start the service.

```sh
export PG_ADMIN="$(openssl rand -hex 32)"
export PG_ALICE="$(openssl rand -hex 32)"
./proofgate serve --config proofgate.json --ledger events.ndjson
```

In another terminal with the same credentials, issue an approval as operator.

```sh
curl -sS http://127.0.0.1:8080/v1/grants \
  -H "Authorization: Bearer $PG_ADMIN" \
  -H 'Content-Type: application/json' \
  -d '{"actor":"alice","tool":"write","args":{"value":1},"ttl_seconds":600}'
```

The response contains an opaque `grant`. Provide only that grant and the agent credential to the approved caller. Do not give the agent the operator credential.

```sh
curl -sS http://127.0.0.1:8080/v1/invoke \
  -H "Authorization: Bearer $PG_ALICE" \
  -H 'Content-Type: application/json' \
  -d '{"tool":"write","grant":"<grant>","args":{"value":1}}'
```

The first acknowledged invocation returns its HTTP status, response SHA-256 and base64-encoded response bytes. Repeats return the persisted status and digest, not the response body. The ledger does not store raw arguments, results, or grant credentials. An operator can inspect and revoke an unused grant with `POST /v1/revoke` and body `{"grant":"<grant>"}`.

Use exactly the approved JSON representation. Insignificant whitespace is ignored; object order and number spelling are significant. Duplicate object keys are rejected.

## Inspect evidence

Stop the gateway before inspection to obtain a stable file. Retain the anchor on an independent trusted system, not next to a file controlled by the same writer.

```sh
./proofgate inspect --ledger events.ndjson
./proofgate anchor --ledger events.ndjson > witness-anchor.json
# After more calls and a clean stop:
./proofgate verify-anchor --ledger events.ndjson --anchor witness-anchor.json
```

Verification checks the anchored prefix, not its appended suffix. Run `inspect` to check the locally stored chain and state transitions. Neither operation verifies that a real-world effect occurred; the independent target in the fault test provides that evidence for the test.

## Boundaries and next work

The gateway binds credentials to actors and rejects caller-supplied actor identity. It accepts only explicit loopback listener addresses; targets use HTTPS or loopback HTTP, with redirects disabled. It does not provide TLS, an identity provider, a sandbox, a live policy editor, rate limiting, or a multi-process database. It fails closed on incomplete records rather than silently repairing a security ledger. Back up the ledger independently.

Next: explicit reconciliation receipts, evidence reports and MCP transport. Each addition needs a real pass/fail test at its boundary.
