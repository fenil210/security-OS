# Proofgate

An approval boundary for HTTP tools used by AI agents. Proofgate records the authorization and execution attempt, even when an agent disconnects or the gateway restarts.

An approved tool call can be changed in flight, retried after a timeout, or delivered concurrently. A permission check at the start of that call is only useful if the same approval controls its dispatch.

## What works now

- Agents can propose a tool call for explicit operator review, using a stable request key. Pending requests do not execute. Arguments are encrypted with a separate operator-held key; the operator reviews exact arguments and the bound policy.
- A tool policy controls its allowed actors, maximum grant lifetime and argument size. An operator issues an expiring grant bound to that full policy, the authenticated agent and the exact JSON argument representation.
- Proofgate reserves the grant in a synced local ledger before dispatch. A concurrent request cannot acquire the same grant a second time.
- A successful HTTP response produces an `acknowledged` outcome. A lost reply, ambiguous error or interrupted reservation produces `unknown`, not an automatic retry.
- For a cooperating target, a pinned Ed25519 public key lets the operator reconcile an unknown operation using a target-signed statement. Reconciliation cannot dispatch the tool again.
- An operator can revoke an unused grant. Revocation cannot undo a call already reserved or dispatched.
- Compromised target receipt signers can be denylisted. The local console exposes unresolved operations and exact review/reconciliation without creating extra authority. Offline reports derive from the verified ledger, capped at 10,000 events.
- Authenticated invocation denials are recorded with bounded reasons, without raw arguments or bearer tokens. A read-only ledger inspector checks the record chain and state transitions. An independently retained byte-prefix checkpoint detects changes to that prefix.

This is a local, single-writer release for Linux. It is not a multi-tenant security service, a generic MCP-server proxy, or a claim of exactly-once remote execution. The local MCP stdio adapter exposes actor-scoped discovery, approval requests, approved execution and read-only status; it never exposes operator methods. The target must be trusted, must enforce its own permissions, and must not be accessible around the gateway if those permissions depend on Proofgate.

## Run the actual fault test

Requires Go and Python 3. The test uses only loopback sockets, temporary files and synthetic effects. It compiles and exercises the same executable you would run locally.

```sh
go build -o proofgate ./cmd/proofgate
python3 scripts/e2e.py ./proofgate
```

The test denies a changed request, submits 12 concurrent repeats of one valid grant, then kills the gateway process while a second call has committed at an independent target but has not yet returned a reply. The test also preserves an encrypted pending request across restart and requires an explicit operator CLI decision. After the process kill, that interrupted grant is unknown and retrying it does not add an effect. The script verifies the saved ledger prefix and rejects a truncated copy.

```sh
go vet ./...
go test -race ./...
```

The witness fixture includes a negative control: with deduplication disabled, the same lost-reply retry observes two effects (`TestUnsafeFixtureExposesDuplicateEffects`, `TestLostReplyThenRetryShowsActualEffectCount/unsafe_negative_control` in `internal/testkit/witness`). That control proves the witness can see duplicates; it is fixture evidence, not a claim about your target. The executable negative-control test also runs the exact same 12-invoke client sequence against the real binary and a deliberately faulty forwarding fixture (test code only). The effect-count assertion must pass on the real gateway (one effect) and fail on the broken fixture (12 effects). Run `python3 scripts/negative_control.py ./proofgate`. No unsafe production mode is included. Proofgate's own guarantee is narrower: one reservation per grant, and `unknown` instead of automatic retry when the outcome is ambiguous.

## Build and release

```sh
make check          # module verification, vet, race tests, compiled SDK and both process demos
make release        # Linux amd64/arm64 gateway and example target binaries + SHA256SUMS
make verify-release
./dist/proofgate-linux-amd64 version
```

Linux is the tested reference platform. CI builds both amd64 and arm64 and checks their SHA-256 digests; only amd64 is executed in CI. The local ledger relies on filesystem locking and sync semantics, so other platforms require runtime validation. The version command reports embedded module version and source revision when available. Release packaging does not publish a tag or external asset.

## Inspect a run

Stop the writing gateway and create an offline inspection report:

```sh
umask 077
./proofgate report --ledger events.ndjson > inspection.html
./proofgate report --ledger events.ndjson --format json > inspection.json
```

The reports validate the ledger chain and state transitions before emitting anything. They show chronological events, grant states, denials and evidence digests, without raw arguments, sealed proposals, response bodies or credentials. The HTML requires no server, scripts or network. Keep reports private: actor names and hashes are still metadata. Reports are bounded at 10,000 events and reject larger ledgers rather than hiding records; use `inspect` for aggregate counts. A chain check alone does not prove the ledger was not rewritten, so keep and verify the independent checkpoint.

Generate example reports from the actual local process-crash test, not hand-written fixtures:

```sh
python3 scripts/e2e.py ./proofgate --report-dir demo-output
```

Open `demo-output/inspection.html`. The output directory must not exist.

## Try independent target reconciliation

The repository includes a deliberately small, loopback-only counter target in Go. Its effect and target-signed receipt are saved together in a synced local record. It uses a separate read credential for receipt retrieval, so the gateway cannot fetch or approve its own evidence.

```sh
go build -o receipt-target ./examples/receipt-target
python3 scripts/receipt_demo.py ./proofgate ./receipt-target --report-dir receipt-demo
```

The test starts both executable processes with separate synthetic identities, approves an increment of 7, drops the HTTP reply after the target commits, and sees the gateway report `unknown`. It kills and restarts the actual target on the same port, retrieves the original signed evidence from disk, checks the evidence hash, and runs the actual operator reconciliation command (first cancelled, then explicitly confirmed). The target still has one effect record and the gateway reports `reconciled_applied`. Open `receipt-demo/inspection.html` and compare its target evidence digest with `receipt-demo/target-evidence.json`. This is a reference integration, not a production counter service. Its own operation-ID deduplication is separate from the non-idempotent crash witness in the main assurance test.

## Use your own tool

Create a local operator configuration `proofgate.json`. Targets are fixed in this file, not supplied by agents. The local release supports up to 32 named tool policies; keep descriptions under 256 bytes and never include secrets. Descriptions are part of the policy digest, so a change invalidates unused grants under the old policy. This example expects a tool listening on another local port and accepting POST requests with JSON bodies.

```json
{
  "admin_token_env": "PG_ADMIN",
  "request_key_env": "PG_REQUEST_KEY",
  "agent_token_envs": {"alice": "PG_ALICE"},
  "tools": {
    "write": {
      "url": "http://127.0.0.1:9090/effect",
      "description": "Write an approved value to the target.",
      "actors": ["alice"],
      "max_ttl_seconds": 600,
      "max_argument_bytes": 4096
    }
  }
}
```

Generate separate operator, agent and request-encryption credentials, then start the service.

```sh
export PG_ADMIN="$(openssl rand -hex 32)"
export PG_ALICE="$(openssl rand -hex 32)"
export PG_REQUEST_KEY="$(openssl rand -hex 32)"
./proofgate serve --config proofgate.json --ledger events.ndjson
```

In another terminal with the same credentials, issue an approval as operator.

```sh
curl -sS http://127.0.0.1:8080/v1/grants \
  -H "Authorization: Bearer $PG_ADMIN" \
  -H 'Content-Type: application/json' \
  -d '{"actor":"alice","tool":"write","args":{"value":1},"ttl_seconds":600}'
```

The response contains an opaque `grant`. Provide that grant to the approved caller and configure its agent credential outside the model. Do not give the agent the operator credential.

```sh
curl -sS http://127.0.0.1:8080/v1/invoke \
  -H "Authorization: Bearer $PG_ALICE" \
  -H 'Content-Type: application/json' \
  -d '{"tool":"write","grant":"<grant>","args":{"value":1}}'
```

The first acknowledged invocation returns its HTTP status, response SHA-256 and base64-encoded response bytes unless the exact configured downstream bearer appears in the body. In that case Proofgate records the acknowledgment and withholding flag but omits both body and digest. This catches accidental literal credential echoes, not encoded or transformed secrets; a trusted target must not return credentials. Repeats return the persisted status and digest, not the response body. The ledger does not store raw arguments, results, or grant credentials in plaintext. An operator can inspect and revoke an unused grant with `POST /v1/revoke` and body `{"grant":"<grant>"}`.

Use exactly the approved JSON representation. Insignificant whitespace is ignored; object order and number spelling are significant. Duplicate object keys are rejected.

## Authenticate the downstream target

For effectful tools, configure a dedicated gateway-to-target bearer credential. Add these fields to that tool in the operator configuration:

```json
"auth_token_env": "PG_TARGET",
"credential_version": "payments-scope-v1"
```

Set `PG_TARGET` only in the gateway process environment and configure the downstream service to reject unauthenticated callers. Use a narrowly scoped service credential, never the agent or admin token. Missing or malformed target credentials fail startup. The gateway inserts the configured bearer only on the fixed target request; it does not forward the inbound Authorization header, follow redirects or use the environment HTTP proxy. Remote targets require HTTPS; plaintext is accepted only on literal loopback addresses.

The policy digest includes the environment variable name and credential version, never the token value. Change the version whenever the downstream identity or permission scope changes; unchanged versions are for rotation of the same identity and scope. Changing the version invalidates unused grants under the old policy. Do not put credentials in target URLs, approval arguments, or tool responses.

Run the gateway with an OS identity whose environment and ledger the agent process cannot read. An environment variable is not a sandbox if both processes share a privileged account. If an agent can invoke the target directly or read its credential, Proofgate cannot enforce the boundary.

## Connect a local MCP client

Run the gateway separately. Launch this stdio server from an MCP client's local MCP server configuration:

```sh
PROOFGATE_AGENT_TOKEN="$PG_ALICE" ./proofgate mcp --gateway http://127.0.0.1:8080
```

Configure the environment variable in your client, not in a prompt. The adapter never exposes the operator methods. It offers four tools:
- `proofgate_tools`: list only tools available to the authenticated actor, their optional operator-written descriptions and limits. It does not grant authority or dispatch.
- `proofgate_request`: request approval for exact tool arguments. Reuse the same actor-scoped request key after a timeout. The resulting request ID is a handle, not authority; it remains pending until the operator approves it.
- `proofgate_invoke`: pass the approved tool name, operator-issued grant, and `args_json` string (the exact approved JSON). The adapter preserves JSON representation rather than reserializing object keys.
- `proofgate_status`: inspect an existing grant with no dispatch. After a timeout use status, not a new approval. An unknown outcome requires reconciliation with the target.

An operator reviews pending requests from a separate trusted terminal (do not expose its credential to the agent):

```sh
export PROOFGATE_ADMIN_TOKEN="$PG_ADMIN"
./proofgate requests
./proofgate approve --request-id <request-id>
# or ./proofgate reject --request-id <request-id>
```

The decision command displays the exact JSON, actor, target, policy digest and expiry, then requires typing the decision. The API verifies the digests of the reviewed request under lock. The agent polls status; once the request is available and eligible, it may use the request ID as its invocation grant. The same request key and same binding produce the same request ID rather than duplicate approvals. Use a unique, hard-to-guess request key per intended operation (for example 128 bits of randomness, encoded in the allowed characters): the request ID is derived deterministically from the actor and request key, so a predictable key makes the ID predictable and collides with any earlier use. Knowing an ID alone is not authority. Invocation still requires the bound actor's credential, exact arguments and an approved, unexpired state.

The request TTL covers the whole window: operator review plus the agent's invocation after approval. Approval does not extend it, so a request approved near expiry can expire before it is invoked. Choose a TTL that covers realistic review latency plus invocation, within the tool policy maximum.

Keep the AES-256 request key in trusted operator storage, separately from the ledger and credentials. The inbox is disabled without it. Pending arguments are stored only as authenticated ciphertext, not plaintext, but their hashes and metadata remain in the ledger. Hashes do not hide easily guessed data. Ciphertext remains in the append-only file after a decision; losing or changing the key makes existing pending requests unreadable and unapprovable. An unreadable request (key mismatch or corrupted ciphertext) is listed with `"unreadable": true`, its metadata and digests, and no arguments; it does not hide other pending requests, it cannot be approved, and the operator can still reject it to clear the inbox. The local release limits unexpired pending requests to 20 in total and 5 per actor, so one actor cannot fill the inbox and starve others, and does not automatically trim the ledger.

The official Go MCP SDK client test starts the stdio server in a separate process and uses real tool discovery/calls through an authenticated gateway to an independent HTTP target. It checks that a pending request cannot execute, a repeated proposal does not create a different approval, an agent cannot view or approve its own request as operator, the compiled operator CLI requires confirmation, and the exact approved invocation works. Different actors and mutations fail; status and repeat invocations do not repeat the effect, and a lost reply remains unknown.

```sh
PROOFGATE_TEST_BINARY="$PWD/proofgate" go test -count=1 ./internal/mcpadapter -run TestOfficialMCPClientApprovalAndReadOnlyStatus
```

No claim of verified compatibility with any particular hosted assistant. The protocol integration uses the [official Go SDK](https://github.com/modelcontextprotocol/go-sdk) pinned in go.mod.

## Review requests in the local operator console

Start the gateway with `--operator-ui` and type its literal loopback URL followed by `/operator` into a trusted browser (for example `http://127.0.0.1:8080/operator`). Paste the operator bearer token to view pending requests. Select a request to see its exact JSON, actor, destination, expiry and digests. The console requires typing the decision before sending it; the existing gateway checks the binding again.

The console is disabled by default. It has no cookies, remote assets, analytics, persistent browser storage or separate authentication system. The token is in the tab's memory only; lock or reload to clear it. The opt-in listener rejects foreign browser origins and non-literal-loopback Host headers. Use only a trusted local browser and OS account. An untrusted process sharing your account can still access local credentials; this is not a remote multi-user portal. The Unknown outcomes view is available even when the encrypted approval inbox is disabled. It lists unresolved attempts and historical digests, ordered by ledger sequence (50 per page). For a receipt-enabled operation, load target-signed JSON, compare the independently obtained evidence digest, then type `reconcile`. The server verifies the signature and binding; the console never dispatches a tool. No historical signer or a revoked signer blocks reconciliation. Unknown does not mean safe to retry. Offline evidence remains a separate CLI command.

The Chromium integration test uses the compiled gateway and a local target to exercise incorrect and correct token unlock, escaped exact arguments, confirm/cancel boundaries, approval and actual agent invocation, rejection, lock/reload and narrow-screen layout. Run it locally with Playwright and Chromium available:

```sh
python3 scripts/console_browser.py ./proofgate
python3 scripts/receipt_demo.py ./proofgate ./receipt-target --browser
```

## Reconcile an unknown operation

For a target that can maintain its own durable evidence, optionally set `receipt_public_key` in the tool policy to the base64-encoded 32-byte Ed25519 public key. Keep the corresponding private key only in the target. The gateway sends `Proofgate-Operation-ID` and `Proofgate-Policy-SHA256` headers for such targets. The operation ID is random, generated and synced at reservation, not derived from a client key or grant. Identical requests in independent ledgers have different operation IDs. These headers are correlation data, not credentials. The target must enforce its own authentication and compute the argument hash from the body it actually receives.

After the target has durably established an operation's outcome, it can use the public [receipt package](receipt/receipt.go):

```go
signed, err := receipt.Sign(targetPrivateKey, receipt.Statement{
    OperationID:       request.Header.Get("Proofgate-Operation-ID"),
    ArgsSHA256:        receipt.SHA256(actualRequestBody),
    PolicySHA256:      request.Header.Get("Proofgate-Policy-SHA256"),
    Outcome:           receipt.Applied, // or receipt.NotApplied, if established
    EvidenceSHA256:    receipt.SHA256(targetEvidenceRecord),
    ObservedAtUnixNano: time.Now().UnixNano(),
})
```

Save the signed receipt with the target's evidence; a lost HTTP response must not discard it. The operator obtains that statement independently, then:

```sh
./proofgate unknowns             # list first page of unresolved operations
./proofgate unknowns --after "$NEXT_AFTER" # set NEXT_AFTER to the returned cursor, not an offset
./proofgate reconcile --receipt target-receipt.json
```

The CLI displays the statement and requires typing `reconcile`. The gateway verifies the signature against the historically pinned public key and checks operation, arguments and policy hashes. It only changes an unknown outcome to `reconciled_applied` or `reconciled_not_applied`. Both are terminal for the original grant. An identical reconciliation is idempotent; a different or forged receipt is rejected. The signed statement is preserved in the ledger and verified again on replay.

The receipt is evidence of a target's signed assertion, not proof that the target was honest, that the timestamp was accurate, or that no other effects occurred. The evidence hash names a target-owned record; retrieve it independently and compare the hash before reconciling. Receipts attest final outcomes, not a provisional observation. Old receipts remain verifiable by design; the signed timestamp is not a trusted clock or an expiry. A compromised target key invalidates trust in its statements. Add its canonical base64 public key to the top-level configuration array `revoked_receipt_public_keys`, update any active tool pin to a replacement key (or remove it), then restart. Startup rejects active policies pinning revoked keys, and the denylist blocks new reconciliation with the old key, including outstanding historical reservations. Previously accepted claims remain historical records: investigate them separately, and retain the denylist across future config changes. The original ledger is not rewritten and a contradictory receipt cannot override a terminal state; record corrections outside the ledger and preserve both statements for investigation. Protect the historical policy/key pin and ledger with an independently retained checkpoint. Do not assert non-application merely because a target cannot find a response.

The Go integration tests send real HTTP calls to an independent signing target, lose the responses, reopen the ledger, and reconcile both applied and not-applied outcomes. They reject the wrong signer, changed arguments, cross-operation use, a modified outcome, and a forged receipt even after its record hash is recomputed. The MCP integration exercises the compiled operator reconciliation command and read-only status.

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

Not tested: arm64 execution (cross-build only), non-Linux platforms, multi-writer ledger access, remote/TLS deployment, compatibility with any particular hosted MCP client, backup-and-restore drills, and publishing a release tag. There is no rate limiting; expiry uses the local clock.

Next: wider protocol adapters and reusable scenario packs, gated on real pass/fail tests.
