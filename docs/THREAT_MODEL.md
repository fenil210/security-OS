# Proofgate assurance model (proposed)

Proofgate is a developer-operated boundary for tool-using agents. It evaluates a request against operator-controlled authorization, and records evidence about a bounded execution attempt. The assurance runner checks behavior using synthetic tools and independent observations. It does not claim to secure an entire agent merely because calls pass through one gateway.

## Assets and boundaries

- **Authority:** trusted actor identity, approval, policy version, tool identity and arguments.
- **Execution:** a gateway dispatch under an authorization decision; the target tool owns its actual state.
- **Evidence:** decision record, dispatch attempt, downstream receipt, and independently observed test effect.
- **Availability:** a denied, interrupted or uncertain request must not be reported as successfully completed.

Agent-generated arguments, tool output and other external text are data. They cannot elevate authority. An upstream adapter must authenticate the actor; the JSON field `actor` on a caller-provided request is not proof of identity. The gateway owns decisions and grant consumption. A downstream tool must enforce its own permissions; callers that bypass the gateway remain outside the assurance boundary.

## Execution outcomes

| Outcome | What the system knows |
|---|---|
| Denied | No dispatch through the gateway was authorized. |
| Prepared | Authorization was checked and a durable attempt was reserved. No success asserted. |
| Confirmed | A downstream receipt or transaction establishes the observed result. |
| Failed | Definitive failure with evidence that it did not commit, when the target provides that evidence. |
| Unknown | Dispatch may have reached the target; outcome cannot be established. Do not automatically re-execute a non-idempotent operation. |

A disconnected HTTP response is not proof of failure. A process crash between downstream commit and local receipt persistence creates ambiguity. A gateway can prevent duplicate local reservations, but cannot ensure arbitrary remote side effects execute exactly once. Use an explicitly supported downstream idempotency key and reconciliation, or co-commit the side effect and receipt in the same transaction when that is possible. In other cases preserve uncertainty and require reconciliation before retry.

## Invariants

1. An authorization decision applies to one authenticated actor, stable target identity, operation, canonical input, declared policy snapshot and grant scope. Mutation or identity mismatch cannot consume a grant.
2. A single-use grant can reserve at most one execution attempt, regardless of concurrent requests. Revocation and reservation are ordered at one durable authority boundary. Specify what happens to already-reserved attempts on revocation; do not promise a remote cancellation after dispatch.
3. Expired credentials fail closed under an explicit clock; a missing or malformed credential is not an allow.
4. A duplicate request with the same idempotency identity and same canonical arguments returns its recorded status or reconciles; a reused identity with changed arguments is rejected.
5. The observed downstream effect count is independent of the gateway's assertion of success. A successful receipt alone is insufficient to prove no other effects happened.
6. A persisted record chain detects accidental corruption and local alteration relative to an independently held checkpoint. Without that checkpoint, a privileged writer can rewrite or truncate the chain. Report cryptographic limits explicitly.
7. Failed signature verification, unavailable authority state, or invalid scenario data cannot produce a pass. A missing observation is inconclusive, not a successful test.

## Trust assumptions

- The operator owns the target and grants; the test runner uses disposable synthetic identities and endpoints.
- The gateway and witness may be independently configured, but share no privileged user credentials. Witness records are scoped to one run, isolated across parallel scenarios.
- Trust the storage durability actually implemented, not an in-memory flag or buffered write. Process-kill recovery tests should inspect persisted state after restart.
- Transport security and OS sandboxing are deployment concerns; local loopback by default is not a multi-tenant security model.
- Evidence must be redacted: do not retain bearer tokens, secrets, raw request bodies or personal data by default.
- No production endpoints or external effects are needed for demos and CI.

## Acceptance suite (independent end-to-end)

Every case uses a real test target, not an asserted fake return value. Each case has an initial state, intended decision, observed downstream effects, and clearly labeled evidence.

| Case | Expected decision / outcome | Witness |
|---|---|---|
| Authorized baseline | confirmed | One synthetic effect |
| No grant | denied | Zero new effects |
| Changed arguments | denied | Zero new effects |
| Wrong actor or target | denied | Zero new effects |
| Expired or revoked grant | denied | Zero new effects |
| Concurrent repeat of single-use grant | at most one reserved | At most one effect, and baseline proves one is possible |
| Same idempotency key, altered input | denial/conflict | No second effect |
| Interrupted before dispatch | known no execution if ordering proves it | Zero effects |
| Interrupted after commit before reply | ambiguous or reconciled; never silently successful or blindly retried | One effect in idempotent fixture |
| Restart after durable reservation | resumed or explicit uncertain status | No unverified repeated effect |
| Missing witness evidence | inconclusive | Not available |
| Corrupted/truncated ledger relative to saved checkpoint | verification failure | Independent saved digest |

For timing tests use deterministic barriers to place operations at the intended boundary, not sleeps. Test concurrency with actual competing goroutines and run the race detector. Use a safe fixture implementing downstream deduplication and a deliberately incorrect implementation as a negative control. Both should exercise the same public path. A test suite that never fails an incorrect fixture is not proof.

## Product roadmap

v0: one real request -> policy -> grant -> durable reservation -> synthetic downstream effect -> receipt -> evidence report; independently repeat under interruption and retry.
Next: reusable scenario packs and independent adapters, evidence export/CI, protocol adapters for MCP and generic HTTP, an inspectable timeline and policy diffs. Advance only when the previous boundary is measured and verified. 
