# Proofgate threat model and assurance contracts

Proofgate is a developer-operated boundary for tool-using agents. It evaluates a request against operator-controlled authorization, and records evidence about a bounded execution attempt. The assurance runner checks behavior using synthetic tools and independent observations. It does not claim to secure an entire agent merely because calls pass through one gateway.

## Assets and boundaries

- **Authority:** trusted actor identity, approval, policy version, tool identity and arguments.
- **Execution:** a gateway dispatch under an authorization decision; the target tool owns its actual state.
- **Evidence:** decision record, dispatch attempt, downstream receipt, and independently observed test effect.
- **Availability:** a denied, interrupted or uncertain request must not be reported as successfully completed.

Agent-generated arguments, tool output and other external text are data. They cannot elevate authority. An upstream adapter must authenticate the actor; the JSON field `actor` on a caller-provided request is not proof of identity. The gateway owns decisions and grant consumption. A downstream tool must enforce its own permissions; callers that bypass the gateway remain outside the assurance boundary. A dedicated process-held target bearer can restrict access to the gateway. The agent and operator credentials are not forwarded downstream. The operator must isolate the gateway process and credential from the agent. A literal downstream bearer echoed in a response is withheld; this is defense in depth, not general data-loss prevention or protection from a malicious target transforming secrets.

## Execution outcomes

| Outcome | What the system knows |
|---|---|
| Denied | No dispatch through the gateway was authorized. The failed invocation is audited if the caller is authenticated. |
| Reserved | Authorization was checked and a durable attempt was reserved. No success asserted. |
| Acknowledged | A complete 2xx HTTP response was received. The gateway records its digest unless a literal configured downstream credential was found in the body, in which case it records withholding without body or digest. The response alone does not prove the effect. |
| Reconciled applied / not applied | A verified statement from the historically pinned target key asserts the outcome for this operation. The target’s honesty remains a trust assumption. |
| Unknown | Dispatch may have reached the target; outcome cannot be established. Do not automatically re-execute a non-idempotent operation. |

A disconnected HTTP response is not proof of failure. A process crash between downstream commit and local receipt persistence creates ambiguity. A gateway can prevent duplicate local reservations, but cannot ensure arbitrary remote side effects execute exactly once. Use an explicitly supported downstream idempotency key and reconciliation, or co-commit the side effect and receipt in the same transaction when that is possible. In other cases preserve uncertainty and require reconciliation before retry.

## Invariants

1. An authorization decision applies to one authenticated actor, stable target identity, operation, exact whitespace-normalized JSON representation, declared policy snapshot and grant scope. Mutation or identity mismatch cannot consume a grant.
2. A single-use grant can reserve at most one execution attempt, regardless of concurrent requests. Revocation and reservation are ordered at one durable authority boundary. Specify what happens to already-reserved attempts on revocation; do not promise a remote cancellation after dispatch.
3. Expired unused grants fail closed under an explicit clock; a missing or malformed credential is not an allow. A consumed grant may return its existing state after expiry, but cannot dispatch again.
4. A duplicate invocation using the same grant and bound arguments returns the recorded status without repeating dispatch. A changed binding is rejected. A verified target statement may reconcile an unknown outcome without any further dispatch.
5. The observed downstream effect count is independent of the gateway's assertion of success. A successful receipt alone is insufficient to prove no other effects happened.
6. The record chain detects internal inconsistency. Replay also rejects noncanonical record encodings and impossible state/evidence combinations, including an acknowledgment without a 2xx response digest or an unknown operation with a definitive response digest. An independently retained byte-prefix checkpoint detects changes to its anchored prefix, including rewrites or truncation. Without that checkpoint, a privileged writer can rewrite or truncate the chain. Report cryptographic limits explicitly.
7. Unavailable authority state or invalid scenario data cannot produce a pass. Target signatures must be verified against the historically pinned public key before accepting reconciliation. A signature proves authorship, not the target’s honesty. A missing observation is inconclusive, not a successful test.

## Trust assumptions

- The operator owns the target and grants; the test runner uses disposable synthetic identities and endpoints.
- The gateway and witness may be independently configured, but share no privileged user credentials. Witness records are scoped to one run, isolated across parallel scenarios.
- Trust the storage durability actually implemented, not an in-memory flag or buffered write. Process-kill recovery tests should inspect persisted state after restart.
- Transport security and OS sandboxing are deployment concerns; local loopback is not a multi-tenant security model. The opt-in operator console rejects non-loopback Host and foreign browser origins, uses no persistent browser credentials, and still requires the same administrator bearer and exact digest checks. It does not provide TLS, browser isolation, or protection against a process that can access the operator token.
- Evidence must not retain bearer tokens, raw arguments or raw responses in plaintext. Optional pending approvals use AES-GCM with a separate operator-held key and authenticated grant binding; ciphertext remains in the append-only ledger. Metadata and hashes may reveal guesses, and the key must not be accessible to the agent.
- No production endpoints or external effects are needed for demos and CI.

## Acceptance suite (independent end-to-end)

This table defines desired acceptance conditions, not a claim that every case has passed. The current executable test covers direct target authentication, credential isolation, actor/argument mismatch, concurrent reservation, interruption after commit before reply, restart, no duplicate observed effect, and checkpoint verification. Go tests cover policy constraints, expiration, revocation, HTTP response loss, and corrupt ledger rejection. Other cases are future work.

| Case | Expected decision / outcome | Witness |
|---|---|---|
| Authorized baseline | acknowledged | One synthetic effect |
| No grant | denied | Zero new effects |
| Changed arguments | denied | Zero new effects |
| Wrong actor or target | denied | Zero new effects |
| Expired or revoked grant | denied | Zero new effects |
| Concurrent repeat of single-use grant | at most one reserved | At most one effect, and baseline proves one is possible |
| Same grant, altered input | denial/conflict | No second effect |
| Interrupted before dispatch | known no execution if ordering proves it | Zero effects |
| Interrupted after commit before reply | ambiguous or reconciled; never silently successful or blindly retried | One effect in independent non-idempotent fixture |
| Restart after durable reservation | explicit uncertain status | No unverified repeated effect |
| Missing witness evidence | inconclusive | Not available |
| Corrupted/truncated ledger relative to saved checkpoint | verification failure | Independent saved digest |

For timing tests use deterministic barriers to place operations at the intended boundary, not sleeps. Test concurrency with actual competing goroutines and run the race detector. Use a safe fixture implementing downstream deduplication and a deliberately incorrect implementation as a negative control. Both should exercise the same public path. A test suite that never fails an incorrect fixture is not proof.

## Product roadmap

Current implementation: actor-scoped MCP discovery, local operator console, agent-originated pending request with encrypted arguments and explicit operator review, or operator-defined tool policy -> opaque grant -> durable reservation -> HTTP dispatch -> acknowledged or unknown -> ledger inspection. The compiled executable test independently observes synthetic effects during concurrent repeats and after a SIGKILL between downstream commit and reply. Optional Ed25519 target receipts reconcile unknown outcomes under explicit operator review; historical signer revocation blocks new reconciliation. The admin-only live unknown-outcomes view contains historical digests and status, not raw arguments or credentials, and does not dispatch. Offline HTML/JSON inspection validates chain, state and encoding. No generic exactly-once guarantee.
Next: reusable scenario packs, policy diffs and wider adapters. Advance only when the previous boundary is measured and verified. 
