# Proofgate

**An approval boundary for AI agents that call HTTP tools.**

A target can commit a change and lose its response before the agent sees it. Retrying that call may repeat the change. Proofgate binds approval to exact arguments, records the reservation before dispatch, and preserves an unknown outcome when it cannot establish what happened.

## Try the guided demo

Use Go 1.27.5 (the CI-tested toolchain) and Python 3. Tested native runtimes are Linux amd64, Linux arm64, and macOS arm64. No cloud account, model API key, or external target is needed. The demo uses two real Go processes, disposable local credentials, and a synthetic counter.

```sh
git clone https://github.com/fenil210/security-OS.git
cd security-OS
make build
python3 scripts/receipt_demo.py ./proofgate ./receipt-target --guided --report-dir guided-demo
```

1. Open the loopback console URL printed in the terminal. Enter the temporary operator token. Review and approve the exact increment of 7.
2. Return to the terminal and press Enter. The target commits the increment, drops its HTTP response, and restarts. Proofgate reports `unknown`.
3. The demo prints the receipt and exact evidence record paths, and verifies their SHA-256 binding. Open **Unknown outcomes**, load the receipt and type `reconcile`.
4. Press Enter again. Open `guided-demo/inspection.html`. The target has one effect record, and the gateway has a `reconciled_applied` outcome. The exact target evidence record and signed receipt are also saved, so you can verify the digest again after the services stop.

![Proofgate operator reviewing an exact increment request in the guided demo](docs/images/approval-console.png)

*Actual Chromium screenshot from [the guided CI run](https://github.com/fenil210/security-OS/actions/runs/51873852509), using synthetic data.*

The demo starts each child with only ordinary process settings and its own temporary credentials. It stops both services and removes the temporary credentials when it ends. Exit early with Ctrl-C. It never calls an external service. Use a new report directory on each run.

## What Proofgate enforces

| Decision | Mechanism |
| --- | --- |
| Who can ask | Authenticated actor-specific tool catalog; separate operator and downstream credentials |
| What can run | Expiring approval bound to the actor, exact JSON arguments and policy digest |
| How often | One durable reservation per grant; concurrent or repeated calls cannot reserve it again |
| What the gateway observed | Complete HTTP response, unknown outcome, or a verified target-signed reconciliation |
| What remains | Hash-linked ledger, independent prefix checkpoint and offline HTML/JSON evidence report |

The local MCP stdio adapter exposes discovery, approval requests, approved invocation and read-only status. Operators use the separate CLI or opt-in browser console. Operator, agent bearer and downstream credentials are not part of model tool arguments. Only the particular grant ID is supplied for invocation. A literal downstream credential echoed by the target is withheld from the agent; that check is not general-purpose secret detection.

```mermaid
flowchart LR
  A[Agent / MCP client] -->|Propose exact JSON| G[Proofgate]
  O[Operator / local console] -->|Review and approve| G
  G -->|Sync one reservation| L[(Local ledger)]
  G -->|Approved HTTP call / target credential| T[Independent HTTP target]
  T -->|Response or lost reply| G
  O -->|Independently obtained signed receipt| G
  L --> E[Offline evidence report]
```

A cooperating target can sign an outcome bound to its random operation ID and the original policy and arguments. The gateway checks the signature and historical key, including signer revocation. Reconciliation never dispatches a tool again.

## Run the assurance checks

```sh
make check
```

The checks run actual binaries, an official MCP SDK client, authenticated synthetic HTTP targets and process interruption after the target commits. The executable negative control uses the same 12-invoke sequence against both the real gateway and a deliberately broken loopback fixture. It must observe **1 effect on Proofgate and 12 on the broken fixture**, and fail the one-effect assertion for the broken fixture. CI also drives the actual operator console in Chromium, including approval, rejection and receipt reconciliation.

For unattended evidence reports:

```sh
python3 scripts/e2e.py ./proofgate --report-dir crash-demo
python3 scripts/receipt_demo.py ./proofgate ./receipt-target --report-dir receipt-demo
```

The offline report validates the ledger chain, encoding and state transitions. Keep the independent checkpoint separately: a hash chain by itself cannot detect a privileged writer replacing the entire ledger.

## Use Proofgate with your own tools

- [Operator configuration, local MCP setup, approval and reconciliation](docs/OPERATIONS.md)
- [Threat model and acceptance conditions](docs/THREAT_MODEL.md)
- [Public receipt signing package](receipt/receipt.go)
- [Reproducible benchmark and recorded measurements](docs/BENCHMARKS.md)

Build release candidates for Linux amd64, Linux arm64 and macOS arm64 with `make release` and `make verify-release`. CI runs the full core suite on all three native platforms; the browser suite runs on Linux amd64. These commands do not publish a release tag. The binary's `version` includes the embedded source revision when available.

## Boundaries

Proofgate is a local single-writer service, not a remote multi-tenant platform. It is not a generic MCP proxy or proof of exactly-once execution by a remote system. The target must enforce its own permissions and be unreachable around the gateway if those permissions depend on Proofgate. Use OS separation so an agent cannot read the operator or downstream credentials.

The local release does not provide a sandbox, TLS listener, identity provider, distributed database, rate limiting, or protection from a malicious target that deliberately transforms a secret. Expiry uses the local clock. A signed receipt authenticates a target's claim, not the truth of its claim. Backup and restore drills and specific hosted MCP-client compatibility remain unverified.

MIT license. The source and review contributions from Dex and Iris are recorded in the project's pull requests.
