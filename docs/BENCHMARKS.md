# Local gateway measurement

Run the same compiled executable and one authenticated synthetic HTTP target:

```sh
make build
python3 scripts/benchmark.py ./proofgate --operations 100 --concurrency 4 --repeats 3 --output benchmark.json
```

The harness warms each path, preissues one exact grant per gateway invocation, then compares the direct target with the approved gateway path. Trial order alternates to reduce ordering bias. Grant issuance is measured separately; it does not include human review. Each trial verifies the exact set and count of target effects, and the final ledger inspection verifies all gateway acknowledgments. It reports per-call median, nearest-rank p95 and maximum latency, plus wall-clock throughput. Per-call samples exclude queue wait in the client executor; throughput includes it.

The fixture is an in-memory non-idempotent loopback target with a 128-connection accept backlog, above the maximum test concurrency. This avoids the default small Python server backlog dominating the direct HTTP tail at higher concurrency. The gateway's durable ledger, local filesystem, Python HTTP client and target processing time all contribute to the observations. Results vary with storage, OS, CPU scheduling, warmup, HTTP transport and concurrency. These are not network latency, a production workload, a performance SLA or a comparison against another product. In CI the small benchmark is a correctness smoke test only; it enforces effect counts, not latency thresholds.

Use the output's embedded source revision, platform, CPU count, trial settings and individual samples when reporting a measurement. Avoid quoting a single fastest trial or claiming a universal overhead.

## Recorded local run, December 26, 2026

Source revision [37a991a](https://github.com/fenil210/security-OS/commit/37a991a16db141d43fdff01b58c96b8f2501bfc7), clean tree, Linux x86_64 cloud executor, 9 reported logical CPUs, Python 3.12.16. Each row summarizes three trials of 100 distinct operations per path. Each cell is the median of the corresponding per-trial statistic, not a pooled percentile.

| Concurrent clients | Direct p50 / p95 (ms) | Approved gateway p50 / p95 (ms) | Direct / gateway median ops/s |
| --- | --- | --- | --- |
| 1 | 1.204 / 4.533 | 3.323 / 7.645 | 517.38 / 258.29 |
| 4 | 4.579 / 6.999 | 5.155 / 9.709 | 819.48 / 688.94 |
| 12 | 13.934 / 17.255 | 17.332 / 23.368 | 799.17 / 651.44 |

Grant issuance median trial p50/p95 was 0.771/3.434 ms (one client), 2.276/4.408 ms (four), and 8.247/14.755 ms (twelve). All runs verified 602 target effects and 301 gateway acknowledgments per concurrency setting, including warmups. The exact inputs and unpooled results are [one client](benchmarks/2026-12-26/c1.json), [four clients](benchmarks/2026-12-26/c4.json), and [twelve clients](benchmarks/2026-12-26/c12.json).

This is one local run. No external service, real model calls, TLS, long-running tools, or human review latency is included. The gateway performs durable reservations and records results; the direct in-memory target does not. The measurements describe this configuration, not a general performance ceiling.
