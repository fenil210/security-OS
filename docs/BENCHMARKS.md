# Local gateway measurement

Run the same compiled executable and one authenticated synthetic HTTP target:

```sh
make build
python3 scripts/benchmark.py ./proofgate --operations 100 --concurrency 4 --repeats 3 --output benchmark.json
```

The harness warms each path, preissues one exact grant per gateway invocation, then compares the direct target with the approved gateway path. Trial order alternates to reduce ordering bias. Grant issuance is measured separately; it does not include human review. Each trial verifies the exact set and count of target effects, and the final ledger inspection verifies all gateway acknowledgments. It reports per-call median, nearest-rank p95 and maximum latency, plus wall-clock throughput. Per-call samples exclude queue wait in the client executor; throughput includes it.

The fixture is an in-memory non-idempotent loopback target. The gateway's durable ledger, local filesystem, Python HTTP client and target processing time all contribute to the observations. Results vary with storage, OS, CPU scheduling, warmup, HTTP transport and concurrency. These are not network latency, a production workload, a performance SLA or a comparison against another product. In CI the small benchmark is a correctness smoke test only; it enforces effect counts, not latency thresholds.

Use the output's embedded source revision, platform, CPU count, trial settings and individual samples when reporting a measurement. Avoid quoting a single fastest trial or claiming a universal overhead.
