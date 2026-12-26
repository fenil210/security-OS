#!/usr/bin/env python3
"""Measure local compiled-gateway cost against the same direct HTTP target.

Synthetic loopback effects only. This is a measurement harness, not a service
load test or a latency SLA. Approval issuance is timed separately from
dispatch; each invocation is an independently approved operation.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import platform
import secrets
import statistics
import subprocess
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

from e2e import Witness
from receipt_demo import demo_env, request, start, stop


class BenchmarkTarget(ThreadingHTTPServer):
    # Keep the fixture accept backlog above the maximum client concurrency.
    # A default five-connection backlog can dominate the direct path tail.
    request_queue_size = 128


def measure(fn, items, concurrency):
    def timed(item):
        started = time.perf_counter_ns()
        result = fn(item)
        return (time.perf_counter_ns()-started)/1_000_000, result
    started = time.perf_counter_ns()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        rows = list(pool.map(timed, items))
    elapsed = (time.perf_counter_ns()-started)/1_000_000_000
    values = sorted(ms for ms,_ in rows)
    return {"operations": len(rows), "seconds": round(elapsed,4),
            "ops_per_second": round(len(rows)/elapsed,2),
            "p50_ms": round(statistics.median(values),3),
            "p95_ms": round(values[math.ceil(len(values)*0.95)-1],3),
            "max_ms": round(values[-1],3)}, [result for _,result in rows]


def verify_effects(ids):
    with Witness.lock:
        observed = [e["operation_id"] for e in Witness.effects if e["operation_id"] in ids]
    assert len(observed)==len(ids) and set(observed)==ids, "effect count or identity mismatch"


def main(binary, operations, concurrency, repeats):
    binary = str(Path(binary).resolve())
    Witness.effects.clear()
    target = BenchmarkTarget(("127.0.0.1",0), Witness)
    threading.Thread(target=target.serve_forever,daemon=True).start()
    admin,agent,target_key=(secrets.token_hex(32) for _ in range(3))
    Witness.bearer=target_key
    target_origin=f"http://127.0.0.1:{target.server_port}"
    proc=None
    trials=[]
    try:
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            config=root/"config.json"
            config.write_text(json.dumps({"admin_token_env":"PG_ADMIN","agent_token_envs":{"alice":"PG_AGENT"},
                "tools":{"write":{"url":target_origin+"/effect","actors":["alice"],"max_ttl_seconds":3600,
                    "max_argument_bytes":4096,"auth_token_env":"PG_TARGET","credential_version":"bench-v1"}}}))
            env=demo_env(PG_ADMIN=admin,PG_AGENT=agent,PG_TARGET=target_key)
            proc,origin=start([binary,"serve","--config",str(config),"--ledger",str(root/"events.ndjson"),
                "--listen","127.0.0.1:0"],env,"Proofgate listening on ")
            # Warm both paths with one effect each, excluded from timings.
            warm={"operation_id":"warm-direct","value":1}
            assert request(target_origin,"/effect",target_key,warm)["accepted"]
            warm={"operation_id":"warm-gateway","value":1}
            grant=request(origin,"/v1/grants",admin,{"actor":"alice","tool":"write","args":warm,"ttl_seconds":3600})["grant"]
            assert request(origin,"/v1/invoke",agent,{"tool":"write","grant":grant,"args":warm})["state"]=="acknowledged"
            for trial in range(repeats):
                direct_args=[{"operation_id":f"direct-{trial}-{i}","value":1} for i in range(operations)]
                gated_args=[{"operation_id":f"gateway-{trial}-{i}","value":1} for i in range(operations)]
                def issue(args):
                    return request(origin,"/v1/grants",admin,{"actor":"alice","tool":"write","args":args,"ttl_seconds":3600})["grant"]
                issuance,grants=measure(issue,gated_args,concurrency)
                def direct(args):
                    return request(target_origin,"/effect",target_key,args)
                def gated(pair):
                    args,grant=pair
                    return request(origin,"/v1/invoke",agent,{"tool":"write","grant":grant,"args":args})
                if trial%2==0:
                    baseline,bodies=measure(direct,direct_args,concurrency)
                    gated_metrics,outcomes=measure(gated,list(zip(gated_args,grants)),concurrency)
                else:
                    gated_metrics,outcomes=measure(gated,list(zip(gated_args,grants)),concurrency)
                    baseline,bodies=measure(direct,direct_args,concurrency)
                assert all(b.get("accepted") is True for b in bodies), "direct target failed"
                assert all(r.get("state")=="acknowledged" and not r.get("duplicate") for r in outcomes), "gateway dispatch failed"
                verify_effects({x["operation_id"] for x in direct_args+gated_args})
                trials.append({"trial":trial+1,"order":"direct,gateway" if trial%2==0 else "gateway,direct",
                               "grant_issuance":issuance,"direct_http":baseline,"approved_gateway_http":gated_metrics})
            stop(proc);proc=None
            with Witness.lock:
                effect_count=len(Witness.effects)
            assert effect_count==2*operations*repeats+2
            summary=json.loads(subprocess.run([binary,"inspect","--ledger",str(root/"events.ndjson")],
                                              check=True,capture_output=True,text=True,env=demo_env()).stdout)
            assert summary["grants_by_state"]=={"acknowledged":operations*repeats+1}
            version=subprocess.run([binary,"version"],check=True,capture_output=True,text=True,env=demo_env()).stdout.strip()
            result={"scope":"synthetic loopback target; preissued grants for dispatch measurement; filesystem and Python HTTP client/in-memory target overhead included; per-call latency excludes executor queue wait",
                    "environment":{"platform":platform.system(),"arch":platform.machine(),"logical_cpus":os.cpu_count(),
                                   "python":platform.python_version(),"proofgate":version},
                    "operations_per_trial":operations,"concurrency":concurrency,"repeats":repeats,
                    "trials":trials,"verified_target_effects":effect_count,
                    "verified_gateway_acknowledgments":operations*repeats+1}
            return result
    finally:
        stop(proc)
        target.shutdown();target.server_close()

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary")
    p.add_argument("--operations",type=int,default=100)
    p.add_argument("--concurrency",type=int,default=4)
    p.add_argument("--repeats",type=int,default=3)
    p.add_argument("--output",type=Path)
    args=p.parse_args()
    if not (1<=args.operations<=1000 and 1<=args.concurrency<=32 and 1<=args.repeats<=5):
        p.error("operations 1–1000, concurrency 1–32, repeats 1–5")
    report=json.dumps(main(args.binary,args.operations,args.concurrency,args.repeats),indent=2)+"\n"
    if args.output:
        with args.output.open("x") as f:
            f.write(report)
    print(report,end="")
