#!/usr/bin/env python3
"""Exercise the compiled gateway against an independent local HTTP target.

No external services, credentials, or real side effects. The crash is placed
after the target commits but before it returns a response, without sleeps.
"""
import concurrent.futures
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import selectors
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request


class Witness(http.server.BaseHTTPRequestHandler):
    effects = []
    lock = threading.Lock()
    committed = threading.Event()
    release = threading.Event()
    bearer = ""

    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.headers.get("Authorization") != "Bearer " + self.bearer:
            self.send_response(401)
            self.end_headers()
            return
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with self.lock:
            self.effects.append(data)
        if data["operation_id"] == "crash":
            self.committed.set()
            if not self.release.wait(20):
                return
        try:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"accepted":true}')
        except (BrokenPipeError, ConnectionResetError):
            pass


def main(binary):
    binary = str(Path(binary).resolve())
    target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Witness)
    thread = threading.Thread(target=target.serve_forever, daemon=True)
    thread.start()
    admin, alice, bob, request_key, target_key = (secrets.token_hex(32) for _ in range(5))
    Witness.bearer = target_key
    env = dict(os.environ, PG_ADMIN=admin, PG_ALICE=alice, PG_BOB=bob, PG_REQUEST_KEY=request_key, PG_TARGET=target_key, PROOFGATE_ADMIN_TOKEN=admin)
    process = None
    try:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            ledger = root / "events.ndjson"
            config = root / "config.json"
            config.write_text(json.dumps({
                "admin_token_env": "PG_ADMIN",
                "request_key_env": "PG_REQUEST_KEY",
                "agent_token_envs": {"alice": "PG_ALICE", "bob": "PG_BOB"},
                "tools": {"write": {"url": f"http://127.0.0.1:{target.server_port}/effect", "actors": ["alice","bob"], "max_ttl_seconds": 3600, "max_argument_bytes": 4096, "auth_token_env":"PG_TARGET","credential_version":"test-v1"}}
            }))
            url = ""

            def start():
                nonlocal url
                p = subprocess.Popen(
                    [binary, "serve", "--config", str(config), "--ledger", str(ledger),
                     "--listen", "127.0.0.1:0"],
                    env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
                # The process announces that the listener is bound.
                with selectors.DefaultSelector() as sel:
                    sel.register(p.stderr, selectors.EVENT_READ)
                    line = p.stderr.readline() if sel.select(10) else ""
                if not line.startswith("Proofgate listening on "):
                    p.kill()
                    p.wait()
                    raise RuntimeError(f"startup failed: {line}")
                url = "http://" + line.split()[-1]
                return p

            def post(path, token, data):
                req = urllib.request.Request(url + path, data=json.dumps(data).encode(),
                    headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
                try:
                    with urllib.request.urlopen(req, timeout=20) as r:
                        return r.status, json.load(r)
                except urllib.error.HTTPError as e:
                    return e.code, None

            def issue(op):
                status, body = post("/v1/grants", admin, {
                    "actor": "alice", "tool": "write", "ttl_seconds": 3600, "args": op})
                assert status == 200, status
                return {"tool": "write", "grant": body["grant"], "args": op}

            def cmd(*args):
                return subprocess.run([binary, *args], check=True, capture_output=True, text=True).stdout

            # The effect endpoint cannot be reached using either no credential
            # or the authenticated agent's gateway credential.
            for token in ("", alice, admin):
                req = urllib.request.Request(f"http://127.0.0.1:{target.server_port}/effect",
                    data=b'{"operation_id":"bypass","value":1}',
                    headers={"Authorization":"Bearer "+token})
                try:
                    urllib.request.urlopen(req, timeout=3).close()
                except urllib.error.HTTPError as e:
                    assert e.code == 401
                else:
                    raise AssertionError("target accepted an unauthorized caller")
            process = start()
            payload = issue({"operation_id": "baseline", "value": 1})
            assert post("/v1/invoke", bob, payload)[0] == 403
            assert post("/v1/invoke", alice, dict(payload, args={"operation_id":"baseline", "value":2}))[0] == 403
            with Witness.lock:
                assert len(Witness.effects) == 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as executor:
                results = list(executor.map(lambda _: post("/v1/invoke", alice, payload), range(12)))
            assert all(code == 200 and result["state"] in ("reserved", "acknowledged")
                       for code, result in results)
            with Witness.lock:
                assert Witness.effects == [{"operation_id":"baseline", "value":1}]
            proposal = {"tool":"write","request_key":"e2e-review-01","ttl_seconds":3600,
                        "args":{"operation_id":"private-pending-marker","value":1}}
            status, pending = post("/v1/requests", alice, proposal)
            assert status == 200 and pending["state"] == "pending"
            proposal_id = pending["request_id"]
            assert post("/v1/requests", alice, proposal) == (200,pending)
            requested = {"tool":"write","grant":proposal_id,"args":proposal["args"]}
            assert post("/v1/invoke",alice,requested)[1]["state"] == "pending"
            assert b"private-pending-marker" not in ledger.read_bytes()
            process.terminate()
            assert process.wait(timeout=25) == 0
            process = None
            anchor_path = root / "anchor.json"
            anchor_path.write_text(cmd("anchor", "--ledger", str(ledger)))

            process = start()
            # Pending encrypted arguments survive a real restart. The actual
            # operator CLI shows the reviewed request and requires confirmation.
            inbox = subprocess.run([binary,"requests","--gateway",url],env=env,check=True,capture_output=True,text=True)
            views = json.loads(inbox.stdout)
            assert len(views)==1 and views[0]["request_id"]==proposal_id
            assert json.loads(views[0]["args_json"])==proposal["args"]
            approval = [binary,"approve","--gateway",url,"--request-id",proposal_id]
            cancelled = subprocess.run(approval,env=env,input="cancel\n",capture_output=True,text=True)
            assert cancelled.returncode!=0
            assert post("/v1/status",alice,{"grant":proposal_id})[1]["state"]=="pending"
            approved = subprocess.run(approval,env=env,input="approve\n",check=True,capture_output=True,text=True)
            assert json.loads(approved.stdout)["state"]=="available"
            assert post("/v1/invoke",alice,requested)[1]["state"]=="acknowledged"
            payload = issue({"operation_id": "crash", "value": 1})
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                pending = executor.submit(post, "/v1/invoke", alice, payload)
                assert Witness.committed.wait(10), "target did not commit"
                process.kill()
                process.wait(timeout=10)
                process = None
                Witness.release.set()
                try:
                    pending.result(timeout=10)
                except (OSError, urllib.error.URLError, http.client.RemoteDisconnected):
                    pass
                else:
                    raise AssertionError("killed gateway returned a reply")
            process = start()
            status, result = post("/v1/invoke", alice, payload)
            assert status == 200 and result["state"] == "unknown" and result["duplicate"]
            with Witness.lock:
                assert Witness.effects == [
                    {"operation_id":"baseline", "value":1},
                    {"operation_id":"private-pending-marker", "value":1},
                    {"operation_id":"crash", "value":1}]
            process.terminate()
            assert process.wait(timeout=25) == 0
            process = None
            report = json.loads(cmd("inspect", "--ledger", str(ledger)))
            assert report["grants_by_state"] == {"acknowledged":2,"unknown":1}, report
            assert report["denials_by_reason"] == {"binding_mismatch":2}, report
            assert json.loads(cmd("verify-anchor", "--ledger", str(ledger), "--anchor", str(anchor_path)))["anchored_prefix"] == "verified"
            data = ledger.read_bytes()
            assert all(secret.encode() not in data for secret in (admin,alice,bob,request_key,target_key,payload["grant"],"private-pending-marker"))
            corrupt = root / "truncated.ndjson"
            corrupt.write_bytes(data[:10])
            rejected = subprocess.run([binary,"verify-anchor","--ledger",str(corrupt),"--anchor",str(anchor_path)],
                                      capture_output=True)
            assert rejected.returncode != 0
            print("PASS: direct target authentication and credential isolation; actor and argument binding; concurrent retry; encrypted proposal survives restart and operator confirms exact request; actual process kill after independent target commit; restart preserves unknown; no repeat effect; prefix checkpoint and truncation rejection")
            print(json.dumps(report, indent=2))
    finally:
        Witness.release.set()
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        target.shutdown()
        target.server_close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 scripts/e2e.py ./proofgate")
    main(sys.argv[1])
