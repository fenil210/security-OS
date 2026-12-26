#!/usr/bin/env python3
"""Negative control for the one-effect assurance check.

The e2e harness asserts that a retry storm produces exactly one downstream
effect. That assertion is only evidence if it can fail. This script runs the
identical client sequence and assertion twice:

1. Positive control: against the real compiled proofgate binary. Twelve
   concurrent invokes of one grant must produce exactly one target effect.
2. Negative control: against a deliberately broken gateway fixture defined
   only in this file. It accepts grants and forwards every invoke to the
   target with no reservation or deduplication, like a gateway whose
   one-effect logic was deleted. The same assertion must fail, and it must
   fail because the observed effect count is wrong.

There is no production unsafe flag: the broken fixture exists only here, on
loopback, with throwaway credentials and a synthetic target. If the negative
control ever passes, this script exits non-zero, because the assurance check
has stopped detecting duplicate effects.
"""
import argparse
import concurrent.futures
import http.server
import json
import os
from pathlib import Path
import secrets
import tempfile
import threading
import urllib.error
import urllib.request


from e2e import Witness as Target
from receipt_demo import start, stop


class BrokenGateway(http.server.BaseHTTPRequestHandler):
    """Deliberately broken fixture: forwards every invoke, deduplicates none.

    It mimics only the two endpoints the retry storm uses. It is not a mode
    of the real binary and cannot be enabled in production.
    """

    target_url = ""
    target_bearer = ""
    admin = ""
    alice = ""

    def log_message(self, *_):
        pass

    def _reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        token = self.headers.get("Authorization", "")
        if self.path == "/v1/grants" and token == "Bearer " + self.admin:
            self._reply(200, {"grant": "broken-fixture-grant"})
            return
        if self.path == "/v1/invoke" and token == "Bearer " + self.alice:
            req = urllib.request.Request(
                self.target_url,
                data=json.dumps(data["args"]).encode(),
                headers={"Authorization": "Bearer " + self.target_bearer,
                         "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as r:
                r.read()
            self._reply(200, {"state": "acknowledged"})
            return
        self._reply(401, {"error": "unauthorized"})


def post(url, path, token, data):
    req = urllib.request.Request(url + path, data=json.dumps(data).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, None


def retry_storm(url, admin, alice, operation_id):
    """The assurance sequence, identical for the real and broken gateways."""
    args = {"operation_id": operation_id, "value": 1}
    status, body = post(url, "/v1/grants", admin,
                        {"actor": "alice", "tool": "write", "ttl_seconds": 3600, "args": args})
    assert status == 200, status
    payload = {"tool": "write", "grant": body["grant"], "args": args}
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as executor:
        results = list(executor.map(lambda _: post(url, "/v1/invoke", alice, payload), range(12)))
    assert all(code == 200 for code, _ in results), results
    with Target.lock:
        observed = [e for e in Target.effects if e["operation_id"] == operation_id]
    assert len(observed) == 1, (
        f"expected exactly 1 effect for {operation_id}, observed {len(observed)}")
    return len(observed)


def main(binary):
    binary = str(Path(binary).resolve())
    target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    admin, alice, bob, request_key, target_key = (secrets.token_hex(32) for _ in range(5))
    Target.bearer = target_key
    Target.effects.clear()
    target_url = f"http://127.0.0.1:{target.server_port}/effect"
    env = dict(os.environ, PG_ADMIN=admin, PG_ALICE=alice, PG_BOB=bob,
               PG_REQUEST_KEY=request_key, PG_TARGET=target_key)
    process = None
    broken = None
    try:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            config = root / "config.json"
            config.write_text(json.dumps({
                "admin_token_env": "PG_ADMIN",
                "request_key_env": "PG_REQUEST_KEY",
                "agent_token_envs": {"alice": "PG_ALICE", "bob": "PG_BOB"},
                "tools": {"write": {"url": target_url, "actors": ["alice", "bob"],
                                    "max_ttl_seconds": 3600, "max_argument_bytes": 4096,
                                    "auth_token_env": "PG_TARGET",
                                    "credential_version": "test-v1"}},
            }))
            process, url = start([binary, "serve", "--config", str(config),
                 "--ledger", str(root / "events.ndjson"), "--listen", "127.0.0.1:0"],
                 env, "Proofgate listening on ")

            # Positive control: the real binary holds the one-effect line.
            count = retry_storm(url, admin, alice, "positive-control")
            print(f"positive control: real gateway, 12 concurrent invokes, {count} effect")

            # Negative control: the broken fixture must be caught by the
            # same assertion, for the stated reason.
            BrokenGateway.target_url = target_url
            BrokenGateway.target_bearer = target_key
            BrokenGateway.admin = admin
            BrokenGateway.alice = alice
            broken = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BrokenGateway)
            threading.Thread(target=broken.serve_forever, daemon=True).start()
            broken_url = f"http://127.0.0.1:{broken.server_port}"
            try:
                retry_storm(broken_url, admin, alice, "negative-control")
            except AssertionError as e:
                message = str(e)
                assert "expected exactly 1 effect for negative-control, observed " in message, message
                observed = int(message.rsplit("observed ", 1)[1])
                assert observed == 12, message
                print(f"negative control: broken fixture caught, {message}")
            else:
                raise SystemExit(
                    "FAIL: negative control passed; the one-effect check no longer "
                    "detects duplicate effects")
            print("PASS: one-effect assurance check passes on the real gateway and "
                  "fails on a deliberately broken forwarding fixture")
    finally:
        if broken is not None:
            broken.shutdown()
            broken.server_close()
        stop(process)
        target.shutdown()
        target.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    main(parser.parse_args().binary)
