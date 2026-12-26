#!/usr/bin/env python3
"""Exercise the real local operator console in Chromium against a compiled
gateway and independent synthetic HTTP target. No external network or effects.
Requires Playwright and a Chromium browser (Chrome channel or bundled shell).
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from playwright.sync_api import sync_playwright, expect
from receipt_demo import request, start, stop


class Target(BaseHTTPRequestHandler):
    effects = []
    token = ""

    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.headers.get("Authorization") != "Bearer " + self.token:
            self.send_response(401)
            self.end_headers()
            return
        args = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.effects.append(args)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"accepted":true}')


def run(binary, screenshot=None):
    binary = str(Path(binary).resolve())
    admin, agent, target_token, request_key = (secrets.token_hex(32) for _ in range(4))
    Target.token = target_token
    Target.effects.clear()
    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    process = None
    try:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            config = root / "config.json"
            config.write_text(json.dumps({
                "admin_token_env":"PG_ADMIN", "request_key_env":"PG_REQUEST_KEY",
                "agent_token_envs":{"alice":"PG_AGENT"},
                "tools":{"write":{"url":f"http://127.0.0.1:{target.server_port}/effect",
                    "actors":["alice"],"max_ttl_seconds":600,"max_argument_bytes":4096,
                    "auth_token_env":"PG_TARGET","credential_version":"browser-demo-v1"}}
            }))
            env = dict(os.environ, PG_ADMIN=admin, PG_AGENT=agent,
                       PG_TARGET=target_token, PG_REQUEST_KEY=request_key)
            process, origin = start([binary, "serve", "--config", str(config),
                "--ledger", str(root/"ledger.ndjson"), "--listen", "127.0.0.1:0", "--operator-ui"],
                env, "Proofgate listening on ")
            # HTML-like content is deliberately synthetic; rendering it as text
            # must not create DOM elements or run JavaScript.
            args = {"value":"<img src=x onerror=alert(1)>"}
            first = request(origin, "/v1/requests", agent, {
                "tool":"write", "request_key":"browser-first", "args":args, "ttl_seconds":600})
            second = request(origin, "/v1/requests", agent, {
                "tool":"write", "request_key":"browser-second", "args":{"value":"reject me"}, "ttl_seconds":600})
            with sync_playwright() as p:
                options = {"headless":True}
                if chrome := shutil.which("google-chrome"):
                    options["executable_path"] = chrome
                browser = p.chromium.launch(**options)
                try:
                    page = browser.new_page(viewport={"width":1280,"height":900})
                    errors=[]
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.on("dialog", lambda dialog: (errors.append("unexpected browser dialog"),dialog.dismiss()))
                    page.goto(origin+"/operator")
                    expect(page.get_by_role("heading", name="Review agent requests.")).to_be_visible()
                    page.get_by_label("Operator token").fill("wrong" * 8)
                    page.get_by_role("button", name="Unlock inbox").click()
                    expect(page.get_by_role("status")).to_contain_text("not accepted")
                    page.get_by_label("Operator token").fill(admin)
                    page.get_by_role("button", name="Unlock inbox").click()
                    expect(page.get_by_role("heading", name="Approval inbox")).to_be_visible()
                    expect(page.locator("#count")).to_have_text("2")
                    assert page.locator("#queue .request-key").all_text_contents()==[
                        "#"+r["request_id"][:8] for r in request(origin,"/v1/requests",admin)]
                    # Queue sort is stable by deterministic ID. Select the exact
                    # request by the API's corresponding sorted list position.
                    entries=request(origin,"/v1/requests",admin)
                    index=next(i for i,r in enumerate(entries) if r["request_id"]==first["request_id"])
                    page.locator("#queue button").nth(index).click()
                    expect(page.locator("#arguments")).to_have_text(json.dumps(args,separators=(",",":")))
                    assert page.locator("#arguments img").count()==0
                    if screenshot:
                        screenshot.parent.mkdir(parents=True,exist_ok=True)
                        page.screenshot(path=str(screenshot), full_page=True)
                        page.set_viewport_size({"width":390,"height":844})
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                        page.screenshot(path=str(screenshot.with_name(screenshot.stem+"-mobile.png")),full_page=True)
                        page.set_viewport_size({"width":1280,"height":900})
                    page.get_by_role("button", name="Approve exact request").click()
                    expect(page.get_by_role("dialog")).to_be_visible()
                    expect(page.get_by_role("button", name="Confirm decision")).to_be_disabled()
                    page.get_by_role("button",name="Cancel",exact=True).click()
                    expect(page.get_by_role("dialog")).not_to_be_visible()
                    assert request(origin,"/v1/status",agent,{"grant":first["request_id"]})["state"]=="pending"
                    page.get_by_role("button",name="Approve exact request").click()
                    page.get_by_label('Type "approve" to confirm').fill("approve")
                    page.get_by_role("button", name="Confirm decision").click()
                    expect(page.get_by_role("status")).to_contain_text("Approved")
                    expect(page.locator("#count")).to_have_text("1")
                    assert request(origin,"/v1/status",agent,{"grant":first["request_id"]})["state"]=="available"
                    assert Target.effects==[]
                    result=request(origin,"/v1/invoke",agent,{"tool":"write","grant":first["request_id"],"args":args})
                    assert result["state"]=="acknowledged" and Target.effects==[args]
                    expect(page.locator("#arguments")).to_contain_text("reject me")
                    page.get_by_role("button",name="Reject",exact=True).click()
                    page.get_by_label('Type "reject" to confirm').fill("reject")
                    page.get_by_role("button",name="Confirm decision").click()
                    expect(page.get_by_role("status")).to_contain_text("Request rejected")
                    expect(page.locator("#count")).to_have_text("0")
                    assert request(origin,"/v1/status",agent,{"grant":second["request_id"]})["state"]=="rejected"
                    assert Target.effects==[args]
                    page.get_by_role("button",name="Lock",exact=True).click()
                    expect(page.get_by_label("Operator token")).to_be_visible()
                    assert page.locator("#arguments").text_content()==""
                    assert page.evaluate("localStorage.length + sessionStorage.length")==0
                    page.reload()
                    expect(page.get_by_label("Operator token")).to_be_visible()
                    page.set_viewport_size({"width":390,"height":844})
                    page.get_by_label("Operator token").fill(admin)
                    page.get_by_role("button",name="Unlock inbox").click()
                    expect(page.get_by_role("heading",name="Approval inbox")).to_be_visible()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    assert not errors, errors
                finally:
                    browser.close()
            print("PASS: real Chromium operator console; token unlock, exact escaped review, typed decisions, one target effect, rejection, lock/reload and mobile layout")
    finally:
        stop(process)
        target.shutdown()
        target.server_close()


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--screenshot",type=Path)
    args=parser.parse_args()
    run(args.binary,args.screenshot)
