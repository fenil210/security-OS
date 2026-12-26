#!/usr/bin/env python3
"""Real process demo: a target commits a counter increment, drops the reply,
restarts, and independently supplies signed evidence to the operator.
No external network or real effect. Build both binaries before running.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import selectors
import subprocess
import tempfile
import urllib.error
import urllib.request


def request(origin, path, token, body=None):
    data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
    req = urllib.request.Request(origin + path, data=data,
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)


def start(args, env, prefix):
    p = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(p.stderr, selectors.EVENT_READ)
            line = p.stderr.readline() if sel.select(10) else ""
        if not line.startswith(prefix):
            raise RuntimeError("demo process failed to start")
        return p, "http://" + line.split()[-1]
    except BaseException:
        p.kill()
        p.wait()
        raise


def stop(p):
    if p is not None and p.poll() is None:
        p.kill()
        p.wait(timeout=10)
    if p is not None:
        p.stderr.close()


def reconcile_browser(origin, admin, agent, token, receipt_path, signed, screenshot):
    from playwright.sync_api import sync_playwright, expect
    with sync_playwright() as p:
        opts={"headless":True}
        if chrome:=shutil.which("google-chrome"):
            opts["executable_path"]=chrome
        browser=p.chromium.launch(**opts)
        try:
            page=browser.new_page(viewport={"width":1280,"height":900})
            errors=[]
            page.on("pageerror",lambda error:errors.append(str(error)))
            page.goto(origin+"/operator")
            page.get_by_label("Operator token").fill(admin)
            page.get_by_role("button",name="Unlock inbox").click()
            expect(page.get_by_role("heading",name="Approval inbox")).to_be_visible()
            # The manually issued grant example deliberately has no request
            # encryption key; the unknown inbox is still available.
            page.get_by_role("button",name="Unknown outcomes").click()
            expect(page.get_by_role("heading",name="Unknown outcomes")).to_be_visible()
            expect(page.locator("#unknown-count")).to_have_text("1")
            expect(page.locator("#unknown-operation")).to_have_text(signed["statement"]["operation_id"])
            bad=receipt_path.with_name("wrong-receipt.json")
            altered=json.loads(receipt_path.read_text())
            altered["statement"]["operation_id"]="0"*64
            bad.write_text(json.dumps(altered))
            page.locator("#receipt-file").set_input_files(str(bad))
            expect(page.locator("#receipt-error")).to_contain_text("does not match")
            expect(page.get_by_role("button",name="Review receipt")).to_be_disabled()
            page.locator("#receipt-file").set_input_files(str(receipt_path))
            expect(page.locator("#receipt-json")).to_have_text(receipt_path.read_text())
            expect(page.locator("#receipt-evidence")).to_contain_text(signed["statement"]["evidence_sha256"])
            if screenshot:
                screenshot.parent.mkdir(parents=True,exist_ok=True)
                page.screenshot(path=str(screenshot),full_page=True)
                page.set_viewport_size({"width":390,"height":844})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.screenshot(path=str(screenshot.with_name(screenshot.stem+"-mobile.png")),full_page=True)
                page.set_viewport_size({"width":1280,"height":900})
            page.get_by_role("button",name="Review receipt").click()
            expect(page.get_by_role("button",name="Confirm decision")).to_be_disabled()
            page.get_by_role("button",name="Cancel",exact=True).click()
            expect(page.get_by_role("dialog")).not_to_be_visible()
            assert request(origin,"/v1/status",agent,{"grant":token})["state"]=="unknown"
            page.get_by_role("button",name="Review receipt").click()
            page.get_by_label('Type "reconcile" to confirm').fill("reconcile")
            page.get_by_role("button",name="Confirm decision").click()
            expect(page.get_by_role("status")).to_contain_text("Signed statement accepted")
            expect(page.locator("#unknown-count")).to_have_text("0")
            assert request(origin,"/v1/status",agent,{"grant":token})["state"]=="reconciled_applied"
            assert not errors,errors
        finally:
            browser.close()


def run(binary, target, report_dir, browser=False, screenshot=None):
    binary, target = str(Path(binary).resolve()), str(Path(target).resolve())
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        target_key, target_log, gateway_log = (root / p for p in ("target.key", "target.ndjson", "gateway.ndjson"))
        public = subprocess.run([target, "init", "--key", str(target_key)], check=True, capture_output=True, text=True).stdout.strip()
        admin, agent, write_token, read_token = (secrets.token_hex(32) for _ in range(4))
        # The effect target and gateway receive only their own required
        # credentials. The independent read token is not in the gateway.
        target_env = dict(os.environ, PG_DEMO_WRITE_TOKEN=write_token, PG_DEMO_READ_TOKEN=read_token)
        gateway_env = dict(os.environ, PG_ADMIN=admin, PG_AGENT=agent, PG_TARGET=write_token)
        operator_env = dict(os.environ, PROOFGATE_ADMIN_TOKEN=admin)
        target_process = gateway_process = None
        try:
            target_args = [target, "serve", "--key", str(target_key), "--ledger", str(target_log),
                           "--listen", "127.0.0.1:0", "--drop-reply"]
            target_process, target_origin = start(target_args, target_env, "Receipt target listening on ")
            for body in (b'{"delta":1,"delta":2}', b'{"delta":1,"other":1}', b'{"delta":1}{}'):
                req=urllib.request.Request(target_origin+"/effect", data=body,
                    headers={"Authorization":"Bearer "+write_token,"Content-Type":"application/json"})
                try:
                    urllib.request.urlopen(req,timeout=3).close()
                except urllib.error.HTTPError as e:
                    assert e.code==400
                else:
                    raise AssertionError("ambiguous target arguments accepted")
            assert not target_log.read_bytes()
            config = root / "gateway.json"
            config.write_text(json.dumps({"admin_token_env":"PG_ADMIN","agent_token_envs":{"alice":"PG_AGENT"},
                "tools":{"increment":{"url":target_origin+"/effect","actors":["alice"],"max_ttl_seconds":600,
                    "max_argument_bytes":4096,"auth_token_env":"PG_TARGET","credential_version":"demo-v1",
                    "receipt_public_key":public}}}))
            gateway_args=[binary,"serve","--config",str(config),"--ledger",str(gateway_log),"--listen","127.0.0.1:0"]
            if browser: gateway_args.append("--operator-ui")
            gateway_process,gateway_origin=start(gateway_args,gateway_env,"Proofgate listening on ")
            args = {"delta": 7}
            token = request(gateway_origin,"/v1/grants",admin,{"actor":"alice","tool":"increment","args":args,"ttl_seconds":600})["grant"]
            payload = {"tool":"increment","grant":token,"args":args}
            result = request(gateway_origin,"/v1/invoke",agent,payload)
            assert result["state"] == "unknown" and result["operation_id"]
            operation = result["operation_id"]
            for suffix in ("?after=bad","?after=0&after=1","?foo=1"):
                try:
                    request(gateway_origin,"/v1/unknowns"+suffix,admin)
                except urllib.error.HTTPError as e:
                    assert e.code==400
                else:
                    raise AssertionError("invalid unknown cursor accepted")
            page = request(gateway_origin,"/v1/unknowns",admin)
            assert len(page["operations"]) == 1
            view=page["operations"][0]
            assert view["operation_id"] == operation and view["receipt_status"] == "required"
            assert all(v not in json.dumps(page) for v in (admin,agent,write_token,read_token,token))
            try:
                request(gateway_origin,"/v1/unknowns",agent)
            except urllib.error.HTTPError as e:
                assert e.code == 401
            else:
                raise AssertionError("agent read operator unknowns")
            listed = subprocess.run([binary,"unknowns","--gateway",gateway_origin],
                env=operator_env,check=True,capture_output=True,text=True)
            assert json.loads(listed.stdout)==page
            # Even before reconciliation an identical retry cannot repeat
            # dispatch. The sample target's own operation ID is also idempotent.
            result = request(gateway_origin,"/v1/invoke",agent,payload)
            assert result["state"] == "unknown" and result["duplicate"]
            stop(target_process)
            target_process = None
            # Restart the actual witness from disk and obtain its saved
            # receipt from a fresh process, using a separate read credential.
            target_args[-2] = target_origin.removeprefix("http://")
            target_process, new_origin = start(target_args,target_env,"Receipt target listening on ")
            for credential in ("",agent,write_token):
                try:
                    request(new_origin,"/receipt/"+operation,credential)
                except urllib.error.HTTPError as e:
                    assert e.code == 401
                else:
                    raise AssertionError("receipt endpoint accepted unauthorized caller")
            saved = request(new_origin,"/receipt/"+operation,read_token)
            evidence = saved["evidence"]
            signed = saved["receipt"]
            assert evidence["total"] == 7 and evidence["sequence"] == 1
            assert evidence["operation_id"] == operation
            assert signed["statement"]["evidence_sha256"] == hashlib.sha256(
                json.dumps(evidence,separators=(",",":")).encode()).hexdigest()
            assert signed["statement"]["args_sha256"] == hashlib.sha256(b'{"delta":7}').hexdigest()
            receipt_path = root / "receipt.json"
            receipt_path.write_text(json.dumps(signed))
            if browser:
                reconcile_browser(gateway_origin,admin,agent,token,receipt_path,signed,screenshot)
            else:
                command = [binary,"reconcile","--gateway",gateway_origin,"--receipt",str(receipt_path)]
                cancelled = subprocess.run(command,env=operator_env,input="cancel\n",capture_output=True,text=True)
                assert cancelled.returncode != 0
                assert request(gateway_origin,"/v1/status",agent,{"grant":token})["state"] == "unknown"
                accepted = subprocess.run(command,env=operator_env,input="reconcile\n",check=True,capture_output=True,text=True)
                assert json.loads(accepted.stdout)["state"] == "reconciled_applied"
            assert request(gateway_origin,"/v1/unknowns",admin)["operations"]==[]
            result = request(gateway_origin,"/v1/invoke",agent,payload)
            assert result["state"] == "reconciled_applied" and result["duplicate"]
            stop(gateway_process)
            gateway_process = None
            stop(target_process)
            target_process = None
            rows = [json.loads(l) for l in target_log.read_text().splitlines()]
            assert rows == [saved], "target ledger contains a repeated effect"
            # The independent target must fail closed on an incomplete record.
            truncated = root / "truncated-target.ndjson"
            truncated.write_bytes(target_log.read_bytes()[:-1])
            truncated.chmod(0o600)
            bad = subprocess.run([target, "serve", "--key", str(target_key),
                "--ledger", str(truncated), "--listen", "127.0.0.1:0"], env=target_env,
                capture_output=True,text=True,timeout=10)
            assert bad.returncode != 0 and "incomplete target ledger" in bad.stderr
            report = subprocess.run([binary,"report","--ledger",str(gateway_log),"--format","json"],check=True,capture_output=True,text=True).stdout
            data = json.loads(report)
            assert data["summary"]["grants_by_state"] == {"reconciled_applied":1}
            assert data["events"][-1]["target_evidence_sha256"] == signed["statement"]["evidence_sha256"]
            html = subprocess.run([binary,"report","--ledger",str(gateway_log)],check=True,capture_output=True,text=True).stdout
            assert all(v not in report and v not in html for v in (admin,agent,write_token,read_token,token))
            if report_dir is not None:
                report_dir.mkdir(parents=True, mode=0o700)
                (report_dir/"target-evidence.json").write_text(json.dumps(saved,indent=2)+"\n")
                (report_dir/"inspection.json").write_text(report)
                (report_dir/"inspection.html").write_text(html)
            print("PASS: durable target effect survives target restart; independent receipt retrieval; operator confirmation; one effect; verified reconciliation timeline")
            print(json.dumps({"effect_total":evidence["total"],"effect_records":len(rows),
                              "gateway_state":result["state"],"gateway_records":data["summary"]["records"]},indent=2))
        finally:
            stop(gateway_process)
            stop(target_process)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("proofgate")
    p.add_argument("target")
    p.add_argument("--report-dir",type=Path)
    p.add_argument("--browser",action="store_true",help="use real Chromium local operator console to reconcile")
    p.add_argument("--screenshot",type=Path,help="synthetic unknown-outcome console screenshot")
    args = p.parse_args()
    run(args.proofgate,args.target,args.report_dir,args.browser,args.screenshot)
