#!/usr/bin/env python3
"""Real process demo: a target commits a counter increment, drops the reply,
restarts, and independently supplies signed evidence to the operator.
No external network or real effect. Build both binaries before running.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import selectors
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def demo_env(**overrides):
    """Pass only ordinary process settings and the explicitly assigned demo tokens.

    This avoids accidental ambient token inheritance in the disposable child
    processes. It is not an OS sandbox; never run untrusted code with real keys.
    """
    allowed=("PATH","TMPDIR","LANG","LC_ALL","LC_CTYPE","TZ")
    return {**{k:os.environ[k] for k in allowed if k in os.environ},**overrides}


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


@contextmanager
def browser_console(origin, admin):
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
            yield page,expect
            assert not errors,errors
        finally:
            browser.close()


def approve_browser(origin, admin, agent, token, args, screenshot):
    with browser_console(origin,admin) as (page,expect):
        expect(page.locator("#count")).to_have_text("1")
        expect(page.locator("#arguments")).to_have_text(json.dumps(args,separators=(",",":")))
        if screenshot:
            screenshot.parent.mkdir(parents=True,exist_ok=True)
            page.screenshot(path=str(screenshot.with_name(screenshot.stem+"-approval.png")),full_page=True)
        page.get_by_role("button",name="Approve exact request").click()
        page.get_by_label('Type "approve" to confirm').fill("approve")
        page.get_by_role("button",name="Confirm decision").click()
        expect(page.get_by_role("status")).to_contain_text("Approved")
        assert request(origin,"/v1/status",agent,{"grant":token})["state"]=="available"


def wait_for_operator(origin, agent, token, expected, instruction):
    print(instruction, flush=True)
    while True:
        try:
            input("Press Enter after completing that step in the console (Ctrl-C to quit): ")
        except EOFError:
            raise SystemExit("Guided demo stopped. Temporary services and credentials will be removed.")
        actual=request(origin,"/v1/status",agent,{"grant":token})
        if actual["state"]==expected:
            if expected=="available" and not actual["eligible"]:
                raise SystemExit("The approved request expired. Restart the disposable demo.")
            print("Verified gateway state:",expected,flush=True)
            return
        if expected=="available" and actual["expires_at_unix_nano"]<=time.time_ns():
            raise SystemExit("The request expired. Restart the disposable demo.")
        if actual["state"] in ("rejected","revoked","reconciled_not_applied"):
            raise SystemExit("The operator declined the demo operation. No retry will be made.")
        print("Current gateway state:",actual["state"],flush=True)


def reconcile_browser(origin, admin, agent, token, receipt_path, signed, screenshot):
    with browser_console(origin,admin) as (page,expect):
        # The manually issued grant variant has no request encryption key;
        # the unknown inbox must still be available.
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

def run(binary, target, report_dir, browser=False, screenshot=None, guided=False):
    if report_dir is not None and report_dir.exists():
        raise SystemExit("Choose a new report directory; the demo will not overwrite an existing one.")
    binary, target = str(Path(binary).resolve()), str(Path(target).resolve())
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        target_key, target_log, gateway_log = (root / p for p in ("target.key", "target.ndjson", "gateway.ndjson"))
        public = subprocess.run([target, "init", "--key", str(target_key)], check=True, capture_output=True, text=True,env=demo_env()).stdout.strip()
        admin, agent, write_token, read_token = (secrets.token_hex(32) for _ in range(4))
        # The effect target and gateway receive only their own required
        # credentials. The independent read token is not in the gateway.
        target_env = demo_env(PG_DEMO_WRITE_TOKEN=write_token, PG_DEMO_READ_TOKEN=read_token)
        gateway_env = demo_env(PG_ADMIN=admin, PG_AGENT=agent, PG_TARGET=write_token)
        operator_env = demo_env(PROOFGATE_ADMIN_TOKEN=admin)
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
            configuration={"admin_token_env":"PG_ADMIN","agent_token_envs":{"alice":"PG_AGENT"},
                "tools":{"increment":{"url":target_origin+"/effect","actors":["alice"],"max_ttl_seconds":600,
                    "max_argument_bytes":4096,"auth_token_env":"PG_TARGET","credential_version":"demo-v1",
                    "receipt_public_key":public}}}
            if guided:
                configuration["request_key_env"]="PG_REQUEST_KEY"
                gateway_env["PG_REQUEST_KEY"]=secrets.token_hex(32)
            config.write_text(json.dumps(configuration))
            gateway_args=[binary,"serve","--config",str(config),"--ledger",str(gateway_log),"--listen","127.0.0.1:0"]
            if browser or guided: gateway_args.append("--operator-ui")
            gateway_process,gateway_origin=start(gateway_args,gateway_env,"Proofgate listening on ")
            args = {"delta": 7}
            if guided:
                proposal=request(gateway_origin,"/v1/requests",agent,{"tool":"increment","request_key":secrets.token_hex(16),"args":args,"ttl_seconds":600})
                assert proposal["state"]=="pending"
                token=proposal["request_id"]
                if browser:
                    approve_browser(gateway_origin,admin,agent,token,args,screenshot)
                else:
                    print("\nProofgate guided demo. Everything runs on loopback with disposable credentials.",flush=True)
                    print("Open:",gateway_origin+"/operator",flush=True)
                    print("Operator token (temporary):",admin,flush=True)
                    wait_for_operator(gateway_origin,agent,token,"available","Unlock the console, review {delta: 7}, then type approve to confirm.")
                assert not target_log.read_bytes(), "approval itself executed a target effect"
            else:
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
            evidence_bytes=json.dumps(evidence,separators=(",",":")).encode()
            assert signed["statement"]["evidence_sha256"] == hashlib.sha256(evidence_bytes).hexdigest()
            assert signed["statement"]["args_sha256"] == hashlib.sha256(b'{"delta":7}').hexdigest()
            receipt_path = root / "receipt.json"
            receipt_path.write_text(json.dumps(signed))
            if browser:
                reconcile_browser(gateway_origin,admin,agent,token,receipt_path,signed,screenshot)
            elif guided:
                exact_path=root/"target-evidence-record.json"
                exact_path.write_bytes(evidence_bytes)
                print("\nThe target committed one increment, then its HTTP reply was lost. The gateway recorded unknown, not a failure or a retry.",flush=True)
                print("Independent signed receipt:",receipt_path,flush=True)
                print("Independent target evidence record:",exact_path,flush=True)
                print("Verified evidence SHA-256:",signed["statement"]["evidence_sha256"],flush=True)
                wait_for_operator(gateway_origin,agent,token,"reconciled_applied","Open Unknown outcomes, load receipt.json, review the evidence digest, then type reconcile to confirm.")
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
            report = subprocess.run([binary,"report","--ledger",str(gateway_log),"--format","json"],check=True,capture_output=True,text=True,env=demo_env()).stdout
            data = json.loads(report)
            assert data["summary"]["grants_by_state"] == {"reconciled_applied":1}
            assert data["events"][-1]["target_evidence_sha256"] == signed["statement"]["evidence_sha256"]
            html = subprocess.run([binary,"report","--ledger",str(gateway_log)],check=True,capture_output=True,text=True,env=demo_env()).stdout
            assert all(v not in report and v not in html for v in (admin,agent,write_token,read_token,token))
            if report_dir is not None:
                report_dir.mkdir(parents=True, mode=0o700)
                (report_dir/"target-evidence.json").write_text(json.dumps(saved,indent=2)+"\n")
                (report_dir/"target-evidence-record.json").write_bytes(evidence_bytes)
                (report_dir/"target-receipt.json").write_text(json.dumps(signed)+"\n")
                assert hashlib.sha256((report_dir/"target-evidence-record.json").read_bytes()).hexdigest()==json.loads((report_dir/"target-receipt.json").read_text())["statement"]["evidence_sha256"]
                (report_dir/"inspection.json").write_text(report)
                (report_dir/"inspection.html").write_text(html)
                print("Evidence reports:",report_dir.resolve(),flush=True)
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
    p.add_argument("--guided",action="store_true",help="interactive local approval and signed reconciliation; combine with --browser for the automated guided browser test")
    args = p.parse_args()
    try:
        run(args.proofgate,args.target,args.report_dir,args.browser,args.screenshot,args.guided)
    except KeyboardInterrupt:
        raise SystemExit("Demo stopped. Temporary services and credentials removed.")
