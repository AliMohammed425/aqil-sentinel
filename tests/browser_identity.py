"""Real Chromium cookies against a temporary synthetic identity database."""

import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

import pyotp
from browser_report import review
from alembic import command
from alembic.config import Config
from playwright.sync_api import sync_playwright
from test_identity import account, engine
from test_review import CLOUD,QUERY,VENDOR,snapshot


def run():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    root = f"http://localhost:{port}"
    with tempfile.TemporaryDirectory() as temp:
        url = "sqlite:///" + temp + "/browser.db"
        os.environ.update(
            DATABASE_URL=url, IDENTITY_KEY=secrets.token_hex(32), AUTH_MODE="local"
        )
        feed=Path(temp)/"feed.json"
        feed.write_text(json.dumps(snapshot([VENDOR])))
        models=Path(temp)/"profiles.json"
        models.write_text(json.dumps({"profiles":[CLOUD]}))
        os.environ.update(AQIL_ADVISORIES=str(feed),AQIL_MODELS=str(models),AQIL_LOCAL_MODEL="disabled")
        command.upgrade(Config("alembic.ini"), "head")
        server = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "backend.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--no-access-log",
            ]
        )
        try:
            for _ in range(60):
                try:
                    with urlopen(root, timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            with sync_playwright() as pw:
                browser = pw.chromium.launch()
                page = browser.new_page()
                page.set_default_timeout(7000)
                errors = []
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.on(
                    "console",
                    lambda msg: (
                        print(msg.text[:150])
                        if msg.type == "error"
                        and not msg.text.startswith("Failed to load resource")
                        else None
                    ),
                )
                with page.expect_response("**/api/v1/identity/me"):
                    page.goto(root)
                if time.time() % 30 > 27:
                    time.sleep(31 - time.time() % 30)
                credentials, _ = account(engine(url))

                def click(name):
                    page.get_by_role("button", name=name, exact=True).click()

                def field(label, value):
                    page.get_by_label(label, exact=True).fill(value)

                def api(path, body=None):
                    return page.evaluate(
                        """async ([path,body]) => {
                        const res=await fetch('/api/v1/identity/'+path,{
                            method:body?'POST':'GET',
                            headers:{'Content-Type':'application/json','X-AQIL':'1'},
                            body:body?JSON.stringify(body):undefined});
                        return res.status;
                    }""",
                        [path, body],
                    )

                assert api("me") == 401
                field("Username", credentials["username"])
                field("Password", credentials["password"])
                field("Authenticator code", credentials["code"])
                click("Sign in")
                click("CIS Assessments")
                review(page)
                page.get_by_label("Scenario",exact=True).select_option("conflict")
                click("Create exercise")
                page.locator(".exercise strong",has_text="conflict").wait_for()
                click("Approvals")
                page.get_by_text("Independent admin required",exact=False).wait_for()
                assert page.get_by_role("button",name="Approve exercise").count()==0
                click("Evidence Library")
                with page.expect_download() as exported:
                    page.get_by_text("Download signed exercise JSON").click()
                assert exported.value.suggested_filename.endswith(".json")
                click("CVE Intelligence")
                field("CVE identifier",QUERY["cve"])
                field("Package and version",QUERY["package"])
                page.get_by_label("Exposure",exact=True).select_option("public")
                click("Check advisory")
                page.get_by_text("immediate",exact=True).wait_for()
                page.get_by_text("demo@2",exact=True).wait_for()
                click("AI Model Setup")
                assert page.get_by_role("button",name="Evaluate external").is_disabled()
                assert "vault://" not in page.locator("#content").inner_text()
                click("AI Analyst")
                page.get_by_text("No assigned image IDs.",exact=False).wait_for()
                print("PASS advisory lookup, blocked cloud model and unassigned analyst view")
                click("Scan Center")
                page.get_by_label("Trial scenario").select_option("stale")
                click("Run offline trial")
                page.get_by_text("stale fixture feed",exact=True).wait_for()
                click("Repeat trial")
                page.get_by_text("Repeat of ",exact=False).wait_for()
                assert page.locator(".trial").count()==2
                click("Infrastructure Integrations")
                click("Run cloud fixture checks")
                page.get_by_text("8 of 8 fixture checks passed").wait_for()
                assert page.locator("tbody tr").count() == 8
                click("Run private fixture checks")
                page.get_by_text("6 of 6 fixture checks passed",exact=True).wait_for()
                assert page.locator("tbody tr").count() == 14
                page.get_by_text("Local OCI registry",exact=True).wait_for()
                click("Run mock check")
                page.get_by_text("Discovery succeeded · 2 synthetic items").wait_for()
                page.get_by_label("Discovery scenario").select_option("empty")
                click("Run mock check")
                page.get_by_text("Discovery succeeded · 0 synthetic items").wait_for()
                page.get_by_label("Discovery scenario").select_option("interrupted")
                click("Run mock check")
                page.get_by_text(
                    "Discovery failed · Partial results discarded."
                ).wait_for()
                click("MCP Gateway")
                field("Server name", "local-test")
                click("Register disabled")
                click("Enable")
                click("Discover tools")
                page.get_by_text(
                    "local-test · Discovered: status", exact=True
                ).wait_for()
                click("Check status")
                page.get_by_text("local-test · ready", exact=True).wait_for()
                click("Disable")
                page.get_by_role("button", name="Enable", exact=True).wait_for()
                click("Local Users")
                click("Create user")
                field("Username", "sample-viewer")
                field("Email", "viewer@example.invalid")
                click("Save user")
                token = page.locator("code").inner_text()
                click("Dismiss")
                page.get_by_text("sample-viewer", exact=True).wait_for()
                click("Audit log")
                page.get_by_text("create", exact=True).first.wait_for()
                assert "__Host-aqil" not in page.evaluate("document.cookie")
                assert api("me") == 200 and api("users") == 200
                click("Sign out")
                click("Activate a new account")
                assert api("me") == 401
                field("Username", "sample-viewer")
                field("One-time password", token)
                click("Continue")
                page.set_viewport_size({"width": 360, "height": 780})
                qr = page.get_by_role("img", name="Authenticator setup QR code")
                qr.wait_for()
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
                page.locator("summary").click()
                secret = page.locator("code").inner_text()
                otp = pyotp.TOTP(secret)
                if os.getenv("AQIL_TEST_QR") == "1":
                    from io import BytesIO
                    from PIL import Image
                    import zxingcpp

                    result = zxingcpp.read_barcode(Image.open(BytesIO(qr.screenshot())))
                    assert result is not None
                    otp = pyotp.parse_uri(result.text)
                    assert isinstance(otp, pyotp.TOTP)
                    assert otp.issuer == "AQIL Sentinel" and otp.name == "sample-viewer"
                    assert secrets.compare_digest(otp.secret, secret)
                    assert otp.digits == 6 and otp.interval == 30
                page.set_viewport_size({"width": 1280, "height": 900})
                password = secrets.token_urlsafe(24)
                field("New password · 15 characters minimum", password)
                field("Confirm password", password)
                if time.time() % 30 > 28:
                    time.sleep(31 - time.time() % 30)
                field("Authenticator code", otp.now())
                click("Activate account")
                page.get_by_text("Save recovery token", exact=True).wait_for()
                assert qr.count() == 0
                recovery = page.locator("code").inner_text()
                click("I saved my token")
                click("Use recovery token")
                field("Username", "sample-viewer")
                field("Password", password)
                field("Recovery token", recovery)
                click("Sign in")
                click("Identity & Access")
                assert page.get_by_role("button", name="Local Users").count() == 0
                assert (
                    page.get_by_role(
                        "button", name="Infrastructure Integrations"
                    ).count()
                    == 0
                )
                assert api("users") == 403
                click("Sign out")
                page.get_by_text("Activate a new account").wait_for()
                page.set_viewport_size({"width": 360, "height": 780})
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
                assert not errors, errors
                browser.close()
                print(
                    "PASS: Chromium login, HttpOnly cookie, user list, logout and denial"
                )
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    run()
