import os
import subprocess
import sys
import time
from urllib.request import urlopen

from playwright.sync_api import expect, sync_playwright

p = subprocess.Popen(
    [
        sys.executable,
        "-m",
        "uvicorn",
        "backend.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        "8765",
    ],
    env={**os.environ, "DATABASE_URL": ""},
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
try:
    for _ in range(50):
        try:
            with urlopen("http://127.0.0.1:8765/api/v1/health", timeout=1):
                break
        except OSError:
            time.sleep(0.1)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=os.getenv("CHROMIUM_PATH") or None, args=["--no-sandbox"]
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        with page.expect_response("**/api/v1/status"):
            page.goto("http://127.0.0.1:8765/")
        page.get_by_role("button", name="Service overview").click()
        expect(page.locator("#health")).to_have_text("Online")
        assert page.locator("#db").inner_text() == "Not configured"
        assert page.locator("#health").is_visible()
        page.get_by_role("button", name="Development Roadmap", exact=True).click()
        expect(page.locator(".step small")).to_have_text(["Approved"] * 4 + ["In development"] + ["Locked"] * 21)
        page.get_by_role("button", name="Scan Center", exact=True).click()
        assert "intentionally locked" in page.locator("#content").inner_text()
        page.get_by_role("button", name="Overview", exact=True).click()
        page.get_by_role("button", name="Refresh status").click()
        expect(page.locator("#health")).to_have_text("Online")
        page.route("**/api/v1/ready", lambda route: route.fulfill(status=503, json={"status": "ready"}))
        page.get_by_role("button", name="Refresh status").click()
        expect(page.locator("#db")).to_have_text("Not ready")
        assert not errors, errors
        browser.close()
        print(
            "PASS: Chromium live API, dashboard, 26-phase roadmap, locked scan page, refresh, no JS page errors"
        )
finally:
    p.terminate()
    p.wait(timeout=5)
