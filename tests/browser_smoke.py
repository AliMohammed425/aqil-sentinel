import os, subprocess, sys, time
from urllib.request import urlopen
from playwright.sync_api import sync_playwright, expect
p=subprocess.Popen([sys.executable,'-m','uvicorn','backend.main:app','--host','127.0.0.1','--port','8765'],env={**os.environ,'DATABASE_URL':''},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
try:
    for _ in range(50):
        try:
            with urlopen('http://127.0.0.1:8765/api/v1/health',timeout=1): break
        except OSError: time.sleep(.1)
    with sync_playwright() as pw:
        browser=pw.chromium.launch(executable_path=os.getenv('CHROMIUM_PATH') or None,args=['--no-sandbox'])
        page=browser.new_page(viewport={'width':1440,'height':1000}); errors=[]; page.on('pageerror',lambda e:errors.append(str(e)))
        page.goto('http://127.0.0.1:8765/'); expect(page.locator("#health")).to_have_text("Online")
        expect(page.locator("#db")).to_have_text("Not configured")
        if os.getenv('DASHBOARD_SCREENSHOT'):
            page.screenshot(path=os.environ['DASHBOARD_SCREENSHOT'],full_page=True)
        page.get_by_role('button',name='Development Roadmap',exact=True).click(); assert page.locator('.step').count()==26
        expect(page.locator(".step span:last-child")).to_have_text(["Approved"] * 2 + ["Locked"] * 24)
        page.get_by_role('button',name='Scan Center',exact=True).click(); assert 'intentionally locked' in page.locator('#content').inner_text()
        page.get_by_role('button',name='Overview',exact=True).click(); page.get_by_role('button',name='Refresh status').click(); expect(page.locator("#health")).to_have_text("Online")
        page.route("**/api/v1/ready", lambda route: route.fulfill(status=503, json={"status": "ready"}))
        page.route("**/api/v1/status", lambda route: route.fulfill(json={}))
        page.locator("#refresh").click()
        for selector in ("#db", "#status"):
            expect(page.locator(selector)).to_have_text("Unavailable")
        assert not errors, errors
        browser.close(); print('PASS: Chromium live API, dashboard, 26-phase roadmap, locked scan page, refresh, no JS page errors')
finally:
    p.terminate(); p.wait(timeout=5)
