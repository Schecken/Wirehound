"""Exercise local reports, settings transfers, pinned investigations and metadata downloads."""
import os
from pathlib import Path
import subprocess

from playwright.sync_api import expect, sync_playwright

root = Path.cwd()
binary = os.getenv("WIREHOUND_DEMO", root/"bin/signaturedemo")
proc = subprocess.Popen([binary], cwd=root, stdout=subprocess.PIPE, text=True)
try:
    url = proc.stdout.readline().split()[-1]
    code = proc.stdout.readline().split()[-1]
    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))
        page = browser.new_page(viewport={"width":375,"height":720})
        page.set_default_timeout(15000)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.route("**/*",lambda route:route.continue_() if route.request.url.startswith(url) else route.abort())
        page.goto(url)
        page.fill("[name=code]",code)
        page.get_by_text("Sign in",exact=True).click()
        page.wait_for_selector("#ranges")
        # Concurrent clients can read health without competing for an expensive report.
        results=page.evaluate("""async()=>Promise.all(Array.from({length:4}, async()=>{
            const r=await fetch('/api/v1/pulse?probe=1');
            return r.ok && (await r.json()).ReadMS>=0;
        }))""")
        assert all(results)
        page.route("**/api/v1/pulse",lambda r:r.abort(),times=1)
        page.locator("#history-card [data-report]").click()
        page.locator("#pulse").get_by_role("button",name="Retry").click()
        expect(page.locator("#pulse .pulse-chart")).to_be_visible()
        page.locator("#pulse").get_by_role("button",name="Close").click()
        page.set_viewport_size({"width":1440,"height":940})
        for span in ("day","week","month"):
            with page.expect_response(lambda r: "/api/v1/inspector?" in r.url and "span="+span in r.url) as preview:
                page.locator('[data-key="inspect-'+span+'"]').click()
            first = preview.value
            assert first.ok and "summary=1" in first.url
            edge=first.headers["x-wirehound-closed"]
            if first.json().get("Usage"):
                with page.expect_request(lambda r: "/api/v1/inspector?" in r.url and "span="+span in r.url) as detail:
                    page.locator(".lan-inspector").get_by_text("Load apps & peers",exact=False).click()
                assert "closed="+edge in detail.value.url and "summary=" not in detail.value.url
        daily=page.locator("#pulse")
        def tap(text):
            daily.get_by_role("button",name=text,exact=True).click()
        def fits():
            assert daily.evaluate("d=>[d,...d.querySelectorAll('.report-scroll,.pulse-row,.pulse-tools,.pulse-form')].every(x=>x.scrollWidth<=x.clientWidth+1)")
        for width in [320,375,1280]:
            page.set_default_timeout(20000)
            page.set_viewport_size({"width":width,"height":820})
            page.locator("#history-card [data-report]").click()
            expect(daily.locator(".pulse-chart")).to_be_visible()
            expect(daily.locator(".pulse-hero output")).to_contain_text("Peak")
            assert daily.locator(".pulse-hero b").evaluate("x=>x.getBoundingClientRect().height<36")
            daily.locator(".pulse-hours button").first.click()
            expect(daily.locator(".pulse-hero output")).to_contain_text("00:00 UTC")
            daily.locator(".pulse-hours button").first.press("ArrowRight")
            expect(daily.locator(".pulse-hero output")).to_contain_text("01:00 UTC")
            tap("Today")
            fits()
            target=os.getenv("WIREHOUND_SHOTS")
            assert daily.locator(".pulse-tabs button,.pulse-tools button").evaluate_all("a=>a.every(x=>x.scrollWidth<=x.clientWidth+1&&x.scrollHeight<=x.clientHeight+1)")
            if target:
                daily.screenshot(path=f"{target}/pulse-{width}.png")
            tap("Privacy")
            daily.locator(".pulse-chart button").last.click()
            expect(daily.locator(".pulse-gap").first).to_be_visible()
            fits()
            tap("Devices")
            daily.locator("button.pulse-row").first.click()
            for tab in ["Apps","Privacy","Changes","VPN","Devices"]:
                tap(tab)
                fits()
            tap("Yesterday")
            tap("Today")
            tap("Close")
        def unusual(route):
            response=route.fetch()
            sample=response.json()
            today=sample["Today"]
            today["Partial"]=False
            device=next(iter(today["Devices"].values()))
            device.update(Identity="fixture",Limited=False,Resolved=1000,ProviderHistory=[2,1,2,-1],
                          Ads={f"Example {n} · Ads":10 for n in range(6)})
            route.fulfill(response=response,json=sample)
        page.route("**/api/v1/pulse",unusual,times=1)
        page.set_viewport_size({"width":320,"height":780})
        page.locator("#history-card [data-report]").click()
        tap("Privacy")
        expect(daily.locator(".provider-compare.elevated")).to_contain_text("typically 2 providers")
        fits()
        tap("Close")
        page.locator('a[href="#settings"]').first.click()
        def open_settings(name):
            page.locator(f'#daily-settings [data-report="{name}"]').click()
        page.set_viewport_size({"width":375,"height":820})
        open_settings("Health")
        expect(daily).to_contain_text("Protocol summaries")
        tap("Run 8 s check")
        expect(daily).to_contain_text("Dashboard response", timeout=20000)
        expect(daily.locator(".probe-chart i")).to_have_count(9)
        fits()
        tap("Close")
        open_settings("Budgets")
        fits()
        tap("Add budget")
        expect(daily).to_contain_text("1 GB")
        tap("Remove")
        expect(daily.get_by_text("Remove",exact=True)).to_have_count(0)
        tap("Close")
        open_settings("Transfer")
        for part in ["workspace","endpoint-rules"]:
            daily.locator("select").select_option(part)
            with page.expect_download() as download:
                tap("↓ Save a copy")
            daily.locator("input").set_input_files(download.value.path())
            tap("Replace this section")
            expect(daily).to_contain_text("Saved. Reload")
        tap("Close")
        page.locator('a[href="#alerts"]').first.click()
        page.locator("#signatures [data-alert]").first.click()
        page.get_by_text("Pin to Investigate",exact=True).click()
        pin=page.locator("#pinned-case")
        expect(pin).to_be_visible()
        page.reload()
        expect(pin).to_be_visible()
        pin.get_by_text("±30s",exact=True).click()
        expect(pin).to_contain_text("Nearby device activity")
        pin.locator("input").fill("2")
        pin.get_by_text("± minutes",exact=True).click()
        expect(pin).to_contain_text("Nearby device activity")
        assert pin.evaluate("d=>d.scrollWidth<=d.clientWidth+1")
        pin.get_by_text("Open flows ↗").click()
        with page.expect_download() as download:
            page.locator("#flow-export").click()
        import json
        assert json.loads(download.value.path().read_text())["flows"]
        assert not errors,errors
        browser.close()
        print("PASS report, health, budgets, restore, timeline, JSON export")
finally:
    proc.terminate()
    proc.wait(timeout=15)
