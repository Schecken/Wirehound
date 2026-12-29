"""Synthetic Heavy UI test. Refuse requests outside the preview origin."""
from pathlib import Path
import os
import signal
import tempfile
import subprocess
from playwright.sync_api import sync_playwright, expect
from settings_nav import close_settings, settings_panel

root = Path(__file__).resolve().parents[1]
samples = tempfile.TemporaryDirectory()
proc = subprocess.Popen([os.getenv("WIREHOUND_DEMO",root/"bin/signaturedemo"),"--test-directory",samples.name], cwd=root, stdout=subprocess.PIPE, text=True)
try:
    url = proc.stdout.readline().split()[-1]
    code = proc.stdout.readline().split()[-1]
    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))
        page = browser.new_page(viewport={"width":375, "height":850})
        page.set_default_timeout(12000)
        errors = []
        def guard(route):
            if route.request.url.startswith(url):
                route.continue_()
            else:
                errors.append("external request")
                route.abort()
        page.route("**/*", guard)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(url)
        page.fill("[name=code]", code)
        page.get_by_text("Sign in",exact=True).click()
        page.locator("#ranges [data-span=minute]").click()
        page.locator('.main-nav a[href="#analytics"]').click()
        assert page.locator('#usage-period [data-min="60"]').get_attribute('aria-pressed')=='true'
        page.locator('#usage-period [data-min="1"]').click()

        expect(page.locator(".paths")).to_be_hidden()
        expect(page.locator(".spark span")).to_have_count(12)
        expect(page.locator('.spark span:not([data-volume=""])').first).to_be_attached()
        page.locator('.main-nav a[href="#flows"]').click()
        expect(page.locator(".paths")).to_be_visible()
        page.reload()
        expect(page.locator(".pair-card").first).to_be_visible()
        page.locator('.main-nav a[href="#overview"]').click()
        expect(page.locator(".paths")).to_be_hidden()
        expect(page.locator("#playback")).to_have_count(0)
        expect(page.locator("#usage-period button")).to_have_count(9)
        page.locator('.main-nav a[href="#analytics"]').click()
        for minutes, count in [(60,60),(1440,48),(10080,42)]:
            with page.expect_request(lambda r: '/api/v1/inspector?' in r.url and ('span=apps' if minutes>=1440 else 'span=window') in r.url) as call:
                page.locator(f'#usage-period [data-min="{minutes}"]').click()
            from urllib.parse import parse_qs, urlparse
            from datetime import datetime
            q=parse_qs(urlparse(call.value.url).query)
            assert (datetime.fromisoformat(q['to'][0])-datetime.fromisoformat(q['from'][0])).total_seconds()==minutes*60
            expect(page.locator("#quick-chart button")).to_have_count(count)
            expect(page.locator("#quick-totals")).to_contain_text("intervals observed")
            expect(page.locator("#usage-rankings")).to_be_visible()
        start_url=page.url
        page.locator('#usage-period [data-min="5"]').click()
        expect(page.locator('#hour-apps .hour-app').first).to_be_visible(timeout=15000)
        page.locator("#compare-period").click()
        expect(page.locator("#comparison article").first).to_be_visible()
        expect(page.locator('#quick-details')).to_be_hidden()
        for column in page.locator('#hour-apps .hour-label button').all():
            column.click()
            expect(column).to_have_attribute('data-order','asc' if column.inner_text()=='Application' else 'desc')
        expect(page.locator("#usage-rankings")).to_be_visible(timeout=15000)
        page.locator("#tab-Services").click()
        expect(page.locator("#Services h3")).to_have_count(1,timeout=15000)
        page.locator("#tab-Devices").click()
        assert page.url==start_url
        page.locator('#usage-period [data-min="1"]').click()
        expect(page.locator("#usage-rankings")).to_be_visible()
        page.locator('.main-nav a[href="#overview"]').click()
        expect(page.locator(".atlas .pin").filter(has_text="AU").first).to_be_visible()
        expect(page.locator(".atlas svg a path").first).to_be_visible()
        expect(page.locator('#global .country-observed,#global .cn-flag')).to_have_count(0)
        for code in ["CN","HK"]:
            expect(page.locator('#global .pin[href*="country='+code+'"]')).to_be_visible()
        settings_panel(page, "updates", "#dir-online")
        page.locator("#dir-online").click()
        expect(page.locator("#dir-site")).to_contain_text("https://publisher.invalid/example")
        page.locator("#dir-confirm button[value=cancel]").click()
        expect(page.locator("#dir-version")).to_contain_text("Version 1")
        for version in (2,3):
            page.locator("#dir-file").set_input_files(Path(samples.name)/f"sample{version}.json")
            page.locator("#dir-apply").click()
            expect(page.locator("#dir-version")).to_contain_text(f"Version {version}")
        page.locator("#dir-back").click()
        page.locator("#dir-apply").click()
        expect(page.locator("#dir-version")).to_contain_text("Version 2")
        expect(page.locator("#dir-history li")).to_have_count(4)
        close_settings(page)
        page.locator('.main-nav a[href="#alerts"]').click()
        expect(page.locator("#signatures")).to_be_visible()
        expect(page.locator("#signatures")).to_contain_text("Synthetic outbound UDP")
        expect(page.locator("#alert-count")).to_be_visible()
        details = page.locator("#signatures .alert-meta").first
        expect(page.locator("#signatures details.alert-meta")).to_have_count(0)
        for width in (375, 1440):
            page.set_viewport_size({"width": width, "height": 850})
            expect(details).to_be_visible()
            assert details.inner_text().strip()
            assert not any(word in details.inner_text() for word in ("SID ", "verdict ", " → "))
        page.set_viewport_size({"width": 375, "height": 850})
        page.locator("#signatures [data-alert]").first.click()
        expect(page.locator("#alert-case b")).to_have_count(1)
        page.locator("#alert-case h2").click()
        expect(page.locator("#alert-case")).to_be_visible()
        page.mouse.click(2, 2)
        expect(page.locator("#alert-case")).to_be_hidden()
        page.locator("#signatures [data-alert]").first.click()
        page.locator("#alert-case .endpoint-open").click()
        expect(page.locator("#endpoint-body")).to_contain_text("Network operator")
        for dialog in ("#alert-case", "#endpoint-card"):
            assert page.locator(dialog).evaluate("""d=>{
                const header=d.querySelector('.section-title'),content=d.querySelector('.report-scroll');
                content.scrollTop=150;
                return d.scrollTop===0 && header.getBoundingClientRect().bottom<=content.getBoundingClientRect().top+1;
            }""")
        page.get_by_label("Close endpoint").click()
        page.locator('#alert-case [aria-label="Close"]').click()
        for state,label in [('acknowledged','Acknowledged'),('archived','Cleared')]:
            page.locator('#signatures button[value="'+state+'"]').first.click()
            expect(page.locator('#signatures button[value="open"]')).to_have_count(0)
            expect(page.locator('#alerts')).to_contain_text('Review saved')
            page.locator('[data-review-tab="history"]').click()
            expect(page.locator('#signatures')).to_contain_text(label)
            page.locator('#signatures button[value="open"]').first.click()
            expect(page.locator('#alerts')).to_contain_text('Alert reopened')
            page.locator('[data-review-tab="open"]').click()
            expect(page.locator('#signatures form > button[value="archived"]').first).to_be_visible()
        expect(page.locator("#alerts #rules")).to_have_count(0)
        expect(page.locator("#settings #rules")).to_have_count(1)
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        settings_panel(page, "updates", "#packet-status")
        expect(page.locator("#packet-status")).to_contain_text("Active rules: 5")
        close_settings(page)
        settings_panel(page, "updates", "#disable-rules")
        page.locator("#disable-rules").click()
        page.locator("#packet-confirm button[value=cancel]").click()
        close_settings(page)
        settings_panel(page, "updates", "#packet-status")
        expect(page.locator("#packet-status")).to_contain_text("Active rules: 5")
        def upload(data):
            page.locator("#packet-file").set_input_files({"name":"local.rules","mimeType":"text/plain","buffer":data})
            page.locator("#packet-apply").click()
        upload(b"invalid")
        expect(page.locator("#packet-feedback")).to_contain_text("unchanged")
        upload(b'alert udp any any -> any any (msg:"Local test"; sid:9111200;)')
        expect(page.locator("#packet-status")).to_contain_text("Active rules: 1")
        close_settings(page)
        page.locator('.main-nav a[href="#alerts"]').click()
        expect(page.locator("#signatures")).to_contain_text("Local test",timeout=40000)
        settings_panel(page, "updates", "#read-rules")
        page.locator("#read-rules").click()
        page.locator("#find-rule").fill("9111200")
        page.locator("#next-rule").click()
        expect(page.locator("#rule-match")).to_contain_text("Line 1")
        page.locator("#disable-rules").click()
        page.locator("#packet-apply").click()
        expect(page.locator("#packet-status")).to_contain_text("Inactive")
        assert page.evaluate("document.documentElement.scrollWidth")<=375
        assert not errors, errors
        browser.close()
        print("PASS signed updates, rollback, consent cancellation, local packet alerts, cancel, rejected import, hot reload, removal, mobile width and zero external requests")
finally:
    proc.send_signal(signal.SIGINT)
    assert proc.wait(timeout=15)==0
    samples.cleanup()
