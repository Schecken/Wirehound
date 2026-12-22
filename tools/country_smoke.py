"""Seed a disposable preview with more than one page of country alerts."""
import os
import signal
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
    proc = subprocess.Popen([os.getenv("WIREHOUND_DEMO", root / "bin/signaturedemo"), "--profiles"],
                            env=dict(os.environ, TMPDIR=tmp), cwd=root,
                            stdout=subprocess.PIPE, text=True)
    try:
        url = proc.stdout.readline().split()[-1]
        code = proc.stdout.readline().split()[-1]
        with sync_playwright() as driver:
            browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))
            page = browser.new_page(viewport={"width": 375, "height": 800})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url) else r.abort())
            page.set_default_timeout(10000)
            page.goto(url)
            page.fill("[name=code]", code)
            page.get_by_text("Sign in", exact=True).click()
            expect(page.locator(".main-nav")).to_be_visible()
            db = sqlite3.connect(next(Path(tmp).rglob("wirehound.db")))
            stamp = time.time_ns()
            with db:
                db.execute("""INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,
                           severity,action,verdict,hits,first_ns,transport,service_port)
                           VALUES('synthetic-preview','packet/external/test',1,'lan','192.0.2.1','198.51.100.2',
                           100,1,'IDS example',3,'alert','observed',1,1,'TCP',443)""")
                for i in range(105):
                    key = f"packet/country/{i:04}"
                    db.execute("""INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,
                               severity,action,verdict,hits,first_ns,transport,service_port)
                               VALUES('synthetic-preview',?,?,'lan','192.0.2.1','198.51.100.2',
                               9900023,1,'Country watch · HK',3,'alert','observed',2,?,'TCP',443)""",
                               (key, stamp, stamp))
                    db.execute("INSERT INTO country_detail VALUES('synthetic-preview',?,'198.51.100.2','query1.finance.yahoo.com')", (key,))
                db.execute("UPDATE country_detail SET domain='' WHERE id='packet/country/0078'")
                db.execute("UPDATE country_detail SET domain='video.nflxvideo.net' WHERE id='packet/country/0103'")
                for i in range(12):
                    db.execute("INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport,service_port) VALUES('synthetic-preview',?,?,'lan','192.0.2.1','198.51.100.2',?,1,?,3,'alert','observed',1,1,'TCP',443)", (f"packet/external/{i}",stamp-i-1,101+i,f"Test {i}"))
                db.execute("UPDATE signature SET rule=550,title='Repeat' WHERE id IN ('packet/external/1','packet/external/2')")
                db.execute("UPDATE signature SET rule=551,title='Urgent',severity=1 WHERE id IN ('packet/external/3','packet/external/4')")
            db.close()
            page.locator('.main-nav a[href="#alerts"]').click()
            page.reload()
            card = page.locator('#signatures [data-country-events="HK"]')
            expect(card).to_have_count(1)
            expect(page.locator('#signatures > article .alert-level[data-priority="High priority"]')).to_have_count(2)
            related = page.locator("#signatures .alert-related").filter(has_text="External IDS · Repeat")
            expect(related).to_have_count(1)
            related.locator("summary").click()
            expect(related.locator("[data-alert]")).to_be_visible()
            related.locator("summary").click()
            signals=page.locator("#signatures .incident-signals").filter(has_text="External IDS · Repeat").first
            signals.locator("summary").click()
            expect(signals.locator("li").filter(has_text="External IDS · Urgent")).to_have_count(1)
            assert signals.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
            signals.locator("summary").click()
            estimate = page.locator("#signatures article:has([data-country-events]) .app-estimate")
            expect(page.locator("#signatures article").first.locator(".alert-short")).to_contain_text("192.0.2.1")
            expect(estimate).to_contain_text("Latest · Yahoo Finance")
            expect(estimate).to_contain_text("High confidence")
            expect(estimate).to_contain_text("query1.finance.yahoo.com")
            expect(page.locator("#signatures")).to_contain_text("210 matches")
            expect(page.locator("#signatures [data-alert]").first).to_be_visible()
            with page.expect_response(lambda r: r.url.endswith("/endpoint-rules") and r.request.method=="PUT") as saved:
                estimate.get_by_role("button", name="Confirm Yahoo Finance", exact=True).click()
            result=saved.value.json()
            assert result["Services"]=={"198.51.100.2":"Yahoo Finance"} and not result.get("Watch") and not result.get("Labels")
            expect(estimate).to_contain_text("Your label · Yahoo Finance")
            page.reload()
            expect(estimate).to_contain_text("Your label · Yahoo Finance")
            page.evaluate("location.hash='alerts?country=HK'")
            expect(card).to_be_focused()
            expect(page.locator('#inbox-list')).to_have_attribute('data-highlight','HK')
            expect(page.locator('#inbox-help')).to_contain_text('Open alerts')
            card.click()
            rows = page.locator("#country-rows article")
            expect(rows).to_have_count(25)
            expect(rows.first.locator(".app-estimate")).to_contain_text("High confidence")
            expect(rows.first).to_contain_text("Your label · Yahoo Finance")
            rows.first.get_by_role("button", name="Remove service", exact=True).click()
            expect(estimate.get_by_role("button",name="Confirm Yahoo Finance")).to_be_attached()
            expect(rows.first.get_by_role("button",name="Mute IP")).to_be_visible()
            video = rows.filter(has=page.locator('[data-service="Netflix"]')).first
            video.get_by_role("button", name="Confirm Netflix", exact=True).click()
            expect(video).to_contain_text("Your label · Netflix")
            expect(rows.first).to_contain_text("Yahoo Finance")
            expect(rows.first).to_contain_text("Shared IP")
            video.get_by_role("button",name="Remove service",exact=True).click()
            expect(rows.first).to_contain_text("Confirm Yahoo Finance")
            assert page.locator("#country-case").evaluate("e=>e.scrollWidth<=e.clientWidth")
            for width in (1440, 375, 320):
                page.set_viewport_size({"width": width, "height": 800})
                scroller = page.locator("#country-case .country-scroll")
                header = page.locator("#country-case .section-title")
                before = header.bounding_box()
                assert scroller.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
                assert scroller.bounding_box()["y"] >= before["y"] + before["height"] - 1
                scroller.evaluate("el=>el.scrollTop=244")
                assert scroller.evaluate("el=>el.scrollTop") > 200
                assert header.bounding_box() == before
                assert page.locator("#country-case").evaluate("el=>el.scrollTop") == 0
                scroller.evaluate("el=>el.scrollTop=0")
            page.set_viewport_size({"width": 375, "height": 800})
            page.locator("#country-next").click()
            expect(rows.first.locator("[data-alert]")).to_have_attribute("data-alert", "packet/country/0079")
            rows.first.locator("[data-alert]").click()
            expect(page.locator("#alert-case")).to_be_visible()
            page.get_by_text("Check nearby apps", exact=True).click()
            expect(page.locator("#alert-case")).to_contain_text("192.0.2.1 · Within 30 seconds")
            page.keyboard.press("Escape")
            expect(rows.first.get_by_text("Mute IP", exact=True)).to_be_visible()
            rows.first.get_by_text("Mute domain").click()
            page.locator(".wh-confirm").get_by_text("Continue",exact=True).click()
            expect(rows.first).to_contain_text("Restore domain")
            expect(rows.nth(1)).to_contain_text("Consider muting 198.51.100.2")
            expect(rows.nth(1)).to_contain_text("Possible encrypted web or app")
            page.keyboard.press("Escape")
            page.locator('.main-nav a[href="#settings"]').click()
            page.locator("#watch-muted").click()
            expect(rows).to_have_count(1)
            expect(rows).to_contain_text("query1.finance.yahoo.com")
            rows.get_by_text("Restore alerts").click()
            expect(rows).to_have_count(0)
            page.select_option("#allow-country", "HK")
            page.fill("#allow-target", "*.example.org")
            page.locator("#country-add button").click()
            expect(page.locator("#country-case output")).to_contain_text("exact domain")
            for i, target in enumerate(["query1.finance.yahoo.com", "198.51.100.2", "2001:db8::17"]):
                page.fill("#allow-target", target.upper())
                page.locator("#country-add button").click()
                page.locator(".wh-confirm").get_by_text("Continue",exact=True).click()
                expect(rows).to_have_count(i+1)
                expect(page.locator("#country-rows")).to_contain_text("HK · " + target)
            assert page.locator("#country-case").evaluate("e=>e.scrollWidth<=e.clientWidth")
            # Backdrop closes the editor, leaving the selected page in place.
            page.mouse.click(1, 1)
            expect(page.locator("#country-case")).to_be_hidden()
            page.locator("#ad-open").click()
            page.locator("#ad-check").click()
            expect(page.locator("#ad-check-result")).to_contain_text("Passed")
            page.keyboard.press("Escape")
            page.fill("#endpoint-watch input", "EXAMPLE.ORG")
            page.locator("#endpoint-watch button").click()
            expect(page.locator("#endpoint-list")).to_contain_text("Watching · example.org")
            with page.expect_response(lambda r: r.url.endswith("/endpoint-rules") and r.request.method == "PUT") as saved:
                page.select_option("#ad-repeat", "5")
            assert saved.value.json()["AdMinutes"] == 5
            page.locator("#endpoint-list button").first.click()
            expect(page.locator("#endpoint-list")).to_be_empty()
            page.locator('.main-nav a[href="#alerts"]').click()
            card.click()
            expect(rows.first).to_contain_text("Restore IP")
            expect(rows.first).to_contain_text("Restore domain")
            rows.first.get_by_text("Restore IP").click()
            expect(rows.first).to_contain_text("Mute IP")
            expect(rows.first).to_contain_text("Restore domain")
            page.keyboard.press("Escape")
            pane = page.locator('#signatures')
            last = pane.get_by_text('Acknowledge', exact=True).last
            last.scroll_into_view_if_needed()
            before = pane.evaluate("el=>el.scrollTop")
            assert before > 500
            # The running demo can publish more alerts during a review.
            # Test the exact alert identity, independent of the inbox size.
            reviewed = last.evaluate("button=>button.form.elements.namedItem('id').value")
            assert reviewed
            last.click()
            expect(pane.locator(f'input[name="id"][value="{reviewed}"]')).to_have_count(0)
            assert pane.evaluate("el=>el.scrollTop") > before/2
            page.locator('#signatures article').filter(has=page.locator('[data-country-events="HK"]')).get_by_text('Acknowledge', exact=True).click()
            expect(card).to_have_count(0)
            page.evaluate("location.hash='alerts?country=HK'")
            expect(card).to_be_focused()
            expect(page.locator('#inbox-help')).to_contain_text('Reviewed alerts')
            expect(page.locator('[data-review-tab="history"]')).to_have_attribute('aria-pressed','true')
            assert not errors, errors
            browser.close()
            print("PASS mobile country grouping, paging, investigate, mute and restore")
    finally:
        proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=15) == 0
