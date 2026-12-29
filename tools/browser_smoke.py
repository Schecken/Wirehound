"""Optional development check using Playwright and its local Chromium build."""
import os
import signal
import subprocess
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright, expect
from settings_nav import close_settings, expand_settings, settings_panel

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / os.getenv("WIREHOUND_BINARY", "bin/wirehound")
SHOTS = Path(os.getenv("WIREHOUND_SHOTS", ROOT / "logs"))


def check(page, url, code):
    requests, errors = [], []
    page.on("request", lambda req: requests.append(req.url))
    page.on("pageerror", lambda exc: errors.append(exc))
    page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(url)
               else route.abort())
    page.set_default_timeout(6000)
    page.goto(url)
    page.locator('input[name="code"]').fill(code)
    page.locator('button').click()
    total = page.locator('[data-counter="total"]')
    expect(total).to_have_text("5.5 KB")
    for width in (1280, 375):
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth") <= width
        page.screenshot(path=SHOTS / f"dashboard-{width}.png", full_page=True)
    assert not page.locator("#filters-panel").count() and page.locator("#flows").is_hidden() and page.locator("#application-intelligence").is_hidden()
    expect(page.locator("#activity-learning")).to_be_hidden()
    settings_panel(page, "monitoring", "#activity-learning")
    expect(page.locator("#ai-model")).to_contain_text("Off")
    close_settings(page)
    page.locator('.main-nav a[href="#analytics"]').click()
    page.locator("#tab-Services").click()
    page.locator("#Services").wait_for()
    page.locator("#tab-Devices").click()
    page.locator("#tab-Devices").focus()
    page.keyboard.press("ArrowRight")
    assert page.locator("#Trend").is_visible()
    page.keyboard.press("Home")
    assert page.locator("#Devices").is_visible()
    page.locator('[data-sort="up"]').click()
    assert page.locator('[data-sort="up"]').get_attribute("aria-pressed") == "true"
    page.locator("#usage-period .calendar").click()
    page.locator("input[type=datetime-local]").nth(0).fill("2026-01-01T00:00:02")
    page.locator("input[type=datetime-local]").nth(1).fill("2026-01-01T00:00:05")
    page.get_by_text("Apply range", exact=True).click()
    expect(total).to_have_text("900 B")
    page.goto(url+"?dataset=demo&scope=lan&from=2026-01-01T00:00:02Z&to=2026-01-01T00:00:05Z")
    page.locator('.main-nav a[href="#overview"]').click()
    expect(page.locator("#inventory")).to_have_count(0)
    expect(page.locator("#lan-hosts .lan-branch").first).to_be_visible()
    assert "scope=lan" in page.url and total.inner_text() == "900 B"
    page.get_by_text("Clear range").click()
    expect(total).to_have_text("5.5 KB")
    page.emulate_media(reduced_motion="reduce")
    page.locator('.main-nav a[href="#overview"]').click()
    page.locator(".map .row a").wait_for(state="visible")
    page.locator(".map .row a").focus()
    page.keyboard.press("Enter")
    page.wait_for_url("**country=Unlocated**")
    expect(total).to_have_text("5.5 KB")
    page.go_back()
    page.goto(url+"?dataset=demo&service=Streaming")
    expect(total).to_have_text("5.5 KB")
    expect(page.locator("#lan-hosts")).to_contain_text("Test TV")
    page.locator('.main-nav a[href="#alerts"]').click()
    expect(page.locator("#signatures")).to_be_visible()
    assert "Synthetic test notification" in page.locator("#alerts").inner_text()
    page.locator('#alerts a[href="#alert-options"]').click()
    expect(page.locator("#alert-options")).to_be_visible()
    settings_panel(page, "privacy", "#rules")
    expand_settings(page, "custom-rules")
    expect(page.locator(".privacy-editor")).to_have_count(3)
    severity=page.locator(".privacy-editor").first.get_by_label("Severity")
    severity.select_option("2")
    assert page.locator("#rules textarea").evaluate("e=>JSON.parse(e.value).Rules[0].Revision")==2
    severity.select_option("4")
    page.get_by_text("Dry run", exact=True).click()
    page.locator("#rules form[action='/rules'] output").get_by_text("Preview", exact=False).wait_for()
    assert "3 matches" in page.locator("#rules form[action='/rules'] output").inner_text()
    page.get_by_text("Apply locally", exact=True).click()
    page.locator("#rules form[action='/rules'] output").get_by_text("Saved", exact=False).wait_for()
    close_settings(page)
    page.reload()
    page.locator('.main-nav a[href="#alerts"]').click()
    expect(page.locator("#findings")).to_contain_text("Local-only device contacted the internet")
    page.locator(".finding button").first.click()
    expect(page.locator("#inbox-help")).to_contain_text("Review saved")
    page.locator('[data-review-tab="history"]').click()
    expect(page.locator("#findings")).to_contain_text("acknowledged")
    page.locator('#findings button[value="open"]').first.click()
    expect(page.locator("#inbox-help")).to_contain_text("Alert reopened")
    page.goto(url+"?dataset=demo&country=Unlocated&direction=download")
    expect(total).to_have_text("4 KB")
    page.goto(url+"?dataset=packets")
    expect(total).to_have_text("3.5 KB")
    page.set_viewport_size({"width": 1280, "height": 920})
    page.screenshot(path=SHOTS / "capture.png", full_page=True)
    page.locator('.main-nav a[href="#analytics"]').click()
    page.locator("#Devices a").first.click()
    page.locator("#evidence .row a").first.click()
    page.locator("#evidence .row a").first.click()
    assert "IP protocol" in page.locator("#detail").inner_text()
    assert page.locator("#evidence pre").inner_text().startswith("00000000")
    for width in (1280, 375):
        page.set_viewport_size({"width": width, "height": 920})
        assert page.evaluate("document.documentElement.scrollWidth") <= width
        page.screenshot(path=SHOTS / f"packets-{width}.png", full_page=True)
    boxes = page.locator("input[name=frame]")
    assert boxes.count() == 8
    boxes.first.check()
    boxes.nth(2).check()
    with page.expect_download() as download:
        page.get_by_text("Export selected PCAPNG").click()
    download.value.save_as(SHOTS / "selected.pcapng")
    print("Device, conversation, hex and two-frame download passed")
    if page.locator("#decode-file").count():
        page.locator("#decode-file").click()
        page.locator("#job-status").get_by_text("2 packets", exact=False).wait_for()
        assert "stream ==" in page.locator("#results").inner_text()
        page.locator("#release").click()
        print("TShark imported selection passed")
    else:
        page.locator("a[href=\"#recordings\"]").click()
    segments = page.locator(".segments input")
    segments.first.check()
    segments.nth(1).check()
    page.get_by_text("Inspect segments", exact=True).click()
    page.locator("#job-status").get_by_text("12 packets", exact=False).wait_for()
    page.locator("#results .row button").first.click()
    page.locator("#bytes").wait_for()
    checks = page.locator("#results input")
    checks.first.check()
    checks.nth(6).check()
    with page.expect_download() as ring:
        page.get_by_text("Download selected frames").click()
    ring.value.save_as(SHOTS / "ring.pcapng")
    page.locator("#release").click()
    assert page.locator("#results input").count() == 0
    print("Two closed segments, byte view, export and release passed")
    assert all(u.startswith(url) for u in requests) and not errors
    print("Chromium passed at 1280 and 375 px, filter and reset passed, zero external requests")


def main():
    SHOTS.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as root:
        subprocess.run([APP, "import", "--data-dir", "data", "--dataset", "demo",
                        "--local-cidr", "192.168.1.0/24", ROOT / "contracts/flow.ndjson"],
                       cwd=root, check=True, timeout=10)
        for command in ("eve","evidence"):
            subprocess.run([APP, command, "--data-dir", "data", "--dataset", "demo",
                            ROOT / ("contracts/"+command+".ndjson")], cwd=root, check=True)
        subprocess.run([APP,"rules","--data-dir","data","--dataset","demo","--apply",
                        "--policy",ROOT/"contracts/policy.json"],cwd=root,check=True)
        with open(Path(root) / "test.pcap", "wb") as file:
            subprocess.run(["go", "run", "./tools/demo"], cwd=ROOT, stdout=file, check=True)
        subprocess.run([APP, "open", "--data-dir", "data", "--dataset", "packets",
                        "--local-cidr", "192.168.1.0/24", "test.pcap"], cwd=root, check=True)
        subprocess.run([APP, "record", "--profile", "medium", "--segment", "6s",
                        "--data-dir", "data", "test.pcap"], cwd=root, check=True)
        proc = subprocess.Popen([APP, "serve", "--profile", "medium", "--allow-ring-export", "--data-dir", "data", "--listen", "127.0.0.1:0"],
                                cwd=root, stdout=subprocess.PIPE, text=True)
        try:
            url = proc.stdout.readline().split()[-1]
            code = proc.stdout.readline().split()[-1]
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True, executable_path=os.getenv("CHROMIUM"))
                check(browser.new_page(timezone_id="UTC"), url, code)
                browser.close()
        finally:
            proc.send_signal(signal.SIGINT)
            assert proc.wait(timeout=10) == 0
        result = subprocess.check_output([APP, "open", "--data-dir", "data", "--dataset", "roundtrip",
                                          "--local-cidr", "192.168.1.0/24", SHOTS / "selected.pcapng"], cwd=root)
        assert b'"Accepted":2' in result


if __name__ == "__main__":
    main()
