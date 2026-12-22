"""Synthetic multi-hour playback without a receiver or external requests."""
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile

from playwright.sync_api import sync_playwright, expect

root = Path(__file__).resolve().parents[1]
app = root / os.getenv("WIREHOUND_BINARY", "bin/wirehound")
with tempfile.TemporaryDirectory() as folder:
    template = json.loads((root/"contracts/flow.ndjson").read_text().splitlines()[0])
    with (Path(folder)/"hours.ndjson").open("w") as output:
        for i in range(3):
            stamp = f"2026-01-01T0{i}:00:01Z"
            row = dict(template, observation_id=str(i), generation=str(i), counter_kind="delta",
                       start=stamp, event_time=stamp, received_time=stamp,
                       bytes=str((i+1)*600), final=True)
            print(json.dumps(row), file=output)
    subprocess.run([app,"import","--data-dir","data","--dataset","demo",
                    "--local-cidr","192.168.1.0/24","hours.ndjson"], cwd=folder,check=True)
    process = subprocess.Popen([app,"serve","--data-dir","data","--listen","127.0.0.1:0"],
                               cwd=folder, text=True,stdout=subprocess.PIPE)
    try:
        url = process.stdout.readline().split()[-1]
        code = process.stdout.readline().split()[-1]
        with sync_playwright() as driver:
            browser=driver.chromium.launch()
            page=browser.new_page(timezone_id="UTC",viewport={"width":375,"height":812})
            page.set_default_timeout(7000)
            errors=[]
            page.on("pageerror",lambda e: errors.append(str(e)))
            page.route("**/*",lambda r:r.continue_() if r.request.url.startswith(url) else r.abort())
            page.goto(url)
            page.fill("[name=code]",code)
            page.locator("button").click()
            page.locator('.main-nav a[href="#analytics"]').click()
            page.locator("#tab-Trend").click()
            link=page.locator("#playback a")
            expect(link).to_contain_text("02:00 UTC")
            page.locator("#playback button").click()
            expect(link).to_contain_text("00:00 UTC")
            expect(link).to_contain_text("01:00 UTC")
            page.locator("#playback button").click()
            link.click()
            expect(page.locator('[data-counter="total"]')).to_have_text("1.2 KB")
            assert not errors, errors
            browser.close()
            print("PASS three hours, play, pause, selected 1200 bytes")
    finally:
        process.send_signal(signal.SIGINT)
        assert process.wait(timeout=15)==0
