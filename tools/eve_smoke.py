"""Exercise the optional local IDS input with synthetic loopback datagrams."""
import datetime
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

from playwright.sync_api import sync_playwright, expect
from settings_nav import close_settings, settings_panel
from workload import batch

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / os.getenv("WIREHOUND_BINARY", "bin/wirehound")


def main():
    with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as flow, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as eve:
            flow.bind(("127.0.0.1", 0))
            eve.bind(("127.0.0.1", 0))
            addr, alerts = flow.getsockname(), eve.getsockname()
        proc = subprocess.Popen([
            APP, "receive", "--data-dir", "data", "--profile", "lite",
            "--udp", f"127.0.0.1:{addr[1]}", "--listen", "127.0.0.1:0",
            "--exporter", "127.0.0.1", "--source-id", "12", "--dataset", "demo",
            "--local-cidr", "192.0.2.0/24", "--eve-syslog-port", str(alerts[1]),
        ], cwd=tmp, stdout=subprocess.PIPE, text=True)
        try:
            url = proc.stdout.readline().split()[-1]
            code = proc.stdout.readline().split()[-1]
            with sync_playwright() as driver:
                browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))
                page = browser.new_page(viewport={"width": 360, "height": 800})
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url) else r.abort())
                page.goto(url)
                page.fill("[name=code]", code)
                page.get_by_text("Sign in", exact=True).click()
                page.wait_for_selector("#settings", state="attached")
                sender.sendto(batch(1, 12, 4), addr)
                event = {"timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
                         "src_ip": "192.0.2.1", "dest_ip": "198.51.100.1", "proto": "UDP",
                         "event_type": "alert", "alert": {"signature_id": 42, "signature": "Example"}}
                sender.sendto(b"<134> sensor suricata: " + json.dumps(event).encode(), alerts)
                time.sleep(2)
                page.reload()
                expect(page.locator('[data-counter="total"]')).to_have_text("18 KB")
                settings_panel(page, "advanced", "#ids-setup")
                expect(page.locator("#eve-state")).to_contain_text("1 saved")
                page.locator("#ids-setup summary").click()
                expect(page.locator("#eve-address")).to_have_text(f"127.0.0.1:{alerts[1]}")
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
                settings_panel(page, "alerts", "#edit-watch")
                page.locator("#edit-watch").click()
                page.locator('#watch-list input[value="CN"]').check()
                page.locator("#watch-save").click()
                expect(page.locator("#watch-dialog")).not_to_be_visible()
                page.reload()
                settings_panel(page, "alerts", "#country-count")
                expect(page.locator("#country-count")).to_contain_text("1 selected · CN")
                close_settings(page)
                page.locator('.main-nav a[href="#alerts"]').click()
                expect(page.locator("#signatures")).to_contain_text("External IDS")
                # Two simultaneous views, then a conditional refresh of unchanged data.
                results = page.evaluate("""async () => {
                  const out=[];
                  for(let i=0;i<10;i++){
                    const now=performance.now();
                    const pair=await Promise.all(['rankings','inbox'].map(async panel=>{
                      const headers={'X-Wirehound-Panel':panel,'X-Wirehound-Title':'Protocols'};
                      const response=await fetch('/',{headers});
                      const body=await response.text();
                      if (!response.ok || !body.includes(panel==='rankings'?'id="Protocols"':'External IDS'))throw Error(panel);
                      headers['If-None-Match']=response.headers.get('etag');
                      if ((await fetch('/',{headers})).status!==304)throw Error('conditional');
                      return body.length;
                    }));
                    out.push([...pair,Math.round(performance.now()-now)]);
                  }
                  return [(await (await fetch('/')).text()).length,out];
                }""")
                full, pairs = results
                assert all(a + b < full for a, b, _ in pairs)
                print("PASS Lite EVE, alert-only accounting, mobile setup, conditional refresh.",
                      "Page and panel characters", full, pairs[0][:2], "max round ms", max(p[2] for p in pairs))
                browser.close()
        finally:
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=10)


if __name__ == "__main__":
    main()
