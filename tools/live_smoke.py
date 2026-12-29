"""Verify the active receiver view with synthetic traffic on loopback only."""
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time
from playwright.sync_api import sync_playwright
from settings_nav import close_settings, settings_panel
from workload import batch

APP = Path(__file__).resolve().parents[1] / os.getenv("WIREHOUND_BINARY","bin/wirehound")

def main():
    with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as source:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1",0))
            addr=probe.getsockname()
        Path(tmp,"settings.toml").write_text("profile=\"heavy\"\n[server]\nrefresh_seconds=1\n")
        proc=subprocess.Popen([APP,"receive","--data-dir","data","--config","settings.toml",
            "--udp",f"127.0.0.1:{addr[1]}","--listen","127.0.0.1:0","--exporter","127.0.0.1",
            "--source-id","12","--dataset","synthetic-preview","--local-cidr","192.0.2.0/24"],
            cwd=tmp,stdout=subprocess.PIPE,text=True)
        try:
            url=proc.stdout.readline().split()[-1]
            code=proc.stdout.readline().split()[-1]
            with sync_playwright() as driver:
                browser=driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))
                page=browser.new_page(viewport={"width":375,"height":900})
                page.set_default_timeout(8000)
                errors=[]
                page.on("pageerror",lambda e: errors.append(str(e)))
                page.route("**/*",lambda route: route.continue_() if route.request.url.startswith(url) else route.abort())
                # Observe the actual scheduled poll without waiting 90 seconds.
                page.add_init_script("""{
                  const later=window.setTimeout,now=Date.now;
                  window.offset=0;Date.now=()=>now()+window.offset;
                  window.setTimeout=(fn,ms,...args)=>{
                    if(fn?.name==='update')window.pollDelay=ms;
                    return later(fn,ms,...args);
                  };
                }""")
                page.goto(url)
                page.fill("[name=code]",code)
                page.get_by_text("Sign in",exact=True).click()
                page.get_by_text("Waiting for flows",exact=True).wait_for()
                # With no records the receiver polls quickly for its first export.
                # Idle backoff only applies once the overview exists.
                source.sendto(batch(1,4,4),addr)
                page.locator('#live-overview').wait_for(state='attached',timeout=30000)
                page.evaluate('window.offset=91000')
                def check_delay(condition):
                    for _ in range(120):
                        if page.evaluate(condition):
                            return
                        page.wait_for_timeout(100)
                    raise AssertionError(condition)
                check_delay('window.pollDelay===60000')
                page.evaluate("document.dispatchEvent(new Event('wheel'))")
                check_delay('window.pollDelay>0 && window.pollDelay<60000')
                page.evaluate('window.offset=0')
                page.reload()
                # The summary refresh is throttled to 30 seconds and can defer a tick during scrolling.
                summary_timeout=48000
                page.locator('.main-nav a[href="#analytics"]').click()
                assert page.locator('#usage-period [data-min="60"]').get_attribute('aria-pressed')=='true'
                page.locator('#usage-period [data-min="1"]').click()
                page.locator('[data-counter=total]').get_by_text("6 KB",exact=True).wait_for(state="attached",timeout=summary_timeout)
                page.locator("#tab-Protocols").click()
                page.locator("[data-sort=up]").click()
                page.locator("[name=trace]").evaluate("(el)=>el.value='draft'")
                page.locator("#pause-live").click()
                source.sendto(batch(2,4,4),addr)
                time.sleep(1.5)
                assert page.locator("[data-counter=total]").inner_text()=="6 KB"
                page.locator("#pause-live").click()
                page.locator('[data-counter=total]').get_by_text("12 KB",exact=True).wait_for(state="attached",timeout=summary_timeout)
                assert page.locator("#Protocols").is_visible()
                assert page.locator("[data-sort=up]").get_attribute("aria-pressed")=="true"
                assert page.locator("[name=trace]").input_value()=="draft"
                assert page.evaluate("document.documentElement.scrollWidth")<=375
                page.goto(url+"?dataset=synthetic-preview&direction=upload")
                # Overview owns these counters. Usage refreshes its visible ranking only.
                page.locator('.main-nav a[href="#overview"]').click()
                page.locator('[data-counter=total]').wait_for(state="visible")
                assert page.locator("[data-counter=total]").inner_text()=="6 KB"
                source.sendto(batch(3,4,4),addr)
                page.locator('[data-counter=total]').get_by_text("9 KB",exact=True).wait_for(state="attached",timeout=summary_timeout)
                updates=[]
                page.on("request",lambda req: updates.append(req.url) if req.url.endswith("/api/v1/reputation") else None)
                settings_panel(page, "updates", "#review-download")
                page.locator("#review-download").click()
                assert page.get_by_text("Stay offline",exact=True).evaluate("el=>document.activeElement===el")
                page.get_by_text("Stay offline",exact=True).click()
                assert not updates
                page.locator("#local-copy").set_input_files({"name":"drop.json","mimeType":"application/json",
                    "buffer":b'{"cidr":"198.51.100.0/24"}\n{"copyright":"Example","timestamp":1700000000}'})
                page.locator("#copy-status").get_by_text("IPv4 ranges: 1").wait_for()
                close_settings(page)
                source.sendto(batch(4,4,4),addr)
                time.sleep(1)
                page.goto(url+"?dataset=synthetic-preview&direction=upload#investigate")
                page.reload()
                page.locator("#transfers").get_by_text("Spamhaus DROP match").first.wait_for(state="attached")
                assert len(updates)==1
                assert not errors,errors
                browser.close()
        finally:
            proc.send_signal(signal.SIGINT)
            assert proc.wait(timeout=15)==0
        print("Passed waiting, first export, pause/resume, retained tab, sort, draft, mobile width live direction filter, offline import, cancel and reputation match")
if __name__=="__main__":
    main()
