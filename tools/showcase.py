"""Capture README images solely from the standalone synthetic demonstration."""
from pathlib import Path
import os
import signal
import sys
import subprocess
from playwright.sync_api import sync_playwright, expect

def capture(panel, path, **kwargs):
    panel.evaluate("""root=>{const walk=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);let n;while(n=walk.nextNode())n.nodeValue=n.nodeValue.replaceAll('192.168.1.','192.0.2.').replaceAll('192.168.9.','198.51.100.');}""")
    panel.screenshot(path=path,**kwargs)


root = Path(__file__).resolve().parents[1]
out = root / "docs" / "showcase"
out.mkdir(exist_ok=True)
env = os.environ.copy()
env.pop("WIREHOUND_PLUGIN_CATALOG", None)
flows_only = "--flows-only" in sys.argv
proc = subprocess.Popen([os.environ.get("WIREHOUND_DEMO",root / "bin/signaturedemo"), "--profiles" if flows_only else "--showcase"], stdout=subprocess.PIPE, text=True, env=env)
try:
    url = proc.stdout.readline().split()[-1]
    code = proc.stdout.readline().split()[-1]
    assert url.startswith("http://127.0.0.1:")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.environ.get("CHROMIUM"))
        page = browser.new_page(viewport={"width": 1440, "height": 1200}, timezone_id="UTC")
        page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url) else r.abort())
        page.goto(url)
        page.fill("[name=code]", code)
        page.get_by_text("Sign in",exact=True).click()
        expect(page.locator("#live")).to_contain_text("Synthetic preview")
        if flows_only:
            page.locator('.main-nav a[href="#flows"]').click()
            page.locator('#flows [data-min="1"]').click()
            panel = page.locator("#flow-profile .traffic-profile")
            for label in ("Streaming", "Storage", "Browsing", "Meetings"):
                expect(panel).to_contain_text(label)
            page.mouse.move(1, 1)
            capture(panel,out / "flows.png", animations="disabled")
        else:
            expect(page.locator("#lan-hosts .lan-node").first).to_be_visible(timeout=25000)
            expect(page.locator(".traffic")).to_be_visible()
            page.wait_for_timeout(52000)  # Fill the one-minute chart with synthetic observations.
            page.evaluate("document.querySelector('#local').dataset.gateway='192.168.1.1'")
            page.locator("#pause-live").click()
            capture(page.locator("#live-overview"),out / "overview.png", animations="disabled")
            for name,icon,slots in [("Studio","computer",[0,1,2]),("Media","tv",[3,4,5]),("Home lab","server",[6,7,8])]:
                page.locator("#lan-group-add").click()
                page.fill("#lan-group-name", name)
                page.select_option("#lan-group-icon",icon)
                boxes=page.locator("#lan-members input")
                for i in slots:
                    if i<boxes.count():
                        boxes.nth(i).check()
                page.locator("#lan-parent").select_option(index=slots[0]+1)
                page.get_by_text("Save group", exact=True).click()
                expect(page.locator("#lan-group")).to_be_hidden()
            for name,icon in [("build-vm","vm"),("backup-vm","vm"),("lab-host","server"),("photo-vault","server"),("home-hub","router")]:
                device=page.locator("#lan-hosts .lan-node").filter(has_text=name)
                device.click(button="right")
                page.locator(f'#lan-choices [data-icon="{icon}"]').click()
                page.locator("#lan-alias button").first.click()
                expect(device).to_have_attribute("data-icon",icon)
            page.mouse.move(1, 1)
            page.locator("#lan-grid").evaluate("n=>n.scrollTop=0")
            capture(page.locator("#local"),out / "wires.png", animations="disabled")
        browser.close()
finally:
    proc.send_signal(signal.SIGINT)
    proc.wait(timeout=15)

if not flows_only:
    subprocess.run([sys.executable, __file__, "--flows-only"], check=True)
