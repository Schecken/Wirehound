"""Exercise the device editor on loopback. All name requests are intercepted."""
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
from urllib.parse import urlsplit, parse_qs

from playwright.sync_api import expect, sync_playwright

root = Path(__file__).resolve().parents[1]
shots = os.environ.get("WIREHOUND_SHOTS")
vendor = "Synology Incorporated"


def device(scope, name, icon, evidence, **extras):
    address = "192.168.1.52"
    raw = json.dumps(["synthetic-preview", scope, "ip/" + address], separators=(",", ":"))
    key = hashlib.sha256(raw.encode()).hexdigest()
    return dict(Address=address, Scope=scope, Name=name, Icon=icon, Evidence=evidence,
                AddressKey=key, IconKey=key, Hardware=True, Manual=False, Active=True, **extras)


nas = device("lan", "", "server", "Possible server · manufacturer hint · MAC vendor · " + vendor, Manufacturer=vendor)
other = device("lab", "", "device", "Generic device · no clear local evidence")
printer = device("print", "studio.local", "printer", "Observed service advertisement · mDNS printer")


def exercise(page, url, code):
    errors, lookups, writes, waiting = [], [], [], []
    replies = {"PTR": (404, ""), "mDNS": (404, "")}
    live = True
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(7000)

    def guard(route):
        request = route.request
        link = urlsplit(request.url)
        if link.netloc != urlsplit(url).netloc or link.scheme != "http":
            errors.append("external request")
            return route.abort()
        if link.path == "/api/v1/local":
            original = route.fetch()
            data = original.json()
            data["Hosts"] = [dict(h, LastSeen=data["AsOf"]) for h in (nas, other, printer)]
            data["Peers"] = []
            data["Live"] = live
            return route.fulfill(response=original, json=data)
        if link.path == "/api/v1/hostname":
            method = request.headers.get("x-wirehound-lookup")
            lookups.append((method, parse_qs(link.query)["key"][0]))
            status, body = replies[method]
            if status is None:
                waiting.append(route)
                return
            if status == "offline":
                return route.abort()
            return route.fulfill(status=status, content_type="text/plain", body=body)
        if link.path == "/api/v1/workspace" and request.method == "PUT":
            writes.append(request.post_data_json)
        route.continue_()

    page.route("**/*", guard)
    page.goto(url)
    page.fill("[name=code]", code)
    page.get_by_text("Sign in", exact=True).click()
    picker = page.locator("#lan-picker")
    field = picker.locator("#lan-name")
    find = picker.get_by_role("button", name="Find name", exact=True)
    hint = picker.locator("#lan-lookup-hint")
    output = picker.locator("output")

    def node(host):
        key = json.dumps([host["Scope"], host["Address"]], separators=(",", ":"))
        return page.locator(f".lan-node[data-key='{key}']")

    def edit(host):
        node(host).click(button="right")
        expect(picker).to_be_visible()

    def close():
        page.locator("#lan-close").click()
        expect(picker).to_be_hidden()

    def snapshot(name):
        if shots:
            picker.screenshot(path=Path(shots) / (name + ".png"))

    expect(node(nas)).to_be_visible()
    assert vendor in node(nas).get_attribute("title")
    edit(nas)
    expect(picker).to_contain_text(vendor)
    expect(field).to_have_value("")
    expect(picker.locator("#lan-selection")).to_contain_text("Automatic · Server")
    assert not lookups and not writes
    expect(picker.locator("#lan-use-label, #lan-ask")).to_have_count(0)
    expect(picker.locator(".lan-identity button")).to_have_count(1)
    expect(hint).to_contain_text("asks this device")
    expect(find).to_have_attribute("aria-describedby", "lan-lookup-hint")
    expect(picker.locator("#lan-reset-name")).to_be_hidden()
    snapshot("desktop")

    def search(host, message, methods=("PTR", "mDNS")):
        start = len(lookups)
        find.click()
        expect(output).to_contain_text(message)
        expect(find).to_be_enabled()
        assert lookups[start:] == [(method, host["IconKey"]) for method in methods]

    search(nas, "Manufacturer only")
    expect(field).to_have_value(vendor)
    assert not writes
    for width, height in [(320, 640), (375, 760), (390, 844), (768, 920), (1440, 980)]:
        page.set_viewport_size(dict(width=width, height=height))
        assert picker.evaluate("d=>d.scrollWidth<=d.clientWidth+1 && d.scrollTop===0")
        assert output.evaluate("o=>o.getBoundingClientRect().bottom<=o.closest('dialog').getBoundingClientRect().bottom")
        snapshot("no-reply-" + str(width))
        bad = picker.locator("button:visible").evaluate_all("""bs=>bs.filter(
            b=>b.getBoundingClientRect().height<44 || b.scrollWidth>b.clientWidth+1
        ).map(b=>[b.innerText,b.clientWidth,b.scrollWidth,b.getBoundingClientRect().height])""")
        assert not bad, (width, bad)
    page.set_viewport_size(dict(width=1280, height=920))
    field.fill("")
    for status, message in [(429, "two seconds"), (409, "Refresh the live diagram"),
                            (403, "Lookup unavailable"), (401, "Lookup unavailable"),
                            ("offline", "Could not reach Wirehound")]:
        replies["PTR"] = (status, "")
        search(nas, message, ("PTR",))
        expect(field).to_have_value("")
    replies["PTR"] = (404, "")
    for status, message in [(403, "monitored LAN"), (429, "two seconds"), (503, "Lookup unavailable")]:
        replies["mDNS"] = (status, "")
        search(nas, message)
        expect(field).to_have_value("")

    # A miss after the editor closes must never launch the next request.
    def delay(method):
        replies["PTR"] = (404, "")
        replies[method] = (None, "")
        with page.expect_event("request", predicate=lambda r: r.headers.get("x-wirehound-lookup") == method):
            find.click()
        expect(picker.locator("#lan-hostname")).to_be_disabled()
        assert len(waiting) == 1
        assert lookups[-1] == (method, nas["IconKey"])

    def finish_late(status):
        count = len(lookups)
        waiting.pop().fulfill(status=status, content_type="text/plain", body="stale-name")
        page.evaluate("()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))")
        assert len(lookups) == count

    for method, status in [("PTR", 404), ("mDNS", 200), ("mDNS", 404)]:
        delay(method)
        field.fill("Keep my draft")
        finish_late(status)
        expect(field).to_have_value("Keep my draft")
        expect(find).to_be_enabled()
        expect(output).to_be_empty()
        field.fill("")
    delay("PTR")
    close()
    edit(other)
    finish_late(404)
    expect(field).to_have_value("")
    expect(picker).not_to_contain_text(vendor)
    expect(output).to_be_empty()
    replies.update(PTR=(404, ""), mDNS=(404, ""))
    search(other, "No name found")
    expect(field).to_have_value("")
    field.fill("My own name")
    replies["PTR"] = (200, "My own name")
    search(other, "Local DNS", ("PTR",))
    replies["PTR"] = (200, "workstation.lan")
    search(other, "workstation.lan", ("PTR",))
    expect(field).to_have_value("My own name")
    field.fill("")
    search(other, "Local DNS", ("PTR",))
    expect(field).to_have_value("workstation.lan")
    close()

    # A diagram name wins immediately. It needs no DNS query.
    edit(printer)
    expect(picker).to_contain_text("studio.local")
    expect(hint).to_be_hidden()
    assert not find.get_attribute("aria-describedby")
    search(printer, "Diagram name", ())
    expect(field).to_have_value("studio.local")
    close()
    for status, reply in [(404, ""), (503, ""), (200, "Unknown"), (200, "x" * 49)]:
        edit(nas)
        replies.update(PTR=(status, reply), mDNS=(200, "storage.local"))
        search(nas, "Reported by device")
        expect(field).to_have_value("storage.local")
        assert not writes
        close()

    # No active calls in a historical view, even with a live shared workspace.
    live = False
    page.reload()
    edit(nas)
    expect(hint).to_be_hidden()
    assert not find.get_attribute("aria-describedby")
    search(nas, "Manufacturer only", ())
    expect(field).to_have_value(vendor)
    close()
    edit(other)
    expect(find).to_be_hidden()
    close()
    live = True
    page.reload()
    edit(nas)
    expect(field).to_have_value("")
    replies.update(PTR=(404, ""), mDNS=(404, ""))
    search(nas, "Manufacturer only")
    expect(field).to_have_value(vendor)
    field.fill("Office storage")
    picker.locator("[data-icon=computer]").click()
    expect(picker.locator("#lan-selection")).to_have_text("Computer")
    assert not writes
    picker.get_by_role("button", name="Save device").click()
    expect(picker).to_be_hidden()
    assert len(writes) == 1 and writes[0]["devices"] == {
        nas["IconKey"]: {"name": "Office storage", "icon": "computer"}}
    page.reload()
    expect(node(nas)).to_contain_text("Office storage")
    expect(node(nas)).to_have_attribute("data-icon", "computer")
    assert vendor in node(nas).get_attribute("title")
    expect(node(other)).not_to_contain_text("Office storage")
    node(nas).click()
    expect(page.locator('[data-key="inspect-hour"]')).to_have_attribute("aria-pressed", "true")
    page.locator("#lan-detail .lan-edit").click()
    expect(field).to_have_value("Office storage")
    expect(picker).to_contain_text(vendor)
    replies["PTR"] = (200, "Office storage")
    search(nas, "Local DNS", ("PTR",))
    replies["PTR"] = (200, "storage.lan")
    search(nas, "storage.lan", ("PTR",))
    expect(field).to_have_value("Office storage")
    assert len(writes) == 1
    picker.locator("[data-icon=auto]").click()
    picker.get_by_role("button", name="Save device").click()
    expect(node(nas)).to_have_attribute("data-icon", "server")
    edit(nas)
    picker.locator("[data-icon=phone]").click()
    picker.locator("#lan-reset-name").click()
    expect(node(nas)).not_to_contain_text("Office storage")
    assert len(writes) == 3 and not writes[-1]["devices"]
    assert not errors, errors
    print("PASS one-click name sources, observed and offline, PTR and direct mDNS order, vendor, cancellation, scoped drafts, mobile, save and reset")


with tempfile.TemporaryDirectory() as tmp:
    server = subprocess.Popen([os.environ.get("WIREHOUND_DEMO", root / "bin/signaturedemo")],
                              cwd=root, env=dict(os.environ, TMPDIR=tmp), stdout=subprocess.PIPE, text=True)
    try:
        url = server.stdout.readline().split()[-1]
        code = server.stdout.readline().split()[-1]
        assert urlsplit(url).hostname == "127.0.0.1"
        with sync_playwright() as driver:
            browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))
            page = browser.new_page(viewport={"width": 1280, "height": 920})
            exercise(page, url, code)
            browser.close()
    finally:
        server.send_signal(signal.SIGINT)
        server.wait(timeout=12)
