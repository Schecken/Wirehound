"""Embedded privacy timelines with a disposable monitor and synthetic retained UTC days."""
from datetime import datetime, timezone
import ast
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import zlib

from jsonschema import Draft202012Validator
from playwright.sync_api import sync_playwright, expect
from settings_smoke import signed_in, DEMO, ROOT, SHOTS
from settings_nav import settings_panel, close_settings

DATASET = "synthetic-preview"
SPEC = json.loads((ROOT / "contracts/openapi.json").read_text())
HISTORY = SPEC["paths"]["/privacy-history"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
VALIDATE = Draft202012Validator(dict(HISTORY, components=SPEC["components"]))
ARCHIVE = Draft202012Validator(dict(SPEC["components"]["schemas"]["ArchiveInfo"], components=SPEC["components"]))


def check_references():
    # The embedded provider list is a literal array. Read it without running JS.
    body = (ROOT / "web/privacy.js").read_text()
    raw = body.split("const catalogue=new Map(", 1)[1].split(");", 1)[0]
    rows = ast.literal_eval(raw)
    source = (ROOT / "internal/policy/ad-services.tsv").read_text()
    names = {line.split("\t")[2] for line in source.splitlines() if line and not line.startswith("#")}
    assert {name for name, _ in rows} == names and len(rows) == len(names)
    for _, (company, purpose, url) in rows:
        assert company.strip() and purpose.strip() and "." in url.split("/", 1)[0]
        assert "://" not in url and not any(c.isspace() for c in url)
    print(f"PASS all {len(rows)} built-in providers have a local reference and purpose")


def date(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).date().isoformat()


def save_days(path, key, device, today):
    def digest(s):
        return hashlib.sha256(s.encode()).hexdigest()

    db = sqlite3.connect(path)
    try:
        with db:
            for i in (1, 2, 3, 4, 6):
                stamp = today - i * 86400
                d = {k: device[k] for k in ("IP", "Scope", "AddressKey", "Identity")}
                if i == 4:
                    d["Identity"] = "reused-address"
                d.update(First=stamp+3, Last=stamp+21*3600, Up=400, Down=800, Resolved=800, Hours=[100]*12+[0]*12,
                         Ads={"Unity · Ads":400, "Unity · Analytics":100},
                         AdUploads={"Unity · Ads":200, "Unity · Analytics":0},
                         Apps={}, Countries={}, Ports={}, Domains={}, VPN={},
                         AdDestinations=[dict(Provider="Unity", Category="Ads", Method="HTTP Host", Domain="o.isx.unity3d.com",
                                              Up=200, Down=200, First=stamp+130, Last=stamp+134, Fields=["Language"])])
                sample = dict(Day=stamp, First=d["First"], Last=d["Last"], Devices={key:d})
                db.execute("INSERT INTO device_day VALUES(?,?,?)", (DATASET, stamp, zlib.compress(json.dumps(sample).encode())))
    finally:
        db.close()
    stamp = today - 12 * 86400
    token = digest(json.dumps(["provider-history-1", DATASET, key, device["Identity"], device["Scope"], device["IP"]],
                              separators=(",", ":")))
    saved = dict(Day=stamp, Scope=device["Scope"], IP=device["IP"], Key=token, Comparable=False, Limited=True,
                 Total=1200, Named=800, Providers=[dict(Name="Unity", Total=500, Sent=200)])
    counts = dict(Name="01:00", Upload="400", Download="800", Total="1200")
    report = dict(Date=date(stamp), Minutes=1, Total=counts, Hours=[counts], Privacy=[saved],
                  Watches=[dict(Code="HK", Hits=14, Clock=12, First=stamp+145, Last=stamp+323)])
    folder = path.parent / ("days-"+digest(DATASET))
    folder.mkdir(mode=0o700, exist_ok=True)
    target = folder / date(stamp)
    target.write_text(json.dumps(report))
    target.chmod(0o600)
    return stamp


def check_alert_shortcut(p, modal, key, device, today):
    # The Go panel test exercises eligibility and rendering. Bind today's real
    # fixture key to the same template and exercise the browser handoff twice.
    source = (ROOT / "web/index.html").read_text()
    row = next(line for line in source.splitlines() if 'data-report-key=' in line)
    row = "<button " + row.split("<button ", 1)[1].split("</button>", 1)[0] + "</button>"
    markup = []
    for stamp in (today, today - 86400):
        html = row
        for name, value in dict(Key=key, Day=stamp, IP=device["IP"], Scope=device["Scope"],
                                Count=6, Typical=2, Days=5).items():
            html = html.replace("{{$v." + name + "}}", str(value))
        assert "{{" not in html
        markup.append(html)

    def trend_panel(route):
        if route.request.headers.get("x-wirehound-panel") != "inbox":
            route.fallback()
            return
        response = route.fetch()
        target = '<section class="privacy-followup">'
        assert response.text().count(target) == 1
        route.fulfill(response=response, body=response.text().replace(target, target + "".join(markup)))

    path = p.url.split("#")[0]
    p.route(path, trend_panel)
    p.locator('.main-nav a[href="#alerts"]').click()
    panel = p.locator("#findings .privacy-followup")
    for stamp in (today, today - 86400):
        button = panel.locator(f'[data-report-key][data-report-day="{stamp}"]')
        expect(button).to_contain_text("6 providers · typically 2 across 5 days")
        button.click()
        choice = modal.get_by_label("Device", exact=True)
        if stamp == today:
            expect(choice).to_have_value(key)
            expect(modal.locator(".privacy-strip button")).to_have_count(7)
        else:
            expect(choice).to_have_value("")
            expect(modal).to_contain_text("This comparison has expired.")
        modal.get_by_role("button", name="Close").click()
    p.unroute(path, trend_panel)
    print("PASS Alerts browser handoff and expired comparison using the device fixture")


def check(p, temp):
    p.wait_for_selector("#ranges")
    settings_panel(p, "privacy", "#ad-fields")
    check = p.locator("#ad-fields")
    check.check()
    expect(check).to_be_enabled()
    close_settings(p)
    for attempt in range(24):
        sample = p.evaluate("async()=> (await fetch('/api/v1/pulse')).json()")
        if sample.get("Today"):
            data = sample["Today"]
            seen = [(k,d) for k,d in data["Devices"].items()
                    if any(v.get("Fields") for v in d.get("AdDestinations", []))]
            if seen:
                break
        p.wait_for_timeout(500)
    else:
        raise AssertionError("no synthetic field evidence within 12 seconds")
    key, device = seen[0]
    assert device["Identity"] and len(key)==64
    db = next(Path(temp).rglob("wirehound.db"))
    stamp = save_days(db, key, device, data["Day"])
    modal = p.locator("#pulse")
    check_alert_shortcut(p, modal, key, device, data["Day"])
    p.locator("#local-nav").click()
    p.locator('#network-ads [data-report="Privacy"]').click()
    expect(modal.locator(".privacy-device").first).to_contain_text("work-phone")
    services = modal.locator(".service-intelligence")
    expect(services).to_be_visible()
    services.get_by_label("Service evidence").select_option("fields")
    expect(services).to_contain_text("Advertising ID")
    search = services.get_by_role("searchbox")
    search.fill("missing.invalid")
    expect(services).to_contain_text("No retained destinations")
    search.fill("advertising id")
    expect(services.locator("summary").first).to_contain_text("Observed host")
    sensitive = modal.locator(".privacy-alert").filter(has_text="Sensitive fields").first
    expect(sensitive.locator(".action-callout")).to_be_visible()
    sensitive.click()
    expect(modal.locator(".privacy-detail:visible").first).to_contain_text("Advertising ID")
    with p.expect_response("**/api/v1/privacy-history?days=7") as reply:
        modal.locator(".privacy-device").first.click()
    api = reply.value
    assert api.ok and api.request.headers["x-wirehound-device"] == key
    history = api.json()
    VALIDATE.validate(history)
    assert len(history)==4 and all(v["Providers"][0]["Total"]==500 and v["Comparable"] for v in history)
    assert "reused-address" not in api.text() and "o.isx" not in api.text()
    panel = modal.locator(".privacy-insights")
    expect(panel).to_contain_text("1 seen before")
    expect(panel).to_contain_text("1 not seen on 4 comparable days")
    expect(panel).to_contain_text("Additional visible types")
    expect(panel).to_contain_text("Advertising ID")
    expect(panel.locator(".privacy-change")).not_to_have_count(0)
    expect(panel.locator(".privacy-change").last).not_to_contain_text("Language")
    strip = panel.locator(".privacy-strip button")
    expect(strip).to_have_count(7)
    strip.nth(2).click()
    expect(panel).to_contain_text("No named report for the same device")
    strip.nth(5).click()
    expect(panel.locator(".history-day")).to_contain_text("200 B sent")
    expect(panel.locator(".history-day")).to_contain_text("Language")
    expect(panel.locator(".history-day")).not_to_contain_text("Advertising ID")
    strip.last.click()
    for width in (320, 390, 1280):
        p.set_viewport_size({"width":width, "height":940})
        assert modal.evaluate("""d=>[d,...d.querySelectorAll('.privacy-insights,.privacy-strip,.report-scroll,.privacy-history')]
            .every(x=>x.scrollWidth<=x.clientWidth+1)""")
        panel.screenshot(path=SHOTS / f"timeline-{width}.png")
    panel.locator(".privacy-change button").filter(has_text="Unity").click()
    ref = modal.locator(".recipient-info").first
    expect(ref.locator(".action-callout")).to_contain_text("location access")
    ref.locator("summary").click()
    expect(ref.locator("code")).to_contain_text("https://unity.com/legal/")
    with p.expect_response("**/api/v1/privacy-history?days=30") as reply:
        panel.get_by_role("button",name="30 days").click()
    more = reply.value.json()
    VALIDATE.validate(more)
    assert len(more)==5 and more[-1]["Day"]==stamp and "Fields" not in more[-1]["Providers"][0]
    expect(strip).to_have_count(30)
    strip.nth(17).click()
    expect(panel.locator(".history-day")).to_contain_text("Partial list")
    p.set_viewport_size({"width":320,"height":860})
    assert panel.evaluate("d=>d.scrollWidth<=d.clientWidth+1")
    modal.get_by_role("button",name="Close").click()
    settings_panel(p,"storage","#daily-plan")
    with p.expect_response(lambda r:r.url.endswith("/api/v1/archive") and r.request.headers.get("x-wirehound-day")==date(stamp)) as response:
        p.locator("#daily-plan [data-browse]").click()
    archived = response.value
    ARCHIVE.validate(archived.json())
    assert '"Key"' not in archived.text() and '"Fields"' not in archived.text()
    report = p.locator("#daily-report")
    expect(report).to_contain_text("14 matches")
    expect(report).to_contain_text("12 possible time sync")
    report.locator(".saved-providers summary").click()
    expect(report.locator(".saved-providers")).to_contain_text("Unity")
    expect(report.locator(".saved-providers")).to_contain_text("500 B")
    assert report.evaluate("d=>d.scrollWidth<=d.clientWidth+1")
    p.locator("#daily-view").screenshot(path=SHOTS/"saved-privacy-320.png")
    p.locator('#daily-view [aria-label="Close reports"]').click()
    close_settings(p)

    def two_occupants(route):
        response = route.fetch()
        data = response.json()
        different = dict(device, Identity="second", Name="Guest")
        data["Today"]["Devices"] = {key:device,"b"*64:different}
        route.fulfill(response=response, json=data)

    def incidents(route):
        today = data["Day"]
        def service(day, category, provider, hosts, sent):
            return dict(Scope=device["Scope"], IP=device["IP"], Day=day, Category=category,
                        Provider=provider, Hosts=hosts, First=day+3600, End=day+3720,
                        Sent=sent, Received=500, Capped=False)
        sample = dict(Through=today, Limited=False, Minutes=4, Services=[
            service(today, "Identity", "ID5", [f"d{i}.id5-sync.com" for i in range(20)], 13000),
            service(today-86400, "Camera", "Lollipop", ["aoi-support-camera.s3.amazonaws.com"], 11000000)])
        route.fulfill(json=sample)

    p.route("**/api/v1/privacy-incidents?day=today", incidents, times=1)
    p.route("**/api/v1/pulse",two_occupants,times=1)
    p.locator('#network-ads [data-report="Privacy"]').click()
    choices = modal.get_by_label("Device",exact=True).locator("option")
    expect(choices.nth(1)).to_contain_text("Record 1")
    expect(choices.nth(2)).to_contain_text("Guest · Record 2")
    assert len(set(choices.all_text_contents()))==3
    panel = modal.locator(".incident-panel")
    expect(panel).to_contain_text("Shared address")
    expect(panel).to_contain_text("20 hosts")
    for width in (320, 1092):
        p.set_viewport_size({"width":width,"height":850})
        panel.screenshot(path=SHOTS / f"incident-layout-{width}.png")
        assert panel.locator(".incident-card > summary").evaluate("s=>s.scrollHeight<=s.clientHeight+1 && s.scrollWidth<=s.clientWidth+1")
    expect(panel).not_to_contain_text("Guest")
    expect(panel).to_contain_text("01:00–01:01 UTC")
    panel.locator(".incident-card > summary").click()
    expect(panel).to_contain_text("Block third-party cookies")
    expect(panel).not_to_contain_text("View device privacy")
    for width in (320, 390, 1280):
        p.set_viewport_size({"width": width, "height": 940})
        assert panel.evaluate("d=>[d,...d.querySelectorAll('summary,details')].every(x=>x.scrollWidth<=x.clientWidth+1)")
    panel.get_by_role("button", name="7 days", exact=True).click()
    panel.get_by_label("Privacy category").select_option("Camera")
    expect(panel.locator(".incident-card")).to_have_count(1)
    panel.locator(".incident-card > summary").click()
    tip = panel.locator(".incident-card > .action-callout")
    expect(tip).to_contain_text("Private Connection")
    for width in (320, 390, 1280):
        p.set_viewport_size({"width": width, "height": 940})
        expect(tip).to_be_visible()
        assert tip.evaluate("""e=>getComputedStyle(e).backgroundColor !== getComputedStyle(e.parentElement).backgroundColor &&
            parseFloat(getComputedStyle(e).paddingInlineStart)>0 && e.scrollWidth<=e.clientWidth+1 &&
            getComputedStyle(e,'::before').content.includes('Next step')""")
    expect(panel).to_contain_text("aoi-support-camera.s3.amazonaws.com")
    print("PASS incident actions, address ambiguity, host counts, UTC intervals, category filter, and responsive layout")
    modal.get_by_role("button", name="Close").click()

    def service_sources(route):
        response = route.fetch()
        current = response.json()
        stamp = current["Today"]["Day"]
        contact = dict(Provider="Google", Category="Ads", Domain="pagead2.googlesyndication.com",
                       Purpose="Probable AdSense or Google Publisher Tag", First=stamp, Last=stamp+5,
                       Up=10, Down=20)
        shown = dict(device, Ads={"Google · Ads": 90}, AdUploads={"Google · Ads": 30},
                     AdDestinations=[dict(contact, Method="HTTP Host", Fields=["Publisher ID"]),
                                     dict(contact, Method="TLS SNI"), dict(contact, Method="DNS")])
        current["Today"]["Devices"] = {key: shown}
        route.fulfill(response=response, json=current)

    p.route("**/api/v1/pulse", service_sources, times=1)
    p.locator('#network-ads [data-report="Privacy"]').click()
    search.fill("adsense")
    expect(services.locator("details")).to_have_count(3)
    expect(services).to_contain_text("Encrypted · contents unknown")
    expect(services).to_contain_text("Probable host")
    services.get_by_label("Service evidence").select_option("fields")
    expect(services.locator("details")).to_have_count(1)
    services.locator("summary").click()
    expect(services).to_contain_text("Publisher ID pattern")
    expect(modal.locator(".privacy-alert").filter(has_text="Sensitive fields")).to_have_count(0)
    for width in (320, 390, 1280):
        p.set_viewport_size({"width": width, "height": 940})
        assert services.evaluate("d=>[d,...d.querySelectorAll('summary,details')].every(x=>x.scrollWidth<=x.clientWidth+1 && x.scrollHeight<=x.clientHeight+1)")
        services.screenshot(path=SHOTS / f"services-{width}.png")
    print("PASS service evidence, encrypted and DNS limits, publisher field, responsive service cards")
    print("PASS device identity, privacy changes, domain evidence, permissions, UTC gaps, saved days and responsive views")


if __name__ == "__main__":
    check_references()
    SHOTS.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as temp, sync_playwright() as driver:
        os.environ["TMPDIR"]=temp
        browser=driver.chromium.launch(executable_path=os.environ["CHROMIUM"])
        with signed_in(browser,[DEMO,"--privacy"],ROOT) as page:
            check(page,temp)
        browser.close()
