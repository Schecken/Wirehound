"""Seed a disposable preview with more than one page of country alerts."""
import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import tempfile
import time
import zlib
from pathlib import Path
from jsonschema import Draft202012Validator
from playwright.sync_api import sync_playwright, expect
from settings_nav import close_settings, expand_settings, settings_panel

root = Path(__file__).resolve().parents[1]
contract = json.loads((root / "contracts/openapi.json").read_text())
schema = contract["paths"]["/country-groups"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
validator = Draft202012Validator(dict(schema, components=contract["components"]))


def device_history(path, today):
    """Two reviewed groups on the same day, one familiar and one absent."""
    dataset = "synthetic-preview"
    day = today - 2 * 86400

    def key(*fields):
        return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()

    db = sqlite3.connect(path)
    try:
        with db:
            for offset in range(6):
                start = day - offset * 86400
                devices = {}
                for i in (2, 3):
                    ip, mac = f"192.0.2.{i}", f"02:00:00:00:00:0{i}"
                    location = "HK" if not offset or (i == 2 and offset in (1, 4)) else "AU"
                    devices[key("lan", ip, mac)] = dict(
                        Scope="lan", IP=ip, Identity=key("lan", mac), AddressKey=key(dataset, "lan", "ip/"+ip),
                        First=start+60, Last=start+21*3600, Up=22000, Down=0,
                        Hours=[1000]*22+[0, 0], Countries={location: 22000},
                        Apps={}, Ads={}, Ports={}, Domains={}, VPN={})
                    if offset:
                        continue
                    match = f"packet/country/baseline-{i}"
                    at = (start + 15*3600 + i) * 10**9
                    hits = 42 if i == 2 else 18
                    peer = f"198.51.100.{i+10}"
                    db.execute("""INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,
                               severity,action,verdict,hits,first_ns,transport,service_port)
                               VALUES(?,?,?,'lan',?,?,9900023,1,'Country watch · HK',3,'alert','observed',?,?,'TCP',443)""",
                               (dataset, match, at, ip, peer, hits, at))
                    db.execute("INSERT INTO country_detail VALUES(?,?,?,?)",
                               (dataset, match, peer, "images.example.org" if i == 2 else "updates.example.org"))
                    db.execute("INSERT INTO alert_review VALUES(?,?,?,?,'acknowledged')", (dataset, match, at, hits))
                body = dict(Day=start, First=start+60, Last=start+21*3600, Devices=devices)
                db.execute("INSERT INTO device_day VALUES(?,?,?)", (dataset, start, zlib.compress(json.dumps(body).encode())))
    finally:
        db.close()
    return day


def time_checks(path, stamp):
    """A clock check can contact several peers. Each peer has its own first interval."""
    start = stamp // (300 * 10**9) * 300 - 1200
    db = sqlite3.connect(path)
    try:
        def insert(name, offset, hits, peer, client="192.0.2.21", *, domain="", proto="UDP",
                   reply=False, reviewed=False):
            key = f"packet/country/clock-{name}"
            at = (start+offset) * 10**9
            src, dst = (peer, client) if reply else (client, peer)
            db.execute("""INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,
                       severity,action,verdict,hits,first_ns,transport,service_port)
                       VALUES('synthetic-preview',?,?,'lan',?,?,9900023,1,'Country watch · HK',
                       3,'alert','observed',?,?,?,123)""", (key, at, src, dst, hits, at, proto))
            db.execute("INSERT INTO country_detail VALUES('synthetic-preview',?,?,?)", (key, peer, domain))
            if reviewed:
                db.execute("INSERT INTO alert_review VALUES('synthetic-preview',?,?,?,'acknowledged')",
                           (key, at, hits))

        with db:
            for i, (first, later) in enumerate(((3, 11), (3, 11), (3, 11), (3, 10), (4, 8))):
                peer = f"198.51.100.{30+i}"
                domain = f"time{i}.example.org" if i % 2 else ""
                if i == 3:
                    domain = "x.doubleclick.net"  # Traffic hint wins over a list match for this view.
                for j, (offset, n) in enumerate(((85, first-1), (85, 1), (388, later-3), (388, 3))):
                    insert(f"{i}-{j}", offset-i, n, peer, reply=j % 2 == 1, domain=domain)
            insert("history", -215, 35, "198.51.100.30", reviewed=True)
            insert("other", 598, 2, "198.51.100.30", "192.0.2.22", proto="TCP")
            insert("another-client", 671, 5, "198.51.100.31", "192.0.2.22", domain="time1.example.org")
    finally:
        db.close()


def check_disclosures(page):
    assert page.locator("#country-case .report-scroll").evaluate("el=>el.scrollWidth<=el.clientWidth+1")
    assert page.locator(".watch-route summary").evaluate_all("""items=>items.length&&items.every(e=>{
      const s=getComputedStyle(e);
      const children=[...e.children].map(child=>child.getBoundingClientRect());
      return parseFloat(s.paddingLeft)>=10 && parseFloat(s.paddingRight)>=10 &&
             e.clientHeight>=42 && e.scrollWidth<=e.clientWidth+1 &&
             children.every((r,i)=>children.slice(i+1).every(other=>
                 r.right<=other.left || r.bottom<=other.top || other.right<=r.left || other.bottom<=r.top));
    })""")


def check_time_sync(page, path, stamp, card, target):
    page.keyboard.press("Escape")
    time_checks(path, stamp)
    page.locator('[data-review-tab="open"]').click()
    page.locator("#signatures .alert-watches > summary").click()
    with page.expect_response(lambda r: "/country-groups?" in r.url and "view=open" in r.url) as response:
        card.click()
    data = response.value.json()
    validator.validate(data)
    assert (data["Hits"], data["RepeatHits"], data["Records"]) == (74, 51, 22)
    assert any(g["Provider"] and g["Port"]==123 for g in data["Groups"])
    dialog = page.locator("#country-case")
    categories = dialog.locator(".watch-category")
    expect(categories).to_have_count(2)
    sync = categories.filter(has_text="Time sync")
    expect(sync).to_have_count(1)
    expect(sync.locator(".watch-category-title")).to_contain_text("72 matches")
    expect(sync).to_contain_text("5 remote IPs")
    expect(sync).to_contain_text("51 repeats")
    expect(sync.locator(".watch-guide")).to_contain_text("UDP 123")
    expect(sync.locator(".watch-guide")).to_contain_text("time servers")
    expect(sync.locator(".watch-route")).to_have_count(6)
    expect(sync).to_contain_text("time1.example.org")
    expect(sync).to_contain_text("192.0.2.22")
    search = dialog.get_by_label("Search activity")
    picker = dialog.get_by_label("Filter activity")
    search.fill("ntp")
    expect(categories).to_have_count(1)
    search.fill("192.0.2.22")
    expect(sync.locator(".watch-category-title")).to_contain_text("5 matches")
    expect(sync).to_contain_text("0 repeats")
    search.fill("")
    picker.select_option(label="Ads & analytics")
    expect(categories).to_have_count(0)
    expect(dialog).to_contain_text("No activity matches these filters.")
    picker.select_option(label="With repeats")
    expect(sync.locator(".watch-category-title")).to_contain_text("67 matches")
    expect(sync.locator(".watch-route")).to_have_count(5)
    picker.select_option(label="Also seen in History")
    expect(sync.locator(".watch-category-title")).to_contain_text("14 matches")
    picker.select_option(label="All activity")
    first = sync.locator(".watch-route").filter(has_text="198.51.100.30")
    summary = first.locator("summary")
    expect(summary).to_contain_text("4 records")
    summary.click()
    expect(first).to_contain_text("3 initial matches")
    expect(first).to_contain_text("11 repeats")
    expect(first).to_contain_text("10 sent")
    expect(first).to_contain_text("4 received")
    expect(first).to_contain_text("Also seen in History")
    expect(dialog.locator(".watch-method")).to_contain_text("14 matches on connections seen in History")
    records = first.locator(".watch-record")
    expect(records).to_have_count(4)
    buttons = records.get_by_role("button", name="Investigate")
    expected = [f"packet/country/clock-0-{j}" for j in (3, 2, 1, 0)]
    assert buttons.evaluate_all("bs=>bs.map(b=>b.dataset.alert)") == expected
    for width in (320, 375, 390, 414, 768, 1440):
        page.set_viewport_size({"width": width, "height": 900})
        scroll = dialog.locator(".report-scroll")
        check_disclosures(page)
        boxes = buttons.evaluate_all("bs=>bs.map(b=>b.getBoundingClientRect().toJSON())")
        assert len(boxes) == 4 and len({(box["x"],box["width"]) for box in boxes})==1, (width, boxes)
        assert all(box["height"]>=44 for box in boxes)
        assert buttons.evaluate_all("""bs=>bs.every(b=>{
          const range=document.createRange();
          range.selectNodeContents(b);
          return range.getClientRects().length===1 && b.scrollWidth<=b.clientWidth+1;
        })""")
        assert records.evaluate_all("rs=>rs.every(r=>r.scrollWidth<=r.clientWidth+1)")
        if target:
            scroll.evaluate("el=>el.scrollTop=0")
            dialog.screenshot(path=f"{target}/sync-{width}.png")
            sync.evaluate("e=>e.scrollIntoView({block:'start'})")
            dialog.screenshot(path=f"{target}/records-{width}.png")
    buttons.first.click()
    expect(page.locator("#alert-case")).to_be_visible()
    expect(page.locator("#alert-case")).to_contain_text("198.51.100.30")
    page.get_by_text("Check nearby apps", exact=True).click()
    expect(page.locator("#alert-case")).to_contain_text("192.0.2.21 · Within 30 seconds")
    page.keyboard.press("Escape")
    expect(first).to_have_attribute("open", "")
    dialog.get_by_role("button", name="Time", exact=True).click()
    events = dialog.locator(".occurrence")
    expect(events).to_have_count(25)
    expect(events.first.locator("[data-alert]")).to_have_attribute("data-alert", "packet/country/0104")
    expect(dialog.locator(".note")).to_contain_text("open and reviewed")


def check_behaviour(page, path, stamp, day, target):
    """Exercise local expectations against real, changing synthetic records."""
    dialog = page.locator("#country-case")
    category = dialog.get_by_role("button", name="Category", exact=True)
    picker = dialog.get_by_label("Filter activity")
    routes = dialog.locator(".watch-route")
    storage = "wirehound.country.expected.v1"
    db = sqlite3.connect(path)

    def insert(name, at, client=3, peer=77, domain="new.example.org", reply=False, port=443):
        local, remote = f"192.0.2.{client}", f"198.51.100.{peer}"
        src, dst = (remote, local) if reply else (local, remote)
        key = "packet/country/change-" + name
        db.execute("""INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,
                   severity,action,verdict,hits,first_ns,transport,service_port)
                   VALUES('synthetic-preview',?,?,'lan',?,?,9900023,1,'Country watch · HK',
                   3,'alert','observed',1,?,?,?)""", (key, at, src, dst, at, "UDP" if port in (123,3478) else "TCP", port))
        db.execute("INSERT INTO country_detail VALUES('synthetic-preview',?,?,?)", (key, remote, domain))

    def refresh():
        with page.expect_response(lambda r: "/country-groups?" in r.url and "view=open" in r.url) as response:
            category.click()
        data = response.value.json()
        validator.validate(data)
        expect(dialog.locator(".watch-evaluation")).to_be_visible()
        return data

    def mark(route, state):
        expect(route.locator(".watch-signal")).to_have_text(state)
        route.locator("summary").click()
        route.get_by_role("button", name="Mark expected").click()
        expect(route.locator(".watch-signal")).to_have_text("Expected")
        expect(route.locator(".watch-assessment")).to_contain_text("Alerts stay on")

    def archive(*names):
        db.executemany("""INSERT INTO alert_review
                       SELECT dataset,id,at,hits,'acknowledged' FROM signature
                       WHERE dataset='synthetic-preview' AND id=?""",
                       [("packet/country/change-"+name,) for name in names])

    try:
        with db:
            insert("first", (day+16*3600)*10**9)
        data = refresh()
        assert data["Records"] == 23
        assert [g["Domain"] for g in data["Groups"] if g["Pattern"]["Comparable"]] == ["new.example.org"]
        first = routes.filter(has_text="198.51.100.30").filter(has_text="192.0.2.21")
        named = routes.filter(has_text="time1.example.org").filter(has_text="192.0.2.21").filter(has_text="198.51.100.31")
        known = routes.filter(has_text="new.example.org")
        mark(first, "Changed")  # earlier review had only sent matches
        expect(first.locator(".watch-assessment")).to_contain_text("These records only")
        mark(named, "Needs review")
        mark(known, "New")
        expect(known.locator(".watch-assessment")).to_contain_text("30 days")
        raw = page.evaluate("key=>localStorage.getItem(key)", storage)
        assert len(json.loads(raw)) == 3
        assert not any(s in raw for s in ("192.0.2.", "198.51.100.", "packet/", "example.org", "02:00:"))
        assert refresh() == data
        picker.select_option(label="Expected")
        expect(routes).to_have_count(3)
        picker.select_option(label="Exclude expected")
        expect(routes).to_have_count(5)
        picker.select_option(label="Changed")
        expect(routes).to_have_count(0)
        picker.select_option(label="All activity")
        with db:
            # One stable device, a revised anonymous sample, an altered
            # service and a different IP serving the same named site.
            insert("later", (day+17*3600)*10**9)
            db.execute("UPDATE signature SET hits=hits+1 WHERE id='packet/country/clock-0-0'")
            insert("port", stamp+600*10**9, 21, 30, "")
            insert("peer", stamp+900*10**9, 21, 81, "time1.example.org", port=123)
        refresh()
        expect(known.locator(".watch-signal")).to_have_text("Expected")
        picker.select_option(label="Changed")
        expect(routes).to_have_count(2)
        expect(dialog).to_contain_text("protocol or port")
        expect(dialog).to_contain_text("different IP")
        picker.select_option(label="Needs review")
        expect(first.locator(".watch-assessment")).to_contain_text("records you marked have changed")
        with db:
            insert("reply", (day+17*3600+1)*10**9, reply=True)
        refresh()
        expect(known.locator(".watch-signal")).to_have_text("Changed")
        known.locator("summary").click()
        expect(known.locator(".watch-assessment")).to_contain_text("Previously sent only, now both directions")
        button = known.get_by_role("button", name="Mark expected", exact=True)
        remove = known.get_by_role("button", name="Remove mark", exact=True)
        for width in (320, 390, 1440):
            page.set_viewport_size({"width": width, "height": 880})
            check_disclosures(page)
            expect(remove).to_be_visible()
            assert known.locator(".watch-assessment button").evaluate_all("""bs=>bs.length===2&&
                bs.every(b=>b.clientHeight>=42&&b.scrollWidth<=b.clientWidth+1)&&
                bs[0].getBoundingClientRect().right<=bs[1].getBoundingClientRect().left""")
            if target:
                known.evaluate("r=>r.scrollIntoView({block:'center'})")
                dialog.screenshot(path=f"{target}/behaviour-{width}.png")
        # An intervening reply cannot disappear just because the two
        # newest samples have gone back to the original direction.
        with db:
            insert("later-a", (day+17*3600+301)*10**9)
            insert("later-b", (day+17*3600+601)*10**9)
        refresh()
        expect(known.locator(".watch-signal")).to_have_text("Changed")
        known.locator("summary").click()
        expect(known.locator(".watch-assessment")).to_contain_text("Received traffic also appeared")
        button.click()
        expect(known.locator(".watch-signal")).to_have_text("Expected")
        # Only older activity remains in the Inbox after reviewing the
        # newer observations. It must not inherit their device mark.
        with db:
            archive("later", "reply", "later-a", "later-b")
        refresh()
        expect(known.locator(".watch-signal")).to_have_text("Needs review")
        known.locator("summary").click()
        expect(known.locator(".watch-assessment")).to_contain_text("predate your mark")
        remove.click()
        expect(known.locator(".watch-signal")).to_have_text("New")
        with db:
            insert("original-reply", (day+16*3600+1)*10**9, reply=True)
        refresh()
        mark(known, "New")
        with db:
            archive("first", "original-reply")
            insert("single", (day+18*3600)*10**9)
        refresh()
        expect(known.locator(".watch-signal")).to_have_text("Needs review")
        expect(known.locator(".watch-assessment")).to_contain_text("Only one interval")
        with db:
            insert("double", (day+18*3600+301)*10**9)
        refresh()
        expect(known.locator(".watch-signal")).to_have_text("Changed")
        known.locator("summary").click()
        remove.click()
        expect(known.locator(".watch-signal")).to_have_text("Needs review")
        # Expiry is honoured immediately. Opening the panel prunes only
        # expired records from valid, writable browser storage.
        page.evaluate("""key=>{
          const items=JSON.parse(localStorage.getItem(key));
          items[0].until=Date.now()-10;
          localStorage.setItem(key,JSON.stringify(items));
        }""", storage)
        refresh()
        assert len(json.loads(page.evaluate("key=>localStorage.getItem(key)", storage))) == 1
        expect(named.locator(".watch-signal")).to_have_text("Needs review")
        with db:
            insert("check", (day+18*3600+303)*10**9, peer=86, domain="", port=3478)
        refresh()
        expect(dialog.locator(".watch-guide").filter(has_text="UDP 3478")).to_contain_text("STUN")
        # Storage denial must leave all evidence and investigation usable.
        page.evaluate("""key=>{
          const get=Storage.prototype.getItem;
          Storage.prototype.getItem=function(k){
            if(k===key)throw new DOMException('Storage denied','SecurityError');
            return get.call(this,k);
          };
        }""", storage)
        refresh()
        known.locator("summary").click()
        expect(known.locator(".watch-assessment")).to_contain_text("Browser storage unavailable")
        expect(known.locator(".watch-assessment button:visible")).to_have_count(0)
        expect(known.locator("[data-alert]").first).to_be_visible()
    finally:
        db.close()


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
            path = next(Path(tmp).rglob("wirehound.db"))
            db = sqlite3.connect(path)
            stamp = time.time_ns()
            with db:
                db.execute("""INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,
                           severity,action,verdict,hits,first_ns,transport,service_port)
                           VALUES('synthetic-preview','packet/external/test',1,'lan','192.0.2.1','198.51.100.2',
                           100,1,'IDS example',3,'alert','observed',1,1,'TCP',443)""")
                for i in range(105):
                    key = f"packet/country/{i:04}"
                    at = stamp - (104-i)*300_000_000_000
                    db.execute("""INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,
                               severity,action,verdict,hits,first_ns,transport,service_port)
                               VALUES('synthetic-preview',?,?,'lan','192.0.2.1','198.51.100.2',
                               9900023,1,'Country watch · HK',3,'alert','observed',2,?,'TCP',443)""",
                               (key, at, at))
                    db.execute("INSERT INTO country_detail VALUES('synthetic-preview',?,'198.51.100.2','query1.finance.yahoo.com')", (key,))
                db.execute("UPDATE country_detail SET domain='' WHERE id='packet/country/0078'")
                db.execute("UPDATE country_detail SET domain='x.doubleclick.net' WHERE id='packet/country/0077'")
                db.execute("UPDATE country_detail SET domain='video.nflxvideo.net' WHERE id='packet/country/0103'")
                for i in range(12):
                    db.execute("INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport,service_port) VALUES('synthetic-preview',?,?,'lan','192.0.2.1','198.51.100.2',?,1,?,3,'alert','observed',1,1,'TCP',443)", (f"packet/external/{i}",stamp-i-1,101+i,f"Test {i}"))
                db.execute("UPDATE signature SET rule=550,title='Repeat' WHERE id IN ('packet/external/1','packet/external/2')")
                db.execute("UPDATE signature SET rule=551,title='Urgent',severity=1 WHERE id IN ('packet/external/3','packet/external/4')")
                for i, peer in enumerate(["198.51.100.8", "198.51.100.8", "224.0.0.22"]):
                    db.execute("""INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,
                               severity,action,verdict,hits,first_ns,transport)
                               VALUES('synthetic-preview',?,?,'lan','192.0.2.1',?,9900043,1,?,3,'alert','observed',1,1,'')""",
                               (f"packet/behavior/{i}", stamp-i-1, peer, f"Regular small uploads · every {63+i} seconds · may be a keepalive"))
                for i in range(3):
                    db.execute("""INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,
                               severity,action,verdict,hits,first_ns,transport)
                               VALUES('synthetic-preview',?,?,'lan',?,?,9900024,1,?,3,'alert','observed',1,1,'')""",
                               (f"packet/behavior/spike{i}", stamp-i-1, "192.0.2.1" if i<2 else "192.0.2.3",
                                f"198.51.100.{i+1}", f"Upload spike · {80+i} MB in 5 min"))
            db.close()
            page.locator('.main-nav a[href="#alerts"]').click()
            page.reload()
            card = page.locator('#signatures [data-country-events="HK"]')
            expect(card).to_have_count(1)
            expect(page.locator('#signatures > article .alert-level[data-priority="High priority"]')).to_have_count(2)
            routine=page.locator("#signatures .alert-routine")
            expect(routine.locator(":scope > article")).to_have_count(2)
            expect(routine.locator(":scope > summary")).to_have_text("Earlier activity")
            expect(card).not_to_be_visible()
            expect(page.locator("#signatures > article").first.locator(".alert-level")).to_have_text("High priority")
            spikes=page.locator("#signatures > article").filter(has_text="Upload spike")
            expect(spikes).to_have_count(2)
            expect(spikes.first.locator(".action-callout")).to_be_visible()
            expect(spikes.first.locator(".alert-meta")).not_to_be_visible()
            expect(page.locator("#signatures > .alert-related").filter(has_text="Upload spike")).to_have_count(1)
            routine.locator(":scope > summary").click()
            local=routine.locator(":scope > article").filter(has_text="Local network check-in")
            expect(local.locator("strong").first).to_have_text("Local network check-in · likely IGMP")
            expect(local.locator(".alert-original")).to_contain_text("every 65 seconds")
            assert "keepalive" not in local.inner_text()
            expect(local.locator(".action-callout")).to_contain_text("No action needed")
            local.locator("[data-alert]").click()
            expect(page.locator("#alert-case .action-callout")).to_be_visible()
            expect(page.locator("#alert-case strong").first).to_contain_text("Local network check-in")
            expect(page.locator("#alert-case")).not_to_contain_text("keepalive")
            page.keyboard.press("Escape")
            # A retained protocol-2 message confirms the purpose. The old
            # alert alone provides only an address hint.
            def membership(route):
                response=route.fetch()
                result=response.json()
                result["Flows"]=[dict(From="192.0.2.1",FromName="Nursery camera",To="224.0.0.22",
                    Protocol="IP 2",Bytes="40",Packets="1",Direction="upload",Summary=True,
                    Scope="lan",End=result["Event"]["At"])]
                route.fulfill(response=response,json=result)
            page.route("**/api/v1/alert-flows?*",membership,times=1)
            local.locator("[data-alert]").click()
            expect(page.locator("#alert-case strong").first).to_have_text("Nursery camera · Local network check-in (IGMP)")
            expect(page.locator("#alert-case")).to_contain_text("stay on your network")
            page.keyboard.press("Escape")
            routine.locator(":scope > summary").click()
            actions=spikes.first.locator("form > button")
            expect(actions).to_have_text(["Investigate","Acknowledge","Don’t show again","Clear"])
            expect(spikes.first.locator("summary").filter(has_text="More")).to_have_count(0)
            for width in (1366,390,320):
                page.set_viewport_size({"width":width,"height":850})
                assert actions.evaluate_all("""buttons=>buttons.every(b=>{
                    const r=b.getBoundingClientRect(),parent=b.form.getBoundingClientRect()
                    return r.height>0 && r.left>=parent.left-1 && r.right<=parent.right+1
                })""")
            page.set_viewport_size({"width":1366,"height":850})
            spikes.first.locator('[value="hide"]').click()
            expect(page.locator('#inbox-help')).to_contain_text("Repeats hidden")
            expect(page.locator("#signatures > .alert-related").filter(has_text="Upload spike")).to_have_count(0)
            page.locator('[data-review-tab="history"]').click()
            expect(page.locator(".hidden-repeats > summary")).to_be_visible()
            expect(page.locator("#signatures article").filter(has_text="Upload spike").locator("[data-alert]")).to_be_visible()
            expect(page.locator('#signatures article [value="hide"]')).to_have_count(0)
            page.locator(".hidden-repeats > summary").click()
            page.locator('.hidden-repeats [value="restore"]').click()
            expect(page.locator('#inbox-help')).to_contain_text("Restored")
            page.locator('[data-review-tab="open"]').click()
            expect(spikes).to_have_count(2)
            expect(page.locator("#signatures > h3 b")).to_have_text(str(page.locator("#signatures > article").count()))
            assert "groups" not in page.locator("#alert-count").get_attribute("title")
            assert page.evaluate("""Number(document.querySelector('#alert-count').textContent)===
                document.querySelectorAll('#signatures > .alert-event,#findings .finding').length""")
            related = page.locator("#signatures .alert-related").filter(has_text="External IDS · Repeat")
            expect(related).to_have_count(1)
            related.locator(":scope > summary").click()
            expect(related.locator("[data-alert]")).to_be_visible()
            related.locator(":scope > summary").click()
            signals=page.locator("#signatures .incident-signals").filter(has_text="External IDS · Repeat").first
            signals.locator("summary").click()
            expect(signals.locator("li").filter(has_text="External IDS · Urgent")).to_have_count(1)
            assert signals.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
            signals.locator("summary").click()
            page.locator("#signatures .alert-watches > summary").click()
            expect(card).to_be_visible()
            estimate = page.locator("#signatures article:has([data-country-events]) .app-estimate")
            expect(page.locator("#signatures article").first.locator(".alert-short")).to_contain_text("192.0.2.1")
            expect(estimate).to_contain_text("Latest · Yahoo Finance")
            expect(estimate).to_contain_text("High confidence")
            expect(estimate).to_contain_text("query1.finance.yahoo.com")
            expect(page.locator("#signatures")).to_contain_text("210 matches")
            expect(card).to_have_text("View")
            expect(page.locator("#signatures .watch-actions button")).to_have_count(1)
            category = page.locator('#country-views [data-country-view="category"]')
            chronological = page.locator('#country-views [data-country-view="time"]')
            with page.expect_response(lambda r: "/country-groups?" in r.url) as response:
                card.click()
            expect(category).to_have_attribute("aria-pressed", "true")
            expect(category).to_have_text("Category")
            expect(chronological).to_have_text("Time")
            data = response.value.json()
            validator.validate(data)
            assert data["Hits"] == 210 and data["RepeatHits"] == 202 and data["Records"] == 105
            assert len(data["Groups"]) == 4 and data["Groups"][0]["Windows"] == 102
            assert all("Baseline" not in group for group in data["Groups"])
            assert page.evaluate("async u=>(await fetch(u+'&view=history')).status",response.value.url)==400
            categories = page.locator("#country-rows .watch-category")
            routes = categories.locator(".watch-route")
            expect(categories).to_have_count(4)
            expect(routes).to_have_count(4)
            expect(page.locator(".watch-summary")).to_contain_text("202 repeats (96%)")
            expect(page.locator(".watch-days")).to_contain_text("Device history unavailable")
            assert "group" not in page.locator("#country-case").text_content().lower()
            for width in (320, 375, 1440):
                page.set_viewport_size({"width":width,"height":800})
                check_disclosures(page)
                if target:=os.getenv("WIREHOUND_SHOTS"):
                    page.locator("#country-case").screenshot(path=f"{target}/categories-{width}.png")
            if target:
                page.set_viewport_size({"width":1440,"height":2160})
                page.locator("#country-case").screenshot(path=f"{target}/country-comparison.png")
            page.set_viewport_size({"width":375,"height":800})
            search = page.locator("#country-case").get_by_label("Search activity")
            search.fill("nflxvideo.net")
            expect(categories).to_have_count(1)
            expect(categories).to_contain_text("Netflix")
            search.fill("")
            picker = page.locator("#country-case").get_by_label("Filter activity")
            picker.select_option(label="IP only")
            expect(categories).to_have_count(1)
            expect(categories).to_contain_text("Port 443")
            picker.select_option(label="Ads & analytics")
            expect(categories).to_contain_text("x.doubleclick.net")
            picker.select_option(label="With repeats")
            expect(categories).to_have_count(1)
            routes.locator("summary").click()
            expect(routes.locator(".watch-record")).to_have_count(12)
            routes.get_by_text("Show older records").click()
            expect(routes.locator(".watch-record")).to_have_count(24)
            routes.locator("[data-alert]").first.click()
            expect(page.locator("#alert-case")).to_be_visible()
            page.keyboard.press("Escape")
            chronological.click()
            expect(chronological).to_have_attribute("aria-pressed", "true")
            expect(page.locator("#country-rows article")).to_have_count(25)
            page.keyboard.press("Escape")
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
            if not card.is_visible():
                page.locator("#signatures .alert-watches > summary").click()
            card.click()
            chronological.click()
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
            settings_panel(page, "alerts", "#watch-muted")
            page.locator("#watch-muted").click()
            expect(rows).to_have_count(1)
            expect(rows).to_contain_text("query1.finance.yahoo.com")
            rows.get_by_text("Restore alerts").click()
            expect(rows).to_have_count(0)
            page.select_option("#allow-country", "HK")
            page.fill("#allow-target", "*.example.org")
            page.locator("#country-add button").click()
            expect(page.locator("#country-case output")).to_contain_text("exact domain")
            for i, exception in enumerate(["query1.finance.yahoo.com", "198.51.100.2", "2001:db8::17"]):
                page.fill("#allow-target", exception.upper())
                page.locator("#country-add button").click()
                page.locator(".wh-confirm").get_by_text("Continue",exact=True).click()
                expect(rows).to_have_count(i+1)
                expect(page.locator("#country-rows")).to_contain_text("HK · " + exception)
            assert page.locator("#country-case").evaluate("e=>e.scrollWidth<=e.clientWidth")
            # Backdrop closes the editor, leaving the selected page in place.
            page.mouse.click(1, 1)
            expect(page.locator("#country-case")).to_be_hidden()
            expect(page.locator("#watch-muted")).to_be_visible()
            settings_panel(page, "privacy", "#ad-open")
            page.locator("#ad-open").click()
            page.locator("#ad-check").click()
            expect(page.locator("#ad-check-result")).to_contain_text("Passed")
            page.keyboard.press("Escape")
            expect(page.locator("#ad-open")).to_be_visible()
            expand_settings(page, "watched-services")
            page.fill("#endpoint-watch input", "EXAMPLE.ORG")
            page.locator("#endpoint-watch button").click()
            expect(page.locator("#endpoint-list")).to_contain_text("Watching · example.org")
            with page.expect_response(lambda r: r.url.endswith("/endpoint-rules") and r.request.method == "PUT") as saved:
                page.select_option("#ad-repeat", "5")
            assert saved.value.json()["AdMinutes"] == 5
            page.locator("#endpoint-list button").first.click()
            expect(page.locator("#endpoint-list")).to_be_empty()
            close_settings(page)
            page.locator('.main-nav a[href="#alerts"]').click()
            if not card.is_visible():
                page.locator("#signatures .alert-watches > summary").click()
            card.click()
            chronological.click()
            expect(rows.first).to_contain_text("Restore IP")
            expect(rows.first).to_contain_text("Restore domain")
            rows.first.get_by_text("Restore IP").click()
            expect(rows.first).to_contain_text("Mute IP")
            expect(rows.first).to_contain_text("Restore domain")
            page.keyboard.press("Escape")
            pane = page.locator('#signatures')
            last = pane.locator(':scope > article').get_by_text('Acknowledge', exact=True).last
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
            if not card.is_visible():
                page.locator("#signatures .alert-watches > summary").click()
            card.click()
            expect(page.locator(".watch-summary")).to_contain_text("History")
            expect(categories).to_have_count(4)
            day = device_history(path, stamp // 10**9 // 86400 * 86400)
            with page.expect_response(lambda r: "/country-groups?" in r.url) as response:
                category.click()
            history = response.value.json()
            validator.validate(history)
            assert all("Pattern" not in group for group in history["Groups"])
            expect(page.locator(".watch-assessment")).to_have_count(0)
            assert history["Records"] == 107 and history["Hits"] == 270 and history["RepeatHits"] == 202
            assert [g["Baseline"] for g in history["Groups"] if "Baseline" in g] == [
                {"Day": day, "Days": 5, "Seen": 2}, {"Day": day, "Days": 5, "Seen": 0}]
            assert not any(field in response.value.text() for field in ("Identity", "AddressKey", "02:00:00:00:"))
            expect(page.locator(".watch-days")).to_contain_text("1 seen · 1 unseen · 4 unavailable")
            expect(page.locator(".watch-summary")).to_contain_text("202 repeats (75%)")
            for width in (320, 375, 1440):
                page.set_viewport_size({"width": width, "height": 800 if width < 1000 else 1480})
                assert page.locator("#country-case .report-scroll").evaluate("el=>el.scrollWidth<=el.clientWidth+1")
                if target:
                    page.locator("#country-case").screenshot(path=f"{target}/prior-days-{width}.png")
            page.set_viewport_size({"width": 320, "height": 800})
            picker.select_option(label="Seen on prior days")
            expect(routes).to_have_count(1)
            routes.locator("summary").click()
            expect(routes).to_contain_text("HK seen on 2 of 5 prior days")
            expect(routes).to_contain_text("images.example.org")
            search.fill("updates")
            expect(routes).to_have_count(0)
            picker.select_option(label="Unseen on prior days")
            expect(routes).to_have_count(1)
            routes.locator("summary").click()
            expect(routes).to_contain_text("HK unseen on 5 prior days")
            expect(routes).to_contain_text(time.strftime("%Y-%m-%d UTC", time.gmtime(day)))
            expect(routes.locator("[data-alert]")).to_be_visible()
            assert page.locator("#country-case .report-scroll").evaluate("el=>el.scrollWidth<=el.clientWidth+1")
            search.fill("")
            picker.select_option(label="History unavailable")
            expect(routes).to_have_count(4)
            expect(routes.first).to_contain_text("Device history unavailable")
            expect(page.locator(".watch-result")).to_contain_text("210 matches")
            page.locator(".watch-method summary").click()
            expect(page.locator(".watch-method")).to_contain_text("later 5-minute intervals")
            check_time_sync(page, path, stamp, card, target)
            check_behaviour(page, path, stamp, day, target)
            assert not errors, errors
            browser.close()
            print("PASS country categories, behaviour, clock checks, paging, investigation and exceptions from 320 to 1440 px")
    finally:
        proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=15) == 0
