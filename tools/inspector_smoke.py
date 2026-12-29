"""Exercise Inspector snapshots with a real loopback receiver and synthetic traffic."""
import json
import os
import struct
from pathlib import Path
import sqlite3
import signal
import socket
import subprocess
import tempfile
import time
from jsonschema import Draft202012Validator
from playwright.sync_api import sync_playwright, expect
from workload import APP, batch

contract=json.loads((Path(__file__).resolve().parents[1]/"contracts/openapi.json").read_text())
schema=contract["paths"]["/inspector"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
validator=Draft202012Validator(dict(schema,components=contract["components"]))

with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sender:
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1",0))
        addr=probe.getsockname()
    process=subprocess.Popen([os.environ.get("WIREHOUND_BINARY",APP),"receive","--data-dir","data","--profile","heavy",
        "--udp",f"127.0.0.1:{addr[1]}","--listen","127.0.0.1:0","--exporter","127.0.0.1",
        "--source-id","12","--dataset","test","--local-cidr","192.0.2.0/24"],
        cwd=tmp,stdout=subprocess.PIPE,text=True)
    try:
        url=process.stdout.readline().split()[-1]
        code=process.stdout.readline().split()[-1]
        # Send before browser startup so even a slow launch can catch the
        # first checkpoint. Re-use the same datagram if the socket is starting.
        payload=bytearray(batch(1,4,4))
        exported=int(time.time())-360  # Use a closed five-minute bucket.
        struct.pack_into("!I",payload,8,exported)
        with sqlite3.connect(Path(tmp, "data/wirehound.db")) as db:
            for attempt in range(100):
                if attempt % 10 == 0:
                    sender.sendto(payload,addr)
                if db.execute("SELECT count(DISTINCT local_addr) FROM contribution WHERE dataset='test'").fetchone()[0] == 4:
                    break
                time.sleep(.05)
            # Give the synthetic inspector sample an endpoint before scanning.
            assert db.execute("UPDATE contribution SET domain='monetization-sdk.chartboost.com' WHERE dataset='test'").rowcount == 4
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=os.getenv("CHROMIUM"))
            page=browser.new_page()
            page.set_default_timeout(9000)
            errors=[]
            page.on('pageerror',lambda e:errors.append(str(e)))
            page.route("**/*",lambda route: route.continue_() if route.request.url.startswith(url) else route.abort())
            page.goto(url)
            page.fill("[name=code]",code)
            page.get_by_text("Sign in",exact=True).click()
            panel=page.locator('#lan-detail')
            expect(panel).to_be_visible()
            expect(page.locator("#ad-fields")).to_have_count(0)
            # Check the standalone receiver before relying on the demo. The
            # synthetic label inserted into contributions above cannot backfill
            # the original receiver's daily evidence.
            selected="Today"
            for suffix in ("", "?history=1"):
                response=page.request.get(url.rstrip("/")+"/api/v1/pulse"+suffix,timeout=9000)
                assert response.ok, response.status
                report=response.json()
                assert "AdFieldCheck" not in report
                selected="Today" if report.get("Today") else "Yesterday"
                day=report[selected]
                assert day["Day"]==exported//86400*86400
                devices=list(day["Devices"].values())
                assert len(devices)==4 and sum(d["Up"]+d["Down"] for d in devices)==6000
                assert sum(d["NameCoverage"]["OtherUDP"] for d in devices)==6000
                assert all(not d["Identity"] and not d["Resolved"] and not d["Ads"] for d in devices)
            page.locator("#daily-launch").click()
            daily=page.locator("#pulse")
            if selected=="Yesterday":
                daily.get_by_role("button",name="Yesterday",exact=True).click()
            daily.get_by_role("button",name="Privacy",exact=True).click()
            expect(daily).to_contain_text("Tracking activity is unknown")
            daily.locator(".privacy-names summary").click()
            expect(daily.locator(".privacy-names")).to_contain_text("Other UDP")
            expect(daily.locator(".privacy-names")).to_contain_text("6 KB · 100.0%")
            daily.get_by_role("button",name="Close",exact=True).click()
            def period(label):
                panel.get_by_role("button",name=label,exact=True).click()
            for w in (1440,375,320):
                page.set_viewport_size(dict(width=w,height=820))
                # A repeat in the same browser is served from the report cache.
                if w!=1440:
                    page.reload()
                    page.wait_for_selector('.inspector-ranges')
                network=page.locator("#network-ads")
                expect(network.locator(".ad-visibility")).to_contain_text("100.0% checked by hostname")
                expect(network.locator(".ad-totals")).to_contain_text("1 provider · 1 domain")
                expect(network.locator(".ad-grid").first).to_contain_text("Chartboost")
                network.locator(".ad-domains summary").click()
                expect(network.locator(".ad-domains")).to_contain_text("monetization-sdk.chartboost.com")
                expect(network.locator(".ad-domains")).to_contain_text("In-app ad monetization SDK")
                expect(network.locator(".ad-domains")).to_contain_text("sent · ↓")
                expect(network.locator(".ad-domains")).to_contain_text("received")
                assert network.evaluate("p=>p.scrollWidth<=p.clientWidth+1")
                if target:=os.getenv("WIREHOUND_SHOTS"):
                    network.screenshot(path=f"{target}/network-ads-{w}.png")
                for label in ['Last day','Last week','Last 30 days']:
                    with page.expect_response(lambda r:'summary=1' in r.url and r.status==200) as summary:
                        period(label)
                    validator.validate(summary.value.json())
                    expect(panel.locator('.explore-total')).to_contain_text('6.0 KB')
                    expect(panel.locator('.inspector-chart')).to_be_visible()
                    expect(panel.get_by_role('button',name='Load apps',exact=False)).to_have_count(0)
                    expect(panel).to_contain_text('Apps & sites')
                period('Last hour')
                expect(panel.locator('.explore-total')).to_contain_text('6.0 KB')
                period('Last minute')
                page.locator('.lan-branch .lan-node').first.click()
                expect(panel).to_contain_text('IP address')
                for label in ['Last hour','Last day','Last week','Last 30 days']:
                    with page.expect_response(lambda r:'/api/v1/inspector?' in r.url and r.status==200) as response:
                        period(label)
                    validator.validate(response.value.json())
                    expect(panel.locator('.explore-total')).to_contain_text('1.5 KB')
                    expect(panel).to_contain_text('Partial coverage')
                    contacts=panel.locator('.ad-contacts')
                    contacts.locator('summary').click()
                    expect(contacts).to_contain_text('Chartboost')
                    expect(contacts.locator(".ad-site")).to_contain_text("In-app ad monetization SDK")
                    expect(contacts.locator(".ad-site")).to_contain_text("sent · ↓")
                    expect(contacts.locator(".ad-site")).to_contain_text("received")
                    assert contacts.locator("summary").evaluate("""s=>s.scrollHeight<=s.clientHeight+1 &&
                        [...s.children].every(c=>c.getBoundingClientRect().bottom<=s.getBoundingClientRect().bottom+1)""")
                    assert contacts.evaluate("s=>s.scrollWidth<=s.clientWidth+1")
                    expect(contacts).to_contain_text("100.0% checked by hostname")
                    expect(panel.locator(".probable-providers")).to_have_count(0)
                    result=response.value.json()
                    assert result['AdCheckedBytes']==result['HostnameBytes']==result['Usage']['Total']
                    assert result['WireGuardBytes']==result['WireGuardNamed']=='0'
                    ad=result['AdContacts']
                    assert ad['Domains']==ad['ProviderCount']==1
                    assert ad['Providers'][0]['TopDomains']==['monetization-sdk.chartboost.com']
                    assert all(ad['Providers'][0][k]==ad[k] for k in ('Upload','Download','Total'))
                    dest=ad["Providers"][0]["Destinations"][0]
                    assert dest==ad["Top"][0] and dest["Domain"]=="monetization-sdk.chartboost.com"
                    assert dest["Purpose"]=="In-app ad monetization SDK"
                    assert all(dest[k]==ad[k] for k in ("Upload","Download","Total"))
                    if label=="Last hour":
                        if target:
                            contacts.screenshot(path=f"{target}/inspector-ads-{w}.png")
                        address=contacts.locator("[data-report=Privacy]")
                        ip=address.get_attribute("data-ip")
                        address.click()
                        if selected=="Today":
                            expect(daily.get_by_label("Device",exact=True).locator("option:checked")).to_contain_text(ip)
                        else:
                            expect(daily).to_contain_text("No daily sample for this address today")
                        daily.get_by_role("button",name="Close",exact=True).click()
                    panel.locator('.inspector-chart').click()
                    assert panel.evaluate('p=>p.querySelector(".inspector-chart").clientWidth>=p.clientWidth*0.95')
                    assert panel.evaluate('p=>p.scrollWidth<=p.clientWidth+1 && [...p.querySelectorAll(".inspector-ranges button")].every(b=>b.clientHeight>=42 && b.scrollWidth<=b.clientWidth+1)')
                    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
                period('Last minute')
                page.locator('#lan-clear').click()
                expect(panel).to_contain_text('Explore the network')
            panel.locator(".calendar").click()
            with page.expect_response(lambda r:"/api/v1/inspector?" in r.url and "span=window" in r.url and r.status==200) as custom:
                page.get_by_text("Apply range",exact=True).click()
            validator.validate(custom.value.json())
            assert custom.value.json()["WindowMinutes"]==60
            expect(panel.locator(".inspector-caption")).to_contain_text("Custom range")
            # The receiver must persist without needing a graceful shutdown.
            with sqlite3.connect(Path(tmp, "data/wirehound.db")) as db:
                for _ in range(140):
                    if db.execute("SELECT count(*) FROM device_day WHERE dataset='test' AND day=?", (day["Day"],)).fetchone()[0]:
                        break
                    time.sleep(.05)
                else:
                    raise AssertionError("No periodic NetFlow checkpoint")
            # The server-rendered report measures the same interval. Only
            # observed sites outside WireGuard enter the provider denominator.
            with sqlite3.connect(Path(tmp, "data/wirehound.db")) as db:
                devices=db.execute("SELECT DISTINCT local_addr FROM contribution WHERE dataset='test' ORDER BY local_addr").fetchall()
                assert len(devices)==4
                for i,(addr,) in enumerate(devices[:3]):
                    db.execute("UPDATE contribution SET domain=?, service='WireGuard', proto='UDP' WHERE local_addr=?",("vpn.example" if i==0 else "Unknown",addr))
            for width in [320,1280]:
                page.set_viewport_size(dict(width=width,height=820))
                page.goto(url)
                expect(network.locator(".ad-visibility")).to_contain_text("100.0% checked by hostname outside WireGuard")
                expect(network.locator(".name-context")).to_contain_text("75.0% of all traffic")
                expect(network.locator(".name-context")).to_contain_text("Other Internet traffic")
                assert network.evaluate("n=>n.scrollWidth<=n.clientWidth+1")
                if target:
                    network.screenshot(path=f"{target}/vpn-{width}.png")
            # Exercise the focused branch independently of report caching.
            def mixed(route):
                r=route.fetch()
                if r.status!=200 or "summary=1" in route.request.url:
                    route.fulfill(response=r)
                    return
                report=r.json()
                assert report["Usage"]["Total"]=="1500"
                report.pop("AdContacts",None)
                report.update(HostnameBytes="300",AdCheckedBytes="200",WireGuardBytes="1100",WireGuardNamed="100")
                sent=140 if report["Usage"]["Upload"]=="1500" else 0
                report["ProbableProviders"]=dict(Unnamed=200,Limited=True,Rows=[
                    dict(Provider="OpenAI",Confidence="moderate",Upload=sent,Download=140-sent)])
                validator.validate(report)
                route.fulfill(response=r,json=report)
            page.route("**/api/v1/inspector?**",mixed)
            page.set_viewport_size(dict(width=320,height=820))
            page.locator('.lan-branch .lan-node').first.click()
            period('Last hour')
            box=panel.locator('.ad-contacts')
            box.locator("summary").click()
            expect(box.locator(".ad-tunnel")).to_contain_text("73.3% of traffic")
            expect(box.locator("summary")).to_contain_text("50.0% checked by hostname outside WireGuard")
            expect(box).not_to_contain_text("exceeded the provider report limit")
            expect(box).not_to_contain_text("OpenAI")
            assert box.evaluate("b=>b.scrollWidth<=b.clientWidth+1")
            estimates=panel.locator(".probable-providers")
            for part in ("140 B estimated","Partial sample · 200 B","60 B without an estimate","OpenAI",
                         "Moderate confidence","sent","received"):
                expect(estimates).to_contain_text(part)
            estimates.locator(".probable-help summary").press("Enter")
            expect(estimates.locator(".probable-help small").first).to_be_visible()
            expect(estimates).to_contain_text("five-minute window")
            for w in (320,375,1440):
                page.set_viewport_size(dict(width=w,height=820))
                assert estimates.evaluate("e=>[e,...e.querySelectorAll('*')].every(x=>x.scrollWidth<=x.clientWidth+1)")
                assert panel.evaluate("p=>p.scrollWidth<=p.clientWidth+1")
                if target:
                    estimates.screenshot(path=f"{target}/inspector-probable-{w}.png")
            period("Last minute")
            expect(estimates).to_have_count(0)
            assert not errors,errors
            browser.close()
            print('PASS standalone NetFlow daily privacy, periodic checkpoint, Inspector ranges, coverage, device scope, network totals and mobile fit')
    finally:
        process.send_signal(signal.SIGINT)
        assert process.wait(timeout=15)==0
