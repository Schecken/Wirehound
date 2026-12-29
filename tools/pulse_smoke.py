"""Exercise local reports, settings transfers, pinned investigations and metadata downloads."""
import json
import os
from pathlib import Path
import subprocess

from jsonschema import Draft202012Validator
from playwright.sync_api import expect, sync_playwright
from settings_nav import close_settings, settings_panel

root = Path.cwd()
contract = json.loads((root / "contracts/openapi.json").read_text())
schema = contract["paths"]["/pulse"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
validator = Draft202012Validator(dict(schema, components=contract["components"]))
destination=Draft202012Validator(contract["components"]["schemas"]["AdDestination"])
binary = os.getenv("WIREHOUND_DEMO", root/"bin/signaturedemo")
proc = subprocess.Popen([binary,"--privacy"], cwd=root, stdout=subprocess.PIPE, text=True)
try:
    url = proc.stdout.readline().split()[-1]
    code = proc.stdout.readline().split()[-1]
    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))
        page = browser.new_page(viewport={"width":375,"height":720})
        page.set_default_timeout(15000)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.route("**/*",lambda route:route.continue_() if route.request.url.startswith(url) else route.abort())
        page.goto(url)
        page.fill("[name=code]",code)
        page.get_by_text("Sign in",exact=True).click()
        page.wait_for_selector("#ranges")
        # Concurrent clients can read health without competing for an expensive report.
        results=page.evaluate("""async()=>Promise.all(Array.from({length:4}, async()=>{
            const r=await fetch('/api/v1/pulse?probe=1');
            return r.ok && (await r.json()).ReadMS>=0;
        }))""")
        assert all(results)
        page.route("**/api/v1/pulse",lambda r:r.abort(),times=1)
        page.locator("#daily-launch").click()
        page.locator("#pulse").get_by_role("button",name="Retry").click()
        expect(page.locator("#pulse .pulse-chart")).to_be_visible()
        page.locator("#pulse").get_by_role("button",name="Close").click()
        page.set_viewport_size({"width":1440,"height":940})
        for span in ("day","week","month"):
            with page.expect_request(lambda r: "/api/v1/inspector?" in r.url and "span="+span in r.url and "summary=" not in r.url) as detail:
                with page.expect_response(lambda r: "/api/v1/inspector?" in r.url and "span="+span in r.url and "summary=1" in r.url) as preview:
                    page.locator('[data-key="inspect-'+span+'"]').click()
            first = preview.value
            assert first.ok
            edge=first.headers["x-wirehound-closed"]
            assert "closed="+edge in detail.value.url
        daily=page.locator("#pulse")
        def tap(text):
            daily.get_by_role("button",name=text,exact=True).click()
        def fits():
            assert daily.evaluate("d=>[d,...d.querySelectorAll('.report-scroll,.pulse-row,.pulse-tools,.pulse-form,.ad-destination,.ad-host,.ad-visible,.ad-field-types,.lagoon,.lagoon-week,.lagoon-directions,.lagoon-key')].every(x=>x.scrollWidth<=x.clientWidth+1)")
        for width in [320,375,1280]:
            page.set_default_timeout(20000)
            page.set_viewport_size({"width":width,"height":820})
            page.locator("#daily-launch").click()
            expect(daily.locator(".pulse-chart")).to_be_visible()
            expect(daily.locator(".pulse-hero output")).to_contain_text("Peak")
            assert daily.locator(".pulse-hero b").evaluate("x=>x.getBoundingClientRect().height<36")
            daily.locator(".pulse-hours button").first.click()
            expect(daily.locator(".pulse-hero output")).to_contain_text("00:00 UTC")
            daily.locator(".pulse-hours button").first.press("ArrowRight")
            expect(daily.locator(".pulse-hero output")).to_contain_text("01:00 UTC")
            if width<=640:
                daily.get_by_role("button",name="Next hour").click()
                expect(daily.locator(".pulse-hero output")).to_contain_text("02:00 UTC")
                daily.get_by_role("button",name="Previous hour").click()
                expect(daily.locator(".pulse-hero output")).to_contain_text("01:00 UTC")
            tap("Today")
            fits()
            target=os.getenv("WIREHOUND_SHOTS")
            assert daily.locator(".pulse-tabs button,.pulse-tools button").evaluate_all("a=>a.every(x=>x.scrollWidth<=x.clientWidth+1&&x.scrollHeight<=x.clientHeight+1)")
            if target:
                daily.screenshot(path=f"{target}/pulse-{width}.png")
            tap("Privacy")
            daily.locator(".pulse-chart button").last.click()
            expect(daily.locator(".pulse-gap").first).to_be_visible()
            fits()
            tap("Devices")
            daily.locator("button.pulse-row").first.click()
            for tab in ["Apps","Privacy","Changes","VPN","Devices"]:
                tap(tab)
                fits()
            tap("Yesterday")
            tap("Today")
            tap("Close")
        # Exercise a matched, non-partial baseline instead of the learning state.
        def comparison(route):
            sample=route.fetch().json()
            day=sample["Today"]
            d=dict(next(iter(day["Devices"].values())))
            hours=[4,2,1,1,2,3,19,33,54,38,24,29]+[0]*12
            prior=[2,1,1,2,1,1,12,28,45,35,18,24,18,21,17,30,12,36,42,55,48,16,9,4]
            def device(values):
                return dict(d, Name="Family laptop", Identity="fixture", AddressKey="same", Limited=False,
                            Hours=[v*1000000 for v in values], Up=0, Down=sum(values)*1000000, Named=0,
                            Apps={}, Countries={}, Ports={}, Associations={})
            day.update(Partial=False, Devices={"test":device(hours)})
            week=[]
            for offset in range(8):
                v=device(prior if offset else hours)
                totals=v["Hours"]
                v.update(Categories=True, Video=sum(totals)//2, Social=sum(totals)//4,
                         Up=sum(totals)//4, Down=3*sum(totals)//4)
                if offset<6:
                    v["Breakdown"]=dict(Up=[x//4 for x in totals],Video=[x//2 for x in totals],Social=[x//4 for x in totals])
                week.append(dict(Day=day["Day"]-offset*86400,Partial=False,Devices={"test":v}))
            page.route("**/api/v1/pulse?week=1",lambda r:r.fulfill(json=dict(Now=day["Day"]+45000,Days=week)),times=1)
            start=day["Day"]-86400
            sample["Yesterday"]=dict(day, Day=start, First=start, Last=start+86340, Devices={"test":device(prior)})
            route.fulfill(json=sample)
        page.route("**/api/v1/pulse", comparison, times=1)
        page.locator("#daily-launch").click()
        tap("Changes")
        expect(daily.locator(".lagoon-hours button")).to_have_count(24)
        days=daily.locator(".lagoon-week button")
        expect(days).to_have_count(7)
        expect(daily.locator(".lagoon-key")).to_contain_text("Video")
        expect(daily.locator(".lagoon-directions")).to_contain_text("12:00 UTC")
        assert daily.locator(".lagoon-directions td").all_inner_texts()==["157.5 MB","127.5 MB","52.5 MB","42.5 MB"]
        days.first.click()
        expect(daily.locator(".lagoon")).to_contain_text("Grey bars")
        expect(daily.locator(".lagoon-directions")).to_contain_text("24:00 UTC")
        days.last.click()
        daily.locator(".lagoon-hours button").nth(8).press("ArrowRight")
        expect(daily.locator(".lagoon output")).to_contain_text("09:00 UTC")
        expect(daily.locator(".device-change meter")).to_have_count(2)

        for width in (390,1280,320):
            page.set_viewport_size({"width":width,"height":960})
            fits()
            chart=daily.locator(".lagoon")
            assert chart.locator(".lagoon-stack i").evaluate_all("xs=>xs.length>0 && xs.every(i=>i.offsetWidth===i.parentElement.offsetWidth)")
            if target:
                chart.screenshot(path=f"{target}/card-{width}.png")
                daily.screenshot(path=f"{target}/comparison-{width}.png")
        tap("Close")
        def no_prior(route):
            sample=route.fetch().json()
            sample["Yesterday"]=None
            route.fulfill(json=sample)
        page.route("**/api/v1/pulse", no_prior, times=1)
        page.locator("#daily-launch").click()
        tap("Changes")
        tap("Yesterday")
        expect(daily.locator(".lagoon-week button")).to_have_count(7)
        tap("Today")
        expect(daily.locator(".lagoon-hours button")).to_have_count(24)
        tap("Close")
        # One large tunnel and a small, well named web sample. A tunnel
        # peer may have a name without revealing anything inside it.
        def tunnels(route,mode):
            response=route.fetch()
            sample=response.json()
            day=sample["Today"]
            day["Partial"]=False
            d=dict(next(iter(day["Devices"].values())))
            d.pop("WireGuardRole",None)
            d.pop("SiteTraffic",None)
            d.pop("ProbableProviders",None)
            peer=dict(Up=100,Down=89900,Windows=1,First=day["Day"],Last=day["Day"]+60)
            d.update(Name="Family laptop",Scope="lan",Identity="",AddressKey="laptop",IP="192.0.2.32",Limited=False,
                     Up=900,Down=99100,Named=90000,Resolved=7700,Ads={},AdDestinations=[],
                     Ports={"UDP 30211":90000,"UDP 51820":500,"TCP 443":7300,"UDP 443":2200},
                     VPN={"198.51.100.8 · 30211":peer},
                     NameCoverage=dict(Observed=7200,DNS=500,Recorded=0,TCP443=0,UDP443=1900,
                                       OtherTCP=0,OtherUDP=90400,OtherIP=0),
                     Visibility=dict(Bytes=100000,Named=7700,WireGuard=90000,WireGuardNamed=100,
                                     Port443=9500,Port443Named=7600,Upload=900,UploadNamed=400,ContinuedDNS=400))
            if mode in ("full","client","mixed","unknown","fresh","invalid-split","network"):
                d.update(SiteTraffic=dict(Bytes=100000,WireGuard=90000,WireGuardUpload=100,Named=7600,
                                          Upload=800,UploadNamed=300,TCP443=7300,TCP443Named=7300,UDP443=2200,UDP443Named=300))
                if mode!="unknown":
                    peer["Role"]=d["WireGuardRole"]=mode if mode in ("client","mixed") else "server"
                else:
                    d["Name"]="WireGuard server"
                if mode in ("fresh","full"):
                    d.update(Ads={"Example · Ads":760},AdUploads={"Example · Ads":60})
                    d["Identity"]="a"*64
                    d["ProbableProviders"]=dict(Unnamed=1900,Limited=False,Rows=[])
                if mode=="fresh":
                    d["SiteTraffic"].update(Bytes=50000,WireGuard=45000,WireGuardUpload=100,
                        Named=4000,Upload=400,UploadNamed=300,TCP443=3700,TCP443Named=3700,UDP443=1300,UDP443Named=300)
                    d["ProbableProviders"]=dict(Unnamed=1000,Limited=True,Rows=[
                        dict(Provider="Google",Confidence="low",Upload=50,Download=450)])
                if mode=="invalid-split":
                    d["SiteTraffic"]["UDP443Named"]=2201
            if mode=="legacy":
                d.pop("Visibility")
            if mode=="partial":
                d["Visibility"].update(Bytes=9500,Named=7600,WireGuard=0,WireGuardNamed=0,Upload=300,UploadNamed=300)
            if mode=="missing":
                d.pop("Visibility")
                d.pop("NameCoverage")
                d["VPN"]={}
            if mode=="bad":
                d["Visibility"]["WireGuardNamed"]=0
                d["Visibility"]["UploadNamed"]=901
                d["Limited"]=True
            if mode=="all":
                d.update(Resolved=100,Named=100000,Ports={"UDP 30211":100000},
                         NameCoverage=dict(Observed=0,DNS=100,Recorded=0,TCP443=0,UDP443=0,OtherTCP=0,OtherUDP=99900,OtherIP=0))
                peer.update(Up=900,Down=99100)
                d["Visibility"].update(WireGuard=100000,Named=100,Port443=0,Port443Named=0,UploadNamed=100,ContinuedDNS=0)
            day["Devices"]={"dev1":d}
            if mode=="network":
                # A smaller tunnel and a bigger gap outside it. Sort by that gap.
                day["Devices"]["dev2"]=dict(d,Name="Other device",IP="192.0.2.33",AddressKey="other",
                    Up=25000,Down=75000,WireGuardRole="client",Resolved=20000,
                    VPN={"203.0.113.4 · 443":dict(peer,Role="client",Up=15000,Down=35000)},
                    Ports={"UDP 443":100000},Named=70000,NameCoverage=dict(Observed=20000,DNS=0,Recorded=0,
                        TCP443=0,UDP443=80000,OtherTCP=0,OtherUDP=0,OtherIP=0),
                    Visibility=dict(Bytes=100000,WireGuard=50000,WireGuardNamed=0,Named=20000,Upload=25000,
                        UploadNamed=5000,Port443=100000,Port443Named=20000,ContinuedDNS=0),
                    SiteTraffic=dict(Bytes=100000,WireGuard=50000,WireGuardUpload=15000,Named=20000,
                        Upload=10000,UploadNamed=5000,TCP443=0,TCP443Named=0,UDP443=50000,UDP443Named=20000))
                # One provider appears on two devices at low confidence. A
                # separate moderate estimate must never upgrade those bytes.
                d["Identity"]="a"*64
                day["Devices"]["dev2"]["Identity"]="b"*64
                d["ProbableProviders"]=dict(Unnamed=1900,Limited=False,Rows=[
                    dict(Provider="OpenAI",Confidence="low",Upload=100,Download=800),
                    dict(Provider="Google",Confidence="moderate",Upload=20,Download=80)])
                day["Devices"]["dev2"]["ProbableProviders"]=dict(Unnamed=4200,Limited=False,Rows=[
                    dict(Provider="OpenAI",Confidence="moderate",Upload=250,Download=1850),
                    dict(Provider="OpenAI",Confidence="low",Upload=20,Download=580),
                    dict(Provider="Apple",Confidence="low",Upload=100,Download=300)])
            sample["Yesterday"]=None
            validator.validate(sample)
            if mode in ("invalid-split","partial","bad","client","unknown"):
                # A plausible estimate cannot rescue invalid or missing site
                # evidence, identity, or an impossible direction.
                if mode!="unknown":
                    d["Identity"]="a"*64
                d["ProbableProviders"]=dict(Unnamed=900,Limited=False,Rows=[
                    dict(Provider="Google",Confidence="low",Upload=501 if mode=="client" else 10,Download=100)])
            if mode=="mixed":
                d["Identity"]="a"*64
                d["ProbableProviders"]=dict(Unnamed=100,Limited=False,Rows=[
                    dict(Provider="Google",Confidence="low",Upload=10,Download=100)])
            route.fulfill(response=response,json=sample)
        for mode in ("full","network","client","mixed","unknown","fresh","invalid-split","legacy","partial","missing","bad","all"):
            page.set_viewport_size({"width":320,"height":820})
            page.route("**/api/v1/pulse",lambda route:tunnels(route,mode),times=1)
            page.locator('#network-ads [data-report="Privacy"]').click()
            headline=daily.locator(".privacy-coverage")
            expected={"network":"46.0%","legacy":"7.7%","missing":"7.7%","bad":"7.7%","partial":"80.0%","all":"—"}.get(mode,"76.0%")
            expect(headline.locator("strong")).to_have_text(expected)
            context=daily.locator(".visibility-context")
            estimates=daily.locator(".probable-providers")
            if mode not in ("full","fresh","network"):
                expect(estimates).to_have_count(0)
            if mode=="missing":
                expect(context).to_have_count(0)
            else:
                expect(context).to_contain_text({"all":"100.0%","network":"70.0%"}.get(mode,"90.0%")+" of traffic")
                expect(context).not_to_contain_text("NaN")
                if mode in ("legacy","bad"):
                    expect(headline).to_contain_text("includes WireGuard")
                    expect(headline).to_contain_text("unavailable")
                else:
                    expect(headline).to_contain_text("Outside WireGuard")
                if mode=="all":
                    expect(headline).to_contain_text("Only tunnel traffic")
                    expect(daily).to_contain_text("No names were available to check")
                    expect(daily).not_to_contain_text("No listed names matched")
                if mode=="fresh":
                    expect(estimates).to_contain_text("Partial sample · 1 KB of unnamed traffic on web ports")
                    expect(estimates).to_contain_text("500 B estimated")
                    expect(context.locator(".traffic-split")).to_contain_text("Partial sample · 50 KB of 100 KB")
                    expect(context.locator(".traffic-split")).to_contain_text("5 KB")
                    expect(daily).to_contain_text("Older matches may include VPN endpoints")
                if mode in ("client","mixed","unknown"):
                    role={"client":"Likely VPN client","mixed":"Mixed handshake directions","unknown":"VPN role unknown"}[mode]
                    expect(context.locator(".tunnel-summary button")).to_contain_text(role)
                    tap("VPN")
                    peer=daily.locator("button.pulse-row")
                    expect(peer).to_contain_text(role)
                    expect(peer).to_contain_text("1 period")
                    fits()
                    peer.press("Enter")
                    expect(daily.get_by_label("Device",exact=True)).to_be_focused()
                    expect(context.locator(".tunnel-role")).to_have_text(role)
                if mode=="invalid-split":
                    expect(context.locator(".traffic-split")).to_have_count(0)
                    expect(context.locator(".visibility-bases")).not_to_contain_text("UDP 443")
                if mode=="network":
                    expect(headline).to_contain_text("27.6 KB of 60 KB")
                    expect(context.locator(".tunnel-summary button")).to_contain_text("Likely VPN server")
                    expect(daily.locator(".privacy-providers")).to_have_count(0)
                    expect(daily).to_contain_text("No listed names matched")
                    expect(estimates).to_contain_text("4.1 KB estimated")
                    expect(estimates).to_contain_text("6.1 KB of unnamed traffic on web ports · 2 KB without an estimate")
                    rows=estimates.locator(".probable-row")
                    expect(rows).to_have_count(4)
                    expect(rows.first).to_contain_text("Moderate confidence")
                    expect(rows.first).to_contain_text("2.1 KB")
                    low=rows.nth(1).locator("summary")
                    for part in ("OpenAI","Low confidence","1.5 KB","120 B sent","1.4 KB received","2 devices"):
                        expect(low).to_contain_text(part)
                    if target:
                        for width in (375,1280):
                            page.set_viewport_size(dict(width=width,height=1100))
                            estimates.evaluate("e=>e.scrollIntoView({block:'center',behavior:'instant'})")
                            estimates.screenshot(path=f"{target}/provider-card-{width}.png")
                    estimates.get_by_text("1 more estimate",exact=True).press("Enter")
                    expect(rows.last).to_be_visible()
                    estimates.locator(".probable-help summary").press("Enter")
                    expect(estimates).to_contain_text("same server IP, port, and protocol")
                    expect(estimates).to_contain_text("two or more separate minutes")
                    low.press("Enter")
                    expect(rows.nth(1).locator("button")).to_have_count(2)
                    for width in (320,375,1280):
                        page.set_viewport_size(dict(width=width,height=920))
                        fits()
                        assert estimates.evaluate("e=>[e,...e.querySelectorAll('*')].every(x=>x.scrollWidth<=x.clientWidth+1)")
                        if target:
                            estimates.screenshot(path=f"{target}/probable-{width}.png")
                    page.set_viewport_size(dict(width=320,height=820))
                    rows.nth(1).locator("button").first.press("Enter")
                    expect(daily.get_by_label("Device",exact=True)).to_be_focused()
                    expect(daily.get_by_label("Device",exact=True)).to_have_value("dev1")
                    expect(estimates).to_contain_text("1 KB estimated")
                    expect(estimates).not_to_contain_text("Apple")
                    expect(daily.locator(".privacy-providers")).to_have_count(0)
                    expect(headline.locator("strong")).to_have_text("76.0%")
                    daily.get_by_label("Device",exact=True).select_option("")
                    daily.locator(".privacy-devices summary").click()
                    entries=daily.locator(".privacy-devices button")
                    expect(entries.first).to_contain_text("Likely VPN client")
                    expect(entries.first).to_contain_text("30 KB without a name")
                    expect(entries.last).to_contain_text("Likely VPN server")
                    entries.first.click()
                    expect(estimates).to_contain_text("3.1 KB estimated")
                    expect(headline.locator("strong")).to_have_text("40.0%")
                    expect(context.locator(".tunnel-role")).to_have_text("Likely VPN client")
                    expect(context.locator(".visibility-bases div").filter(has_text="UDP 443")).to_contain_text("20 KB of 50 KB")
                if mode=="full":
                    expect(estimates).to_contain_text("No provider estimate available")
                    expect(estimates.locator(".probable-row")).to_have_count(0)
                    expect(headline).to_contain_text("7.6 KB of 10 KB")
                    expect(context.locator(".tunnel-summary button")).to_contain_text("Likely VPN server")
                    split=context.locator(".traffic-split")
                    expect(split.locator("div").first).to_contain_text("90 KB")
                    expect(split.locator("div").first).to_contain_text("↑ 100 B sent · ↓ 89.9 KB received")
                    expect(split.locator("div").last).to_contain_text("↑ 800 B sent · ↓ 9.2 KB received")
                    for label,value in [("TCP 443","100.0%"),("UDP 443","13.6%"),("Uploads","37.5%")]:
                        expect(context.locator(".visibility-bases div").filter(has_text=label)).to_contain_text(value)
                    expect(daily).to_contain_text("10.0% of named traffic outside WireGuard")
                    daily.locator(".privacy-devices summary").click()
                    entry=daily.locator(".privacy-devices button")
                    expect(entry).to_contain_text("76.0%")
                    expect(entry).to_contain_text("2.4 KB without a name")
                    expect(entry).to_contain_text("Largest gap · UDP 443 · 1.9 KB")
                    for width in (320,375,768,1280):
                        page.set_viewport_size({"width":width,"height":920})
                        daily.locator(".report-scroll").evaluate("el=>el.scrollTop=0")
                        fits()
                        assert context.evaluate("x=>[x,...x.querySelectorAll('*')].every(c=>c.scrollWidth<=c.clientWidth+1)")
                        if target:
                            daily.screenshot(path=f"{target}/tunnel-{width}.png")
                    daily.locator(".privacy-names summary").click()
                    expect(daily.locator(".privacy-names")).to_contain_text("400 B of the DNS total")
                    expect(daily.locator(".privacy-names")).to_contain_text("All traffic · 7.7%")
                    expect(daily.locator(".privacy-names")).to_contain_text("Port 443 · 80.0%")
                    expect(daily.locator(".privacy-names")).to_contain_text("Uploads · 44.4%")
                    context.locator("button").click()
                    expect(daily.get_by_label("Device",exact=True).locator("option:checked")).to_contain_text("192.0.2.32")
                    expect(context.locator("button")).to_have_count(0)
                    expect(context).to_contain_text("Provider matches can’t identify a particular VPN client")
                if mode=="partial":
                    expect(headline).to_contain_text("Partial sample")
                    expect(context).to_contain_text("80.0%")
                if mode=="legacy":
                    expect(context).to_contain_text("80.0%")
                    expect(context).not_to_contain_text("Uploads")
                if mode=="bad":
                    expect(context.locator(".visibility-bases")).to_have_count(0)
                fits()
            tap("Close")
        def unusual(route,*,complete):
            response=route.fetch()
            sample=response.json()
            validator.validate(sample)
            today=sample["Today"]
            today["Partial"]=False
            device=dict(next(iter(today["Devices"].values())))
            device.pop("AdDestinations",None)
            device.pop("Visibility",None)
            device.pop("SiteTraffic",None)
            device.update(VPN={},Ports={})
            device.update(Identity="fixture",Name="Tablet",AddressKey="tablet",IP="192.0.2.11",Limited=False,
                          Up=500,Down=1500,Named=0,Resolved=500,ProviderHistory=[2,1,2,-1],
                          NameCoverage=dict(Observed=350,DNS=100,Recorded=50,TCP443=150,UDP443=1200,
                                            OtherTCP=50,OtherUDP=100,OtherIP=0),
                          Ads={"Example · Media · Ads":100,"Example · Media · Analytics":50,
                               **{f"Example {n} · Ads":10 for n in range(4)}},
                          AdUploads={"Example · Media · Ads":3,"Example · Media · Analytics":2,
                                     "Example 0 · Ads":10,"Example 1 · Ads":0},
                          AdProviderPeriods={"Example · Media":6,"Example 0":3})
            if complete:
                device["AdUploads"].update({"Example 2 · Ads":0,"Example 3 · Ads":0})
            second=dict(device,Identity="other",Name="Laptop",AddressKey="laptop",IP="192.0.2.12",
                        NameCoverage=dict(Observed=200,DNS=300,Recorded=0,TCP443=1100,UDP443=400,
                                          OtherTCP=0,OtherUDP=0,OtherIP=0),
                        ProviderHistory=[],Ads={"Example · Media · Ads":50,"Example 0 · Ads":20},
                        AdUploads={"Example · Media · Ads":5,"Example 0 · Ads":20},
                        AdProviderPeriods={"Example · Media":1,"Example 0":3})
            today["Devices"]={"device1":device,"device2":second}
            sample["Yesterday"]=None
            sample["TrackerDays"]={str(today["Day"]):260}
            sample["TrackerNamed"]={str(today["Day"]):1000}
            validator.validate(sample)
            route.fulfill(response=response,json=sample)
        page.route("**/api/v1/pulse",lambda route:unusual(route,complete=False),times=1)
        page.set_viewport_size({"width":320,"height":780})
        page.locator('#network-ads [data-report="Privacy"]').click()
        expect(daily.locator(".provider-compare.elevated")).to_contain_text("typically 2 providers")
        expect(daily).not_to_contain_text("Not seen yesterday")
        expect(daily.locator(".privacy-coverage")).to_contain_text("25.0%")
        expect(daily).to_contain_text("26.0% of named traffic")
        sources=daily.locator(".privacy-names")
        sources.locator("summary").click()
        expect(sources.locator(".name-amount").first).to_contain_text("550 B · 55.0%")
        expect(sources).to_contain_text("400 B · 40.0%")
        expect(sources).to_contain_text("1.6 KB · 53.3%")
        daily.locator(".privacy-devices summary").click()
        expect(daily.locator(".privacy-devices button")).to_have_count(2)
        expect(daily.locator(".privacy-devices button").first).to_contain_text("1.5 KB without a name")
        expect(daily.locator(".privacy-devices button").first).to_contain_text("Largest gap · UDP 443 · 1.2 KB")
        expect(daily.locator(".privacy-devices button").last).to_contain_text("Largest gap · TCP 443 · 1.1 KB")
        for width in (320,375,1280):
            page.set_viewport_size({"width":width,"height":1840 if target else 820})
            daily.locator(".report-scroll").evaluate("el=>el.scrollTop=0")
            fits()
            assert sources.locator("progress").evaluate_all("""bars=>bars.length===7 && bars.every(b=>{
                const r=b.getBoundingClientRect();
                return r.width>140 && r.height>=3 && r.height<=10 && getComputedStyle(b).writingMode==='horizontal-tb';
            })""")
            if target:
                daily.screenshot(path=f"{target}/visibility-{width}.png")
        sources.locator("summary").click()
        daily.locator(".privacy-devices summary").click()
        daily.get_by_label("Sort providers").select_option("sent")
        expect(daily.locator(".privacy-providers button[aria-expanded]").first).to_contain_text("Example 0")
        expect(daily.locator(".privacy-providers button[aria-expanded]").last).to_contain_text("Direction unavailable")
        tap("Recurring · 1")
        provider=daily.locator(".privacy-providers button[aria-expanded]")
        expect(provider).to_have_count(1)
        expect(provider).to_contain_text("200 B")
        expect(provider).to_contain_text("10 B sent · ↓ 190 B received")
        expect(provider).to_contain_text("6 five-minute windows")
        provider.click()
        expect(daily.locator(".privacy-detail")).to_contain_text("150 B")
        expect(daily.locator(".privacy-detail")).to_contain_text("Analytics")
        expect(daily.locator(".privacy-detail")).to_contain_text("No destination breakdown")
        for width in (320,375,1280):
            page.set_viewport_size({"width":width,"height":820})
            fits()
            provider.scroll_into_view_if_needed()
            if target:
                daily.screenshot(path=f"{target}/privacy-{width}.png")
        daily.locator(".privacy-detail button").filter(has_text="Tablet").click()
        expect(daily.locator('select[aria-label="Device"]')).to_have_value("device1")
        expect(daily.locator(".privacy-providers button[aria-expanded]").first).to_contain_text("150 B")
        expect(daily).to_contain_text("Timing unavailable")
        sources.locator("summary").click()
        expect(sources).to_contain_text("350 B · 70.0%")
        expect(sources).to_contain_text("1.2 KB · 80.0%")
        fits()
        tap("Close")
        page.route("**/api/v1/pulse",lambda route:unusual(route,complete=True),times=1)
        page.locator('#network-ads [data-report="Privacy"]').click()
        expect(daily).to_contain_text("40 B sent · ↓ 220 B received")
        tap("Recurring · 1")
        provider.click()
        if target:
            page.set_viewport_size({"width":1280,"height":2500})
            daily.locator(".report-scroll").evaluate("el=>el.scrollTop=0")
            daily.screenshot(path=f"{target}/daily-privacy.png")
            page.set_viewport_size({"width":1280,"height":820})
        tap("Close")
        def unnamed(route):
            response=route.fetch()
            sample=response.json()
            for d in sample["Today"]["Devices"].values():
                d.update(Ads={},AdUploads={},Resolved=0)
                d.pop("NameCoverage",None)
                d.pop("AdDestinations",None)
            sample["TrackerDays"]={}
            sample["TrackerNamed"]={}
            route.fulfill(response=response,json=sample)
        page.route("**/api/v1/pulse",unnamed,times=1)
        page.locator('#network-ads [data-report="Privacy"]').click()
        expect(daily).to_contain_text("No names were available to check")
        expect(daily).to_contain_text("Name sources and transport detail unavailable")
        expect(daily.locator(".privacy-names")).to_have_count(0)
        expect(daily).not_to_contain_text("No listed names matched")
        expect(daily.locator(".pulse-gap")).to_have_count(7)
        daily.locator(".privacy-devices summary").click()
        daily.locator(".privacy-devices button").first.click()
        expect(daily.locator('select[aria-label="Device"]')).not_to_have_value("")
        expect(daily.locator(".privacy-coverage")).to_contain_text("0.0%")
        tap("Close")
        settings_panel(page, "privacy", "#ad-fields")
        def open_settings(name):
            page.locator(f'#daily-settings [data-report="{name}"]').click()
        # Repeated synthetic Ethernet frames pass through the direct monitor,
        # the real preference API, accounting, the public report and the UI.
        def observed():
            r=page.request.get(url.rstrip("/")+"/api/v1/pulse",timeout=9000)
            assert r.ok
            data=r.json()
            validator.validate(data)
            assert not any(s in r.text() for s in ["12.34567","8.76543","00000000-0000-4000-8000-000000000001",
                "test.invalid.sample","Sample12","/example?","11111111-1111-4111-8111-111111111111","203.0.113.44","Sample Carrier"])
            hosts=[v for d in data["Today"]["Devices"].values() for v in d.get("AdDestinations",[])]
            return data,hosts
        check=page.locator("#ad-fields")
        def field_preference(value):
            with page.expect_response(lambda r:r.url.endswith("/endpoint-rules") and r.request.method=="PUT") as saved:
                check.set_checked(value)
            r=saved.value
            assert r.ok and r.request.headers.get("x-wirehound-ad-fields")=="change"
            assert r.json().get("AdFields",False)==value
            expect(check).to_be_enabled()
            assert check.is_checked()==value
        page.set_viewport_size({"width":375,"height":820})
        expect(check).to_be_enabled()
        expect(check).not_to_be_checked()
        data,hosts=observed()
        assert data["AdFieldCheck"] is False and len(hosts)>=3 and not any(h.get("Fields") for h in hosts)
        if target:
            page.locator(".ad-check-option").screenshot(path=f"{target}/field-preference.png")
        field_preference(True)
        settings_panel(page, "storage", "#daily-settings")
        open_settings("Health")
        expect(daily).to_contain_text("Protocol summaries")
        tap("Run 8 s check")
        expect(daily).to_contain_text("Dashboard response", timeout=20000)
        expect(daily.locator(".probe-chart i")).to_have_count(9)
        fits()
        tap("Close")
        open_settings("Budgets")
        fits()
        tap("Add budget")
        expect(daily).to_contain_text("1 GB")
        tap("Remove")
        expect(daily.get_by_text("Remove",exact=True)).to_have_count(0)
        tap("Close")
        open_settings("Transfer")
        for part in ["workspace","endpoint-rules"]:
            daily.locator("select").select_option(part)
            with page.expect_download() as download:
                tap("↓ Save a copy")
            if part=="endpoint-rules":
                saved=json.loads(download.value.path().read_text())
                assert "AdFields" not in saved["data"]
                saved["data"]["AdFields"]=False
                daily.locator("input").set_input_files({"name":"test.json","mimeType":"application/json","buffer":json.dumps(saved).encode()})
            else:
                daily.locator("input").set_input_files(download.value.path())
            tap("Replace this section")
            expect(daily).to_contain_text("Saved. Reload")
        tap("Close")
        page.reload()
        settings_panel(page, "privacy", "#ad-fields")
        expect(check).to_be_checked()
        data,hosts=observed()
        assert data["AdFieldCheck"] is True
        visible=[h for h in hosts if h.get("Fields")]
        assert len(visible)==1
        match=visible[0]
        assert match["Domain"]=="o.isx.unity3d.com" and match["Method"]=="HTTP Host" and match["Up"]>0
        assert set(match["Fields"])=={"Coordinates","Advertising ID","App bundle","Device model","OS version","Screen size","Language",
                                      "Vendor ID","IP address","Connection type","Network operator"}
        assert destination.is_valid(match)
        for changes in ({"Method":"DNS"},{"Up":0},{"Custom":True},{"Fields":["unrecognised"]},{"Fields":["Language","Language"]},{"Value":"placeholder"}):
            assert not destination.is_valid(dict(match,**changes))
        assert any(h["Domain"]=="configv2.unityads.unity3d.com" and h["Method"]=="TLS SNI" and "Fields" not in h for h in hosts)
        close_settings(page)
        page.locator("#local-nav").click()
        page.locator('#network-ads [data-report="Privacy"]').click()
        expect(daily).to_contain_text("Readable field checks are on")
        expect(daily).to_contain_text("AppsFlyer")
        tap("Fields seen · 1")
        expect(provider).to_have_count(1)
        expect(provider).to_contain_text("Unity")
        expect(provider).to_contain_text("Fields seen on 1 of 2 devices")
        expect(provider).not_to_contain_text("studio-laptop")
        provider.click()
        cards=daily.locator(".ad-destination")
        expect(cards).to_have_count(2)
        expect(cards.first).to_contain_text("work-phone")
        expect(cards.first).to_contain_text("lan · 192.168.1.22")
        expect(cards.first).to_contain_text("UTC")
        expect(cards.first).to_contain_text("HTTP host in a readable request")
        expect(cards.first).to_contain_text("sent")
        expect(cards.first).to_contain_text("received")
        expect(cards.first).to_contain_text("Coordinate pair")
        expect(cards.first).to_contain_text("Advertising ID")
        expect(cards.first).to_contain_text("Vendor ID")
        expect(cards.first).to_contain_text("IP address")
        expect(cards.first).to_contain_text("different requests")
        expect(cards.first.locator(".ad-field-types span")).to_have_count(11)
        expect(cards.last).to_contain_text("studio-laptop")
        expect(cards.last).to_contain_text("Unity Ads SDK configuration")
        expect(cards.last).to_contain_text("Encrypted · contents unknown")
        expect(cards.last.locator(".ad-visible")).to_have_count(0)
        for width in (320,375,1280):
            page.set_viewport_size({"width":width,"height":2400 if target else 820})
            fits()
            if target:
                daily.locator(".privacy-providers").screenshot(path=f"{target}/ad-evidence-{width}.png")
        daily.locator(".privacy-detail button").filter(has_text="studio-laptop").click()
        expect(daily.locator(".ad-field-preview")).to_have_count(0)
        tap("Apps")
        tap("View ad and analytics providers")
        expect(daily).not_to_contain_text("Coordinate pair")
        tap("Close")
        def partial(route):
            response=route.fetch()
            sample=response.json()
            sample.pop("AdFieldCheck",None)
            day=sample["Today"]
            d=dict(next(iter(day["Devices"].values())))
            host="impression.appsflyer.com"
            stamp=day["Day"]+20
            role="AppsFlyer · Ad measurement"
            # The same named service, including a probable DNS association.
            # The provider total includes 200 bytes without a breakdown.
            d.update(Name="Tablet",IP="192.0.2.11",AddressKey="tablet",Up=800,Down=200,
                     Apps={"Example service":1000},Domains={host:"Example service"},Named=1000,Resolved=1000,
                     Ads={role:1000},AdUploads={role:800},AdProviderPeriods={"AppsFlyer":2},
                     AdDestinations=[dict(Domain=host,Provider="AppsFlyer",Category="Ad measurement",
                         Method=m,First=stamp,Last=stamp+10,Up=300,Down=100,Service="Example service",
                         Purpose="Ad impression measurement") for m in ("DNS","HTTP Host")])
            d.pop("NameCoverage",None)
            day["Devices"]={"tablet":d}
            validator.validate(sample)
            route.fulfill(response=response,json=sample)
        page.route("**/api/v1/pulse",partial,times=1)
        page.locator('#network-ads [data-report="Privacy"]').click()
        provider.click()
        expect(daily).to_contain_text("without a hostname breakdown · 200 B")
        expect(daily).to_contain_text("Probable · DNS association")
        expect(daily).to_contain_text("Field details unavailable in this view")
        expect(daily).not_to_contain_text("Readable field checks")
        expect(daily.locator(".ad-visible")).to_have_count(0)
        tap("Apps")
        expect(daily).to_contain_text("Listed providers · AppsFlyer")
        tap("Close")
        settings_panel(page, "privacy", "#ad-fields")
        field_preference(False)
        data,hosts=observed()
        assert data["AdFieldCheck"] is False and any(h.get("Fields") for h in hosts)
        close_settings(page)
        page.set_viewport_size({"width":375,"height":820})
        page.locator('a[href="#alerts"]').first.click()
        page.locator("#signatures [data-alert]").first.click()
        page.get_by_text("Pin to Investigate",exact=True).click()
        pin=page.locator("#pinned-case")
        expect(pin).to_be_visible()
        page.reload()
        expect(pin).to_be_visible()
        pin.get_by_text("±30s",exact=True).click()
        expect(pin).to_contain_text("Nearby device activity")
        pin.locator("input").fill("2")
        pin.get_by_text("± minutes",exact=True).click()
        expect(pin).to_contain_text("Nearby device activity")
        assert pin.evaluate("d=>d.scrollWidth<=d.clientWidth+1")
        pin.get_by_text("Open flows ↗").click()
        with page.expect_download() as download:
            page.locator("#flow-export").click()
        import json
        assert json.loads(download.value.path().read_text())["flows"]
        assert not errors,errors
        browser.close()
        print("PASS report, provider evidence on two devices, opt-in, field redaction, health, budgets, restore, timeline, JSON export")
finally:
    proc.terminate()
    proc.wait(timeout=15)
