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
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=os.getenv("CHROMIUM"))
            page=browser.new_page()
            page.set_default_timeout(9000)
            errors=[]
            page.on('pageerror',lambda e:errors.append(str(e)))
            page.route("**/*",lambda route: route.continue_() if route.request.url.startswith(url) else route.abort())
            # Closed periods exclude the current five minutes. Use a completed bucket.
            payload=bytearray(batch(1,4,4))
            struct.pack_into("!I",payload,8,int(time.time())-360)
            sender.sendto(payload,addr)
            # Give synthetic flows a known endpoint before the first history scan.
            with sqlite3.connect(Path(tmp, "data/wirehound.db")) as db:
                for _ in range(100):
                    if db.execute("SELECT count(DISTINCT local_addr) FROM contribution WHERE dataset='test'").fetchone()[0] == 4:
                        break
                    time.sleep(.05)
                assert db.execute("UPDATE contribution SET domain='monetization-sdk.chartboost.com' WHERE dataset='test'").rowcount >= 4
            page.goto(url)
            page.fill("[name=code]",code)
            page.get_by_text("Sign in",exact=True).click()
            panel=page.locator('#lan-detail')
            def period(label):
                panel.get_by_role("button",name=label,exact=True).click()
            for w in (1440,375,320):
                page.set_viewport_size(dict(width=w,height=820))
                # A repeat in the same browser is served from the report cache.
                if w!=1440:
                    page.reload()
                    page.wait_for_selector('.inspector-ranges')
                for label in ['Last day','Last week','Last 30 days']:
                    with page.expect_response(lambda r:'summary=1' in r.url and r.status==200) as summary:
                        period(label)
                    validator.validate(summary.value.json())
                    expect(panel.locator('.explore-total')).to_contain_text('6.0 KB')
                    expect(panel.locator('.inspector-chart')).to_be_visible()
                    panel.get_by_role('button',name='Load apps',exact=False).click()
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
                    assert response.value.json()['AdContacts']['Domains']==1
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
            assert not errors,errors
            browser.close()
            print('PASS Inspector ranges, coverage, device scope, network totals and mobile fit')
    finally:
        process.send_signal(signal.SIGINT)
        assert process.wait(timeout=15)==0
