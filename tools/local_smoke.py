"""Exercise the local board with a synthetic monitor, never a physical NIC."""
import json
import os
from datetime import datetime, timedelta
from pathlib import Path
import signal
import subprocess
from jsonschema import Draft202012Validator
from playwright.sync_api import sync_playwright, expect
from settings_nav import close_settings, settings_panel

root = Path(__file__).resolve().parents[1]
shots = Path(os.getenv("WIREHOUND_SHOTS", root/"logs"))
schema = json.loads((root/"contracts/openapi.json").read_text())["components"]["schemas"]["LocalSnapshot"]
proc = subprocess.Popen([os.getenv("WIREHOUND_DEMO", root/"bin/signaturedemo")], cwd=root, stdout=subprocess.PIPE, text=True)
try:
    url = proc.stdout.readline().split()[-1]
    code = proc.stdout.readline().split()[-1]
    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))
        page = browser.new_page(viewport={"width":1280, "height":1000})
        page.set_default_timeout(15000)
        errors = []
        calls = []

        tunnel_fixture=False
        def guard(route):
            if route.request.url.startswith(url):
                if "/api/v1/local?" in route.request.url:
                    calls.append(route.request.url)
                    if tunnel_fixture and 'layout=wires' in route.request.url:
                        original=route.fetch()
                        snapshot=original.json()
                        snapshot["Peers"].append(dict(Scope="lan",Local="192.168.1.20",Address="10.8.0.7",Internal=False,Out=None,Hint="",LastSeen=snapshot["AsOf"],In=snapshot["AsOf"]))
                        until=(datetime.fromisoformat(snapshot['AsOf'].replace("Z","+00:00"))+timedelta(seconds=45)).isoformat()
                        server=next(h for h in snapshot["Hosts"] if not h.get("Alias"))
                        server["Alias"]="Test VPN server"
                        snapshot["WireGuard"]=[dict(Scope=server["Scope"],Local=server["Address"],Address="203.0.113.8",Port=n,LastSeen=snapshot["AsOf"],Until=until,Role="server" if n==31001 else "client") for n in (31001,31002)]
                        route.fulfill(response=original,json=snapshot)
                        return
                route.continue_()
            else:
                errors.append("external request")
                route.abort()

        page.route("**/*", guard)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(url)
        page.fill("[name=code]", code)
        with page.expect_response(lambda r: "layout=wires" in r.url) as landing:
            page.get_by_text("Sign in", exact=True).click()
        Draft202012Validator(schema).validate(landing.value.json())
        expect(page.locator("#ranges [data-span=hour]")).to_have_attribute("aria-pressed","true")
        expect(page.locator('[data-key="inspect-hour"]')).to_have_attribute("aria-pressed","true")
        page.locator('[data-key="inspect-minute"]').click()
        page.locator("#ranges [data-span=minute]").click()
        expect(page.locator("#local")).not_to_contain_text("Logical gateway view")
        expect(page.locator(".lan-root svg path[fill='#277aca']")).to_be_visible()
        expect(page.locator(".app-coverage summary").first).to_contain_text("Internet bytes identified")
        expect(page.locator(".explore-tile .lan-mark path").first).to_be_visible()
        search=page.get_by_placeholder("Search apps, sites, or IPs")
        expect(search).to_be_visible()
        expect(page.locator(".explore-apps")).to_contain_text("YouTube",timeout=15000)
        search.fill("youtube")
        expect(page.locator(".explore-tile")).to_have_count(1)
        page.locator(".explore-tile").first.click()
        expect(page.locator(".explore-drill .lan-service").first).to_be_visible()
        page.locator(".explore-tile").first.click()
        search.fill("")
        page.locator(".explore-order button").last.click()
        expect(page.locator(".explore-order button").last).to_have_attribute("aria-pressed","true")
        expect(page.locator("#settings")).to_be_hidden()
        expect(page.locator("#live-overview")).to_be_visible()
        expect(page.locator(".atlas")).to_be_visible()
        page.locator("#pause-live").click()
        assert page.locator("#lan-grid").evaluate("""g=>{
          const b=g.getBoundingClientRect()
          return [...g.querySelectorAll(".lan-node")].every(n=>{
            const r=n.getBoundingClientRect()
            return r.left>=b.left && r.top>=b.top && r.right<=b.right && r.bottom<=b.bottom
          })
        }""")
        page.locator("#lan-grid").dispatch_event("contextmenu")
        page.mouse.click(4,4)
        expect(page.locator("#lan-group")).to_be_hidden()
        page.locator("#lan-group-add").click()
        page.locator("#lan-group-name").fill("Studio NUC")
        page.locator("#lan-members input").first.check()
        page.locator("#lan-members input").nth(1).check()
        page.get_by_text("Save group",exact=True).click()
        expect(page.locator(".machine-members .lan-node")).to_have_count(2)
        # Fit a dense phone diagram without reflowing the card contents.
        page.set_viewport_size({"width":390,"height":844})
        page.locator("#lan-fit").click()
        grid=page.locator("#lan-grid")
        grid.evaluate("""g=>{
          const pinch=(type,x)=>g.dispatchEvent(Object.assign(new Event(type,{cancelable:true}),{
            touches:[{clientX:0,clientY:0},{clientX:x,clientY:0}]
          }))
          const factor=new DOMMatrix(getComputedStyle(g.querySelector('.lan-grid')).transform).a
          pinch('touchstart',200); pinch('touchmove',38/factor);pinch('touchend',0)
        }""")
        expect(page.locator("#lan-fit")).to_have_text("19%")
        head=page.locator(".machine-head")
        expect(head).not_to_contain_text("Edit")
        assert head.locator("strong").evaluate("""n=>{
          const r=n.getBoundingClientRect(),b=n.parentElement.getBoundingClientRect()
          return n.scrollWidth<=n.clientWidth+1 && n.scrollHeight<=n.clientHeight+1 &&
            r.y>=b.y && r.bottom<=b.bottom && Math.abs((r.left+r.right-b.left-b.right)/2)<1
        }""")
        page.locator("#lan-fit").click()
        # Let the scroll event finish before the touch. Scrolling during a
        # long press intentionally cancels the gesture.
        grid.evaluate("""async g=>{
          g.scrollIntoView({block:'center',behavior:'instant'})
          await new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(done)))
        }""")
        head.dispatch_event("pointerdown",{"pointerType":"touch","pointerId":51,"isPrimary":True,"button":0})
        expect(page.locator("#lan-group")).to_be_visible()
        page.locator("#lan-group-close").click()
        page.locator("#lan-widen").click()
        grid.evaluate("g=>g.scrollIntoView({block:'center'})")
        top=page.evaluate("scrollY")
        device=page.locator(".machine-members .lan-node").first
        device.click()
        expect(page.locator(".lan-inspector")).to_be_visible()
        expect(page.locator("#lan-detail")).to_contain_text("192.168.")
        assert abs(page.evaluate("scrollY")-top)<3
        assert page.locator(".lan-inspector").evaluate("n=>n.getBoundingClientRect().top>=document.querySelector('.lan-diagram').getBoundingClientRect().bottom-1")
        page.locator("#lan-clear").click()
        page.set_viewport_size({"width":1280,"height":1000})
        def move_device(source,target,touch=False):
            def center(locator):
                expect(locator).to_be_visible()
                bounds=locator.evaluate("node => {node.scrollIntoView({block:'nearest',inline:'nearest'}); return node.getBoundingClientRect().toJSON()}")
                return (bounds["x"]+bounds["width"]/2,bounds["y"]+bounds["height"]/2)
            start=center(source)
            end=center(target)
            if touch:
                client=page.context.new_cdp_session(page)
                for phase,point in [("touchStart",start),("touchMove",end),("touchEnd",None)]:
                    client.send("Input.dispatchTouchEvent",{"type":phase,"touchPoints":[] if point is None else [{"x":point[0],"y":point[1]}]})
                    if phase=='touchStart' and touch!='quick':page.wait_for_timeout(550)
                client.detach()
            else:
                page.mouse.move(*start)
                page.mouse.down()
                page.mouse.move(*end,steps=8)
                page.mouse.up()
        page.locator("#lan-widen").click()
        expect(page.locator(".lan-inspector")).to_be_hidden()
        page.locator("#lan-toggle").click()
        page.locator("#lan-widen").click()
        expect(page.locator(".lan-inspector")).to_be_hidden()
        page.locator("#lan-toggle").click()
        with page.expect_response(lambda r:r.request.method=="PUT" and "/workspace" in r.url):
            page.locator(".edge-y").press("ArrowDown")
        expect(page.locator(".machine-group")).to_have_css("grid-row-end","span 3")
        page.locator("#lan-undo").click()
        expect(page.locator(".machine-group")).to_have_css("grid-row-end","span 2")
        with page.expect_response(lambda r:r.request.method=="PUT" and "/workspace" in r.url):
            page.locator(".edge-x").press("ArrowRight")
        expect(page.locator(".machine-group")).to_have_css("grid-column-end","span 3")
        page.locator("#lan-undo").click()
        expect(page.locator(".machine-group")).to_have_css("grid-column-end","span 2")
        expect(page.locator("#lan-undo")).to_be_disabled()
        with page.expect_response(lambda r:r.request.method=="PUT" and "/workspace" in r.url):
            page.locator(".group-size").press("ArrowRight")
        expect(page.locator(".machine-group")).to_have_css("grid-column-end","span 3")
        with page.expect_response(lambda r:r.request.method=="PUT" and "/workspace" in r.url):
            page.locator(".group-size").press("ArrowLeft")
        expect(page.locator(".machine-group")).to_have_css("grid-column-end","span 2")
        page.locator("#lan-grid").evaluate("e=>e.scrollIntoView({block:'center'})")
        page.locator("#lan-grid").scroll_into_view_if_needed()
        move_device(page.locator(".lan-canopy > .lan-branch .lan-node").first,page.locator(".machine-head"))
        expect(page.locator(".machine-members .lan-node")).to_have_count(3)
        assert page.locator(".machine-group").evaluate("""g=>{
          const b=g.getBoundingClientRect();
          return [...g.querySelectorAll('.lan-node')].every(n=>{
            const r=n.getBoundingClientRect();
            return r.left>=b.left&&r.top>=b.top&&r.bottom<=b.bottom&&r.right<=b.right;
          })
        }""")
        move_device(page.locator(".machine-members .device-grip").first,page.locator(".lan-root"),"quick")
        expect(page.locator(".machine-members .lan-node")).to_have_count(3)
        move_device(page.locator(".machine-members .device-grip").first,page.locator(".lan-root"),True)
        expect(page.locator(".machine-members .lan-node")).to_have_count(2)
        page.locator("#lan-group-add").click()
        page.locator("#lan-group-name").fill("Second NUC")
        page.get_by_text("Save group",exact=True).click()
        expect(page.locator(".machine-head")).to_have_count(2)
        heads=page.locator(".machine-head")
        def cells():
            return page.locator(".machine-group").evaluate_all("gs=>gs.map(g=>[g.style.gridColumnStart,g.style.gridRowStart])")
        original=cells()
        move_device(heads.first,heads.last)
        expect(page.locator(".machine-group").first).to_have_css("grid-row-start",original[1][1])
        expect(page.locator(".machine-group").first).to_have_css("grid-column-start",original[1][0])
        assert cells()[0]!=cells()[1]
        page.locator("#lan-undo").click()
        expect(page.locator(".machine-group").first).to_have_css("grid-row-start",original[0][1])
        expect(page.locator(".machine-group").first).to_have_css("grid-column-start",original[0][0])
        with page.expect_response(lambda r:r.request.method=="PUT" and "/workspace" in r.url):
            page.locator("#lan-align").click()
        expect(page.locator(".machine-group").last).to_have_css("grid-row-start","1")
        assert cells()==[["1","1"],["3","1"]]
        page.locator("#lan-grid").evaluate("e=>e.scrollIntoView({block:'center'})")
        page.screenshot(path=shots/"aligned.png")
        assert page.locator("#lan-wires").evaluate("""svg=>{
          const origin=svg.getBoundingClientRect()
          const cards=[...document.querySelectorAll('#lan-hosts .lan-node,.machine-head')].map(n=>n.getBoundingClientRect())
          const paths=[...svg.querySelectorAll('path.lan-line')]
          return paths.length>3 && paths.every(p=>{
            for(let i=0;i<p.getTotalLength();i+=2){
              const q=p.getPointAtLength(i),x=q.x+origin.x,y=q.y+origin.y
              if(cards.some(b=>x>b.left+1&&x<b.right-1&&y>b.top+1&&y<b.bottom-1))return false
            }
            return true
          })
        }""")
        page.locator("#lan-undo").click()
        expect(page.locator("#lan-undo")).to_be_disabled()
        page.wait_for_function("original=>JSON.stringify([...document.querySelectorAll('.machine-group')].map(g=>[g.style.gridColumnStart,g.style.gridRowStart]))===JSON.stringify(original)",arg=original)
        assert cells()==original
        assert page.locator(".lan-branch .lan-node").evaluate_all("ns=>ns.every(n=>n.offsetWidth===132&&n.offsetHeight===124)")
        move_device(page.locator(".machine-members .lan-node").first,page.locator(".machine-head").last)
        expect(page.locator(".machine-members").last.locator(".lan-node")).to_have_count(1)
        move_device(page.locator(".machine-members").last.locator(".lan-node"),page.locator(".machine-head").first)
        expect(page.locator(".machine-members").first.locator(".lan-node")).to_have_count(2)
        page.locator(".machine-head").last.click()
        page.locator("#lan-group-remove").click()
        page.locator(".wh-confirm").get_by_text("Continue",exact=True).click()
        expect(page.locator(".machine-group")).to_have_count(1)
        page.locator(".machine-members .lan-node").first.click()
        expect(page.locator(".machine-members .lan-node").first).to_have_attribute("aria-pressed","true")
        page.locator(".machine-members .lan-node").first.click()
        expect(page.locator(".machine-members .lan-node").first).to_have_attribute("aria-pressed","false")
        page.locator(".machine-members .lan-node").first.click()
        expect(page.locator(".machine-members .lan-node").first).to_have_attribute("aria-pressed","true")
        page.locator("#lan-grid").dispatch_event("click")
        expect(page.locator(".machine-members .lan-node").first).to_have_attribute("aria-pressed","false")
        page.locator(".machine-head").click()
        page.locator("#lan-group-route").uncheck()
        page.get_by_text("Save group",exact=True).click()
        expect(page.locator("#lan-group")).to_be_hidden()
        page.reload()
        assert not page.evaluate("localStorage.getItem('wirehound.groups.synthetic-preview')")
        expect(page.locator("#inventory")).to_have_count(0)
        page.locator(".machine-head").click()
        page.locator("#lan-parent").select_option(index=1)
        expect(page.locator("#lan-group-route")).to_be_disabled()
        page.get_by_text("Save group",exact=True).click()
        expect(page.locator(".machine-parent .lan-node")).to_have_count(1)
        page.reload()
        expect(page.locator(".machine-parent .lan-node")).to_have_count(1)
        expect(page.locator(".machine-head")).to_contain_text("Studio NUC")
        assert page.locator(".machine-group").evaluate("""group=>{
            const center=el=>{const r=el.getBoundingClientRect();return r.left+r.width/2};
            return ['.machine-head','.machine-parent .lan-node'].every(sel=>Math.abs(center(group)-center(group.querySelector(sel)))<1);
        }""")
        page.locator(".machine-head").click()
        expect(page.locator("#lan-group-route")).to_be_checked()
        page.locator("#lan-group-remove").click()
        page.locator(".wh-confirm").get_by_text("Continue",exact=True).click()
        expect(page.locator(".machine-group")).to_have_count(0)
        cards=page.locator(".lan-canopy > .lan-branch .lan-node")
        old=cards.first.get_attribute("data-key")
        move_device(cards.first,cards.nth(1))
        expect(cards.nth(1)).to_have_attribute("data-key",old)
        page.reload()
        expect(cards.nth(1)).to_have_attribute("data-key",old)
        grid=page.locator("#lan-grid")
        grid.evaluate("e=>e.scrollIntoView({block:'center'})")
        box=grid.bounding_box()
        x,y=box['x']+box['width']-32,box['y']+24
        page.mouse.move(x,y)
        page.mouse.down()
        page.mouse.move(x-100,y,steps=6)
        page.mouse.up()
        assert grid.evaluate("e=>e.scrollLeft")>=90
        grid.evaluate("e=>e.scrollLeft=0")
        # Snap one device to a genuinely empty cell, then read it back.
        canvas=page.locator(".lan-canopy").bounding_box()
        source=cards.first.bounding_box()
        page.mouse.move(source['x']+50,source['y']+50)
        page.mouse.down()
        page.mouse.move(canvas['x']+2*146+66,canvas['y']+160+62,steps=8)
        page.mouse.up()
        expect(page.locator(".lan-canopy > .lan-branch").last).to_have_css("grid-column-start","3")
        page.reload()
        expect(page.locator(".lan-canopy > .lan-branch").last).to_have_css("grid-column-start","3")
        page.locator("#cadence").select_option("5")
        page.locator("#cadence").select_option("2")
        page.locator("#local-nav").click()
        page.locator("#lan-grid").hover()
        top=page.evaluate("scrollY")
        offset=page.locator("#lan-grid").evaluate("e=>e.scrollTop")
        page.mouse.wheel(0,90)
        page.wait_for_function("top=>scrollY>top",arg=top)
        assert page.locator("#lan-grid").evaluate("e=>e.scrollTop")==offset
        page.mouse.wheel(0,-90)
        page.wait_for_function("top=>scrollY<=top",arg=top)
        initial=int(page.locator("#lan-fit").inner_text()[:-1])
        page.keyboard.down("Shift")
        page.mouse.wheel(0,-100)
        page.keyboard.up("Shift")
        expect(page.locator("#lan-fit")).to_have_text(str(initial+10)+"%")
        page.locator("#lan-fit").click()
        page.locator('.main-nav [href="#flows"]').click()
        expect(page.locator('#flow-period [data-min="60"]')).to_have_attribute("aria-pressed","true")
        page.locator('#flow-period [data-min="1"]').click()
        page.set_viewport_size({"width":375,"height":900})
        expect(page.locator("#flow-profile .profile-lane svg").first).to_be_visible()
        with page.expect_response(lambda r:"layout=flows" in r.url) as past:
            page.locator('#flow-period [data-min="15"]').click()
        expect(page.locator("#flow-profile")).to_contain_text("Selected interval")
        expect(page.locator(".paths small")).to_contain_text("interval")
        expect(page.locator("#flow-count")).to_contain_text("across the interval")
        assert past.value.ok and past.value.json()["Flows"] and not past.value.json()["Hosts"]
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        with page.expect_response(lambda r:"layout=flows" in r.url) as older:
            page.locator("#flow-back").click()
        assert older.value.url!=past.value.url
        page.locator("#flow-forward").click()
        page.locator('#flow-period [data-min="1"]').click()
        expect(page.locator("#flow-profile .profile-lane svg").first).to_be_visible()
        profile=page.locator("#flow-profile")
        expect(profile).to_contain_text("All matching pages")
        profile.get_by_role("button",name="Protocols").click()
        expect(profile).to_contain_text("port hint")
        profile.get_by_role("button",name="Activity").click()
        profile.get_by_role("button",name="Bandwidth").click()
        expect(profile).to_contain_text("Shared peak")
        profile.locator(".profile-lane svg").first.press("ArrowLeft")
        expect(profile.locator("output")).not_to_be_empty()
        profile.get_by_role("button",name="Shape").click()
        expect(page.locator("#flow-zone")).to_have_text("Time")
        page.locator('.flow-columns [data-column="Bytes"]').click()
        expect(page.locator("#flow-order")).to_have_value("Bytes")
        with page.expect_response(lambda r:"layout=flows" in r.url) as sliced:
            profile.locator(".profile-lane svg").first.press("Enter")
        assert sliced.value.ok
        page.locator(".slice-clear").click()
        expect(page.locator(".slice-clear")).to_have_count(0)
        page.locator("#flow-dir").select_option("download")
        expect(profile).to_contain_text("Filtered page")
        page.locator("#flow-dir").select_option("")
        expect(page.locator(".pair-card").first).to_be_visible()
        assert page.locator(".pair-card").evaluate_all("""cards=>cards.every(c=>{
            const code=c.querySelector('.pair-location');
            return /^([A-Z]{2}|—)$/.test(code.textContent)&&code.scrollHeight<=code.clientHeight+1&&c.scrollWidth<=c.clientWidth+1&&(!c.querySelector('svg')||!c.querySelector('svg').getClientRects().length)
        })""")
        page.screenshot(path=shots/"flows-phone.png")
        page.set_viewport_size({"width":1280,"height":900})
        with page.expect_response(lambda r:"domain=" in r.url and "/api/v1/local?" in r.url) as dns:
            page.locator("#flow-dns").fill("*.com")
        assert dns.value.ok and all(f["Domain"].endswith(".com") for f in dns.value.json()["Flows"])
        page.locator("#flow-dns").fill("")
        page.locator("#local-nav").click()
        page.locator('.main-nav a[href="#analytics"]').click()
        page.locator('#usage-period [data-min="1"]').click()
        page.locator("#tab-Trend").click()
        expect(page.locator("#hour-apps .hour-app .lan-mark").first).to_be_attached()
        hourly=page.locator("#hour-apps a.hour-app").first
        with page.expect_response(lambda r:"layout=flows" in r.url and ("service=" in r.url or "domain=" in r.url)) as reply:
            hourly.click()
        assert reply.value.ok
        expect(page.locator("#flow-count")).to_contain_text("across the interval")
        expect(page.locator("#flow-period [data-min='1']")).to_have_attribute("aria-pressed","true")
        page.locator('.main-nav a[href="#analytics"]').click()
        expect(page.locator("#playback")).to_have_count(0)
        page.locator("#tab-Devices").click()
        page.locator("#local-nav").click()
        initial=int(page.locator("#lan-fit").inner_text()[:-1])
        page.locator("#lan-plus").click()
        expect(page.locator("#lan-fit")).to_have_text(str(initial+20)+"%")
        page.locator("#lan-fit").click()
        for span,count in (("hour",60),("day",48),("week",42),("month",60)):
            page.locator(f"#ranges [data-span={span}]").click()
            expect(page.locator("#trend-chart button")).to_have_count(count)
        page.locator("#ranges [data-span=minute]").click()
        page.screenshot(path=shots/"overview-tree.png")
        with page.expect_response(lambda r: "layout=devices" in r.url) as pending:
            page.locator("#lan-layouts [data-layout=devices]").click()
        result = pending.value.json()
        Draft202012Validator(schema).validate(result)
        tiles = page.locator(".lan-device")
        expect(tiles.first).to_be_visible()
        expect(page.locator("#lan-motion svg")).to_be_visible()
        expect(page.locator("#lan-alternative")).to_contain_text("YouTube")
        page.locator("#local").screenshot(path=shots/"devices.png")
        camera = page.locator(".lan-tile").filter(has=page.locator("[data-icon=camera]"))
        camera.locator(".lan-device").click(button="right")
        page.locator("#lan-name").fill("Kitchen display")
        page.locator("#lan-choices [data-icon=tracking]").click()
        expect(page.locator("#lan-name")).to_have_value("Kitchen display")
        page.locator("#lan-alias button").first.click()
        camera=page.locator(".lan-tile").filter(has=page.locator("[data-icon=tracking]"))
        expect(camera).to_contain_text("Kitchen display")
        camera.locator(".lan-edit").click()
        expect(page.locator("#lan-choices button")).to_have_count(42)
        page.locator("#lan-picker").screenshot(path=shots/"picker.png")
        page.locator("#lan-choices [data-icon=fridge]").click()
        page.locator("#lan-alias button").first.click()
        expect(page.locator(".lan-device[data-icon=fridge]")).to_be_visible()
        # Even if the layout is unavailable, the server still resolves each IP.
        page.route("**/api/v1/workspace", lambda r:r.abort())
        with page.expect_response(lambda r:"layout=wires" in r.url) as fresh:
            page.reload()
        assert any(h.get("Alias")=="Kitchen display" for h in fresh.value.json()["Hosts"])
        expect(page.locator("#lan-hosts")).to_contain_text("Kitchen display")
        page.unroute("**/api/v1/workspace")
        page.reload()
        page.locator('[data-key="inspect-minute"]').click()
        page.locator("#ranges [data-span=minute]").click()
        page.locator("#lan-layouts [data-layout=devices]").click()
        expect(page.locator(".lan-device[data-icon=fridge]")).to_contain_text("Kitchen display")
        page.locator(".lan-device[data-icon=fridge]").click()
        expect(page.locator("#lan-detail")).to_contain_text("Manual")
        page.locator("#lan-detail .lan-edit").click()
        page.locator("#lan-reset-name").click()
        expect(page.locator("#lan-detail")).not_to_contain_text("Kitchen display")
        page.locator("#lan-detail .lan-edit").click()
        page.locator("#lan-choices [data-icon=auto]").click()
        page.locator("#lan-alias button").first.click()
        expect(page.locator(".lan-device[data-icon=camera]")).to_be_visible()
        page.get_by_text("Show services", exact=True).click()
        expect(page.locator(".lan-service").first).to_be_visible()
        page.locator("#lan-clear").click()
        expect(page.locator("#lan-alternative")).to_contain_text("iCloud")
        expect(page.locator("#lan-alternative")).to_contain_text("YouTube")
        assert not page.locator(".lan-flow").filter(has_text="UDP · 67").count()
        with page.expect_response(lambda r: "layout=services" in r.url) as snapshot:
            page.wait_for_timeout(2500)
        usage = snapshot.value.json()
        Draft202012Validator(schema).validate(usage)
        assert sum(int(s["Total"]) for s in usage["Usage"]["Sites"]) == int(usage["Usage"]["Total"])
        expect(page.locator("#lan-alternative .profile-lane svg").first).to_be_visible()
        expect(page.locator("#lan-alternative .traffic-profile")).to_contain_text("Streaming")
        expect(page.locator("#lan-alternative .traffic-profile")).to_contain_text("Storage")
        page.locator("#local").screenshot(path=shots/"services.png")
        page.locator(".lan-service").filter(has_text="YouTube").click()
        expect(page.locator("#lan-filter")).to_contain_text("YouTube")
        expect(page.locator(".lan-service")).to_have_count(1)
        page.locator('.main-nav [href="#flows"]').click()
        page.locator('#flow-period [data-min="1"]').click()
        expect(page.locator("#flow-scope")).to_contain_text("YouTube")
        page.locator("#flow-text").fill("nomatch.invalid")
        expect(page.locator(".lan-flow")).to_have_count(0)
        page.locator("#flow-reset").click()
        page.locator(".lan-flow").first.click()
        expect(page.locator("#flow-detail")).to_contain_text("www.youtube.com")
        assert page.locator("#flow-detail").evaluate("""p=>p.querySelector('.close-flow').getBoundingClientRect().bottom <= p.querySelector('.lan-field').getBoundingClientRect().top""")
        page.locator("#local-nav").click()
        page.locator("#lan-filter button").click()
        page.set_viewport_size({"width":375,"height":900})
        for layout in ("services","devices"):
            page.locator("#lan-layouts [data-layout="+layout+"]").click()
            expect(page.locator("#lan-layouts [data-layout="+layout+"]")).to_have_attribute("aria-pressed","true")
            assert page.evaluate("document.documentElement.scrollWidth") <= 375
        page.set_viewport_size({"width":1280,"height":1000})
        page.locator("#lan-layouts [data-layout=wires]").click()
        for icon in ("laptop","camera","phone"):
            expect(page.locator('#lan-hosts [data-icon="'+icon+'"]')).to_be_visible()
        expect(page.locator(".lan-packet.lan-in").first).to_be_attached()
        expect(page.locator(".lan-packet.lan-out").first).to_be_attached()
        expect(page.locator(".lan-node[data-icon=tunnel]").first).to_be_visible()
        page.locator("#local").screenshot(path=shots/"local-desktop.png")
        expect(page.locator(".lan-leaves .lan-node")).to_have_count(6)
        expect(page.locator(".lan-branch > .lan-node")).to_have_count(4)
        geometry = "nodes=>nodes.map(n=>[n.dataset.key,n.offsetTop,n.offsetLeft,n.offsetWidth,n.offsetHeight])"
        before = page.locator(".lan-branch .lan-node").evaluate_all(geometry)
        page.locator("#lan-hosts [data-icon=phone]").click()
        expect(page.locator("#lan-detail")).to_contain_text("Self-reported DHCP")
        expect(page.locator(".lan-leaves .lan-node").first).to_be_visible()
        expect(page.locator(".mini-sites .lan-service").first).to_be_visible()
        expect(page.locator(".lan-leaves .linked[data-icon=tunnel]")).to_have_count(1)
        assert before == page.locator(".lan-branch .lan-node").evaluate_all(geometry)
        phone=page.locator("#lan-hosts [data-icon=phone]")
        phone.dispatch_event("pointerdown",{"pointerType":"touch","isPrimary":True,"pointerId":37,"button":0,"clientX":24,"clientY":42})
        phone.dispatch_event("pointermove",{"pointerType":"touch","pointerId":37,"clientX":24,"clientY":77})
        page.wait_for_timeout(600)
        expect(page.locator("#lan-picker")).to_be_hidden()
        phone.dispatch_event("pointerdown",{"pointerType":"touch","isPrimary":True,"pointerId":38,"button":0,"clientX":24,"clientY":42})
        expect(page.locator("#lan-picker")).to_be_visible()
        page.locator("#lan-close").click()
        page.screenshot(path=shots/"highlight-tree.png")
        page.locator(".lan-leaves .linked[data-icon=tunnel]").click()
        expect(page.locator("#lan-detail")).to_contain_text("possible WireGuard")
        expect(page.locator("#lan-detail")).to_contain_text("Two-way now")
        page.locator('.main-nav [href="#flows"]').click()
        page.locator("#flow-port").fill("51820")
        page.locator(".lan-flow").filter(has_text="51820").first.click()
        expect(page.locator("#flow-detail")).to_contain_text("51820")
        selected = page.locator("#flow-detail").inner_text()
        with page.expect_response(lambda r: "/api/v1/local?" in r.url):
            page.wait_for_timeout(2500)
        assert page.locator("#flow-detail").inner_text()==selected
        page.locator("#local-nav").click()
        page.locator("#lan-motion").click()
        expect(page.locator(".lan-packet").first).to_have_css("animation-name","none")
        page.locator("#lan-motion").click()
        page.emulate_media(reduced_motion="reduce")
        expect(page.locator(".lan-packet").first).to_have_css("animation-name","none")
        page.locator("#pause-live").click()
        expect(page.locator("#lan-state")).to_contain_text("Paused")
        expect(page.locator(".lan-packet")).to_have_count(0)
        page.locator("#pause-live").click()
        page.locator("#lan-clear").click()
        expect(page.locator(".lan-leaves .lan-node")).to_have_count(6)
        page.set_viewport_size({"width":375,"height":900})
        expect(page.locator(".lan-branch > .lan-node").first).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth") <= 375
        assert page.locator(".explore-tile").evaluate_all("tiles=>tiles.length>0 && tiles.every(t=>t.scrollHeight<=t.clientHeight+1 && t.scrollWidth<=t.clientWidth+1)")
        page.locator("#pace").click()
        page.locator('[data-delay="30"]').click()
        expect(page.locator("#pace")).to_have_text("◷ 30s")
        with page.expect_response(lambda r: "/api/v1/local?" in r.url):
            page.locator("#refresh-now").click()
        page.screenshot(path=shots/"overview-phone.png")
        page.locator("#local").screenshot(path=shots/"local-mobile.png")
        expect(page.locator("#local").get_by_text("Global map",exact=True)).to_have_count(0)
        expect(page.locator("#local")).to_be_visible()
        expect(page.locator(".atlas")).to_be_visible()
        page.locator('.main-nav a[href="#investigate"]').click()
        page.locator('#trace-search input').fill('pending.example')
        page.locator('#tab-attribution').click()
        with page.expect_response(lambda r:r.request.resource_type=="fetch" and "/api/" not in r.url):
            page.locator("#refresh-now").click()
        expect(page.locator('#trace-search input')).to_have_value('pending.example')
        expect(page.locator('#tab-attribution')).to_have_attribute('aria-selected','true')
        expect(page.locator('.clear-all')).to_have_count(0)
        page.locator('#trace-search a').click()
        expect(page.locator('#investigate')).to_be_visible()
        assert page.url.endswith('#investigate')
        expect(page.locator('#investigate-period [data-min="60"]')).to_have_attribute("aria-pressed","true")
        expect(page.locator('#investigate-period [data-min]')).to_have_count(7)
        page.locator('#investigate-period .calendar').click()
        expect(page.locator('#range-picker')).to_be_visible()
        page.locator('#range-picker input[name=start]').fill("2026-01-01T05:00:00")
        page.locator('#range-picker input[name=end]').fill("2026-01-01T04:00:00")
        page.get_by_text("Apply range",exact=True).click()
        expect(page.locator("#range-picker output")).to_contain_text("end after")
        page.locator('#range-picker input[name=end]').fill("2026-01-01T06:00:00")
        def investigation(response):
            return response.request.headers.get('x-wirehound-panel') == 'investigation'
        with page.expect_response(investigation):
            page.get_by_text("Apply range",exact=True).click()
        assert 'from=' in page.url and 'to=' in page.url and '#investigate?' in page.url
        with page.expect_response(investigation):
            page.locator("#investigate-period .range-clear").click()
        assert 'from=' not in page.url and page.url.endswith('#investigate')
        with page.expect_response(investigation) as tx:
            page.locator('#investigate-period [data-min="15"]').click()
        assert tx.value.ok
        from urllib.parse import parse_qs, urlsplit
        from datetime import datetime
        query=parse_qs(urlsplit(tx.value.url).query)
        assert (datetime.fromisoformat(query['to'][0])-datetime.fromisoformat(query['from'][0])).total_seconds()==900
        expect(page.locator('#investigate-period [data-min="15"]')).to_have_attribute("aria-pressed","true")
        expect(page.locator("#transfers .row").first).to_be_attached()
        expect(page.locator("#transfers .burst-chart").first.locator(":scope > i")).to_have_count(36)
        with page.expect_response(lambda r: "/api/v1/endpoint?" in r.url) as report:
            page.locator('#transfers .row').filter(has=page.locator('.endpoint-open')).first.locator('.endpoint-open').click()
        assert report.value.ok and report.value.json()['Seen'], (report.value.url, report.value.text()[:250])
        expect(page.locator('#endpoint-body')).to_contain_text('Network operator')
        page.get_by_label('Close endpoint').click()
        with page.expect_response(investigation) as day:
            page.locator('#investigate-period [data-min="1440"]').click()
        assert day.value.ok
        query=parse_qs(urlsplit(day.value.url).query)
        assert (datetime.fromisoformat(query['to'][0])-datetime.fromisoformat(query['from'][0])).total_seconds()==86400
        expect(page.locator('#trace-status')).not_to_contain_text('Reading transfers')
        expect(page.locator('#investigate')).to_be_visible()
        assert 'Overview unavailable' not in page.content()
        page.locator('#trace-search input').fill("no-match.invalid")
        with page.expect_response(investigation) as search:
            page.locator('#trace-search button').click()
        assert parse_qs(urlsplit(search.value.url).query)['from']==query['from']
        expect(page.locator('#transfers')).to_contain_text("No matching transfers.")
        page.go_back()
        expect(page.locator('#transfers .row').first).to_be_attached()
        page.locator('.main-nav a[href="#alerts"]').click()
        expect(page.locator("#filters-panel")).to_be_hidden()
        expect(page.locator("#rule-publisher")).to_contain_text("Configure a trusted")
        page.locator('#alerts a[href="#alert-options"]').click()
        expect(page.locator("#alert-options")).to_be_visible()
        page.locator('#alert-options a[href="#plugin-rules"]').click()
        expect(page.locator("#plugin-rules")).to_be_visible()
        page.locator('#read-rules').click()
        expect(page.locator('#rule-text')).to_be_visible()
        assert 'alert ' in page.locator('#rule-text').input_value()
        page.locator('#review-rules').click()
        page.locator('#packet-confirm button[value=cancel]').click()
        settings_panel(page, "plugins", "#plugin-guide")
        expect(page.locator("#filters-panel")).to_be_hidden()
        expect(page.locator("#plugin-guide")).to_contain_text("Athar")
        settings_panel(page, "updates", "#detection-data")
        tiles=page.locator(".detection-tiles > article")
        assert tiles.count()>=3
        assert tiles.evaluate_all("nodes=>nodes.every(n=>n.getBoundingClientRect().left===nodes[0].getBoundingClientRect().left)")
        page.set_viewport_size({"width":1440,"height":900})
        assert tiles.evaluate_all("nodes=>nodes[0].getBoundingClientRect().right<nodes[1].getBoundingClientRect().left")
        page.set_viewport_size({"width":375,"height":900})
        expect(page.locator("#detection-data")).to_be_visible()
        settings_panel(page, "monitoring", "#activity-learning")
        page.locator("#lan-vpn-pools").fill("10.8.0.0/24")
        page.locator("#lan-vpn-save").click()
        expect(page.locator("#lan-vpn-status")).to_have_text("Saved")
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        page.reload()
        settings_panel(page, "monitoring", "#lan-vpn-pools")
        expect(page.locator("#lan-vpn-pools")).to_have_value("10.8.0.0/24")
        close_settings(page)
        tunnel_fixture=True
        page.locator("#local-nav").click()
        expect(page.locator(".vpn-client").last).to_contain_text("10.8.0.7")
        expect(page.locator(".vpn-client").last).to_have_attribute("data-icon","tunnel")
        expect(page.locator(".vpn-client")).to_have_count(3)
        expect(page.locator("#lan-tunnels summary")).to_contain_text("2 connections")
        page.locator("#lan-tunnels summary").click()
        expect(page.locator("#lan-tunnels button")).to_have_count(2)
        expect(page.locator(".vpn-client").first).to_contain_text("Likely client")
        expect(page.locator(".vpn-client").nth(1)).to_contain_text("Likely server")
        expect(page.locator("#lan-tunnels button").first).to_contain_text("Likely VPN server")
        expect(page.locator("#lan-tunnels button").last).to_contain_text("Likely VPN client")
        expect(page.locator(".vpn-endpoint")).to_have_count(2)
        expect(page.locator(".vpn-endpoint").filter(has_text="Test VPN server")).to_have_count(1)
        for width in (320,375,1440):
            page.set_viewport_size({"width":width,"height":900})
            page.wait_for_function("""() => {
              const box = selector => document.querySelector(selector).getBoundingClientRect();
              return box('.vpn-clients').bottom < box('.lan-root').top &&
                box('.lan-root').bottom < box('.lan-gateway').top &&
                box('.lan-gateway').bottom < box('.vpn-endpoint').top &&
                document.querySelectorAll('#lan-wires .vpn-uplink').length === 3 &&
                document.querySelectorAll('#lan-wires .vpn-route').length >= 2 &&
                [...document.querySelectorAll('#lan-tunnels button')].every(b =>
                  b.scrollHeight <= b.clientHeight+1 && b.scrollWidth <= b.clientWidth+1);
            }""")
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        for i in (0,1):
            expect(page.locator("#lan-tunnels button").nth(i)).to_contain_text("Test VPN server")
            expect(page.locator("#lan-tunnels button").nth(i)).to_contain_text("203.0.113.8:"+str(31001+i))
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        page.set_viewport_size({"width":1440,"height":900})
        expect(page.locator("#lan-tunnels button").last).to_be_visible()
        page.set_viewport_size({"width":375,"height":900})
        page.locator("#lan-tunnels button").last.click()
        expect(page.locator("#lan-detail")).to_contain_text("WireGuard active")
        expect(page.locator("#lan-detail")).to_contain_text("Likely VPN client")
        tunnel_fixture=False
        settings_panel(page, "general", "#display-zone")
        with page.expect_navigation():
            page.select_option("#display-zone","Australia/Sydney")
        settings_panel(page, "general", "#display-zone")
        expect(page.locator("#display-zone")).to_have_value("Australia/Sydney")
        assert page.evaluate("whTime.wall('2026-01-01T00:00:00Z')")== "2026-01-01T11:00:00"
        assert page.evaluate("whTime.instant('2026-07-01T10:00')")== "2026-07-01T00:00:00.000Z"
        assert page.evaluate("whTime.instant('2026-10-04T02:30')") is None
        with page.expect_navigation():
            page.select_option("#display-zone","")
        assert page.evaluate("whTime.zone===Intl.DateTimeFormat().resolvedOptions().timeZone")
        assert not errors, errors
        browser.close()
        print("PASS devices, manual icon persistence and reset, service totals and drill-down, scoped board, inferred sprites, remote pairs, VPN hint, detail, motion, pause, mobile, schema and offline routing")
finally:
    proc.send_signal(signal.SIGINT)
    assert proc.wait(timeout=15) == 0
