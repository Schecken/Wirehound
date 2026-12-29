"""Network filters on a synthetic monitor with one guest and two main clients."""
import os
from pathlib import Path
import subprocess
from playwright.sync_api import expect, sync_playwright
from settings_nav import close_settings, settings_panel

root = Path(__file__).resolve().parents[1]
binary = os.getenv('WIREHOUND_DEMO', root / 'bin/signaturedemo')
proc = subprocess.Popen([binary, '--guest'], cwd=root, stdout=subprocess.PIPE, text=True)
try:
    url = proc.stdout.readline().split()[-1]
    code = proc.stdout.readline().split()[-1]
    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=os.getenv('CHROMIUM'))
        context = browser.new_context()
        expect.set_options(timeout=20000)
        errors = []
        for width in (1440, 375):
            page = context.new_page()
            page.set_viewport_size(dict(width=width, height=900))
            page.route('**/*', lambda r: r.continue_() if r.request.url.startswith(url) else r.abort())
            page.on('pageerror', lambda e: errors.append(str(e)))
            page.goto(url)
            if page.locator('[name=code]').count():
                page.fill('[name=code]', code)
                page.get_by_text('Sign in', exact=True).click()
            expect(page.locator('.guest-group .lan-node')).to_have_count(1)
            expect(page.locator('.guest-group')).to_contain_text('192.168.9.21')

            def toggle_group(label):
                page.locator('.lan-canopy').evaluate("e=>e.dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,clientX:120,clientY:160}))")
                page.get_by_role('button',name=label).click()
            loose=page.locator('.lan-canopy > .lan-branch .lan-node').count()
            assert loose>=2
            toggle_group('Group by subnet')
            if width==1440:
                expect(page.locator('.subnet-group .machine-head')).to_contain_text('192.168.1.0/24')
                expect(page.locator('.subnet-group .lan-node')).to_have_count(loose)
            else:
                # Drawing the space in the first browser pinned all initial devices.
                expect(page.locator('.subnet-group')).to_have_count(0)
                expect(page.locator('.lan-canopy > .lan-branch .lan-node')).to_have_count(loose)
            toggle_group('Restore loose devices')
            expect(page.locator('.subnet-group')).to_have_count(0)
            if width==1440:
                grid=page.locator('.lan-canopy')
                page.locator('#lan-grid').scroll_into_view_if_needed()
                b=grid.bounding_box()
                grid.evaluate("e=>e.dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,clientX:287,clientY:218}))")
                menu=page.locator('#lan-space-menu').bounding_box()
                assert menu['x']==287 and menu['y']==218,menu
                expect(page.locator('dialog[open]')).to_have_count(0)
                page.get_by_role('button',name='Choose default space').click()
                expect(page.locator('#lan-grid')).to_have_class('drawing-space')
                scale=page.evaluate("document.querySelector('.lan-canopy').getBoundingClientRect().width/document.querySelector('.lan-canopy').offsetWidth")
                def drag(x,y,dx,dy):
                    page.mouse.move(x,y)
                    page.mouse.down()
                    page.mouse.move(x+dx*scale,y+dy*scale,steps=10)
                    page.mouse.up()
                with page.expect_response(lambda r:r.request.method=='PUT' and '/workspace' in r.url) as saved:
                    drag(b['x']+15*scale,b['y']+170*scale,200,165)
                assert saved.value.ok, saved.value.status
                space=saved.value.request.post_data_json['space']
                assert space==dict(x=0,y=1,columns=2,rows=2)
                # Simulate a new unplaced address while the guest group
                # moves clear of the preferred rectangle.
                def arrival(route):
                    response=route.fetch()
                    data=response.json()
                    if not data.get('Hosts'):
                        route.fulfill(response=response)
                        return
                    host=dict(data['Hosts'][0], Address='192.168.1.90', IconKey='e'*64, AddressKey='e'*64, LegacyKey='', Name='Arrival')
                    for i in range(3):
                        key='abc'[i]*64
                        data['Hosts'].append(dict(host, Address=f'192.168.1.{90+i}',IconKey=key,AddressKey=key))
                    route.fulfill(response=response,json=data)
                page.route('**/api/v1/local?*',arrival)
                page.reload()
                box=page.locator('.default-space')
                expect(box).to_be_visible()
                page.wait_for_function("Array.from(document.querySelectorAll('.lan-node')).some(n=>n.host?.Address==='192.168.1.90')")
                coords=grid.evaluate("""g=>[...g.querySelectorAll(':scope > .lan-branch')].map(n=>[n.firstElementChild.host.Address,+n.style.gridColumnStart-1,+n.style.gridRowStart-1])""")
                assert ['192.168.1.90',0,1] in coords, coords
                assert ['192.168.1.92',0,2] in coords, coords
                assert box.evaluate("b=>b.style.gridColumnEnd==='span 2' && b.style.gridRowEnd==='span 2'")
                expect(box).not_to_contain_text('New devices')
                assert len(set((x,y) for _,x,y in coords))==len(coords)
                page.unroute("**/api/v1/local?*",arrival)
                page.locator('#lan-grid').scroll_into_view_if_needed()
                handle=box.locator('.space-size').bounding_box()
                scale=page.evaluate("document.querySelector('.lan-canopy').getBoundingClientRect().width/document.querySelector('.lan-canopy').offsetWidth")
                with page.expect_response(lambda r:r.request.method=='PUT' and '/workspace' in r.url) as resized:
                    drag(handle['x']+handle['width']/2,handle['y']+handle['height']/2,80,-165)
                assert resized.value.ok
                assert resized.value.request.post_data_json['space']==dict(x=0,y=1,columns=3,rows=1)
                grid.dispatch_event('contextmenu')
                page.get_by_role('button',name='Delete default space').click()
                expect(box).to_have_count(0)
                page.locator('#lan-undo').click()
                expect(box).to_be_visible()
            else:
                expect(page.locator('.default-space')).to_be_visible()

            if width==1440:
                main=page.locator(".lan-canopy > .lan-branch .lan-node").first
                guest=page.locator(".guest-group .machine-head").first
                main.scroll_into_view_if_needed()
                with page.expect_response(lambda r:r.request.method=='PUT' and '/workspace' in r.url, timeout=7000) as placed:
                    main.drag_to(guest)
                assert placed.value.ok
                expect(page.locator('.guest-pin')).to_have_count(1)
                page.reload()
                expect(page.locator('.guest-pin')).to_have_count(1)
                assert page.locator('.guest-pin').evaluate('n=>n.host.Address.startsWith("192.168.1.")')
                page.locator(".guest-pin").drag_to(main)
                expect(page.locator(".guest-pin")).to_have_count(0)
                expect(page.locator(".guest-group .lan-node")).to_have_count(1)
            def pick(panel, network, path):
                selector = f'#{panel}-network [data-net="{network}"]'
                with page.expect_response(lambda r: path in r.url and 'network='+network in r.url and r.status == 200) as response:
                    page.locator(selector).click()
                expect(page.locator(selector)).to_have_attribute('aria-pressed', 'true')
                assert page.evaluate('document.documentElement.scrollWidth') <= width + 1
                return response.value

            page.locator('.main-nav a[href="#flows"]').click()
            for network in ('guest', 'main'):
                flows = pick('flow', network, '/api/v1/local?').json()['Flows']
                clients = [f['To'] if f['Direction']=='download' else f['From'] for f in flows]
                assert clients and all((ip=='192.168.9.21') == (network=='guest') for ip in clients)
            page.locator('.main-nav a[href="#analytics"]').click()
            for network in ('guest', 'main'):
                result = pick('usage', network, '/api/v1/inspector?').json()
                assert int(result['Usage']['Total']) > 0
                expect(page.locator('#hour-apps .hour-app').first).to_be_visible()
                page.locator('#tab-Devices').click()
                expect(page.locator('#Devices .rank').first).to_be_visible()
                assert ('192.168.9.21' in page.locator('#Devices').inner_text()) == (network=='guest')
                page.locator('#tab-Trend').click()
            page.locator('.main-nav a[href="#investigate"]').click()
            for network in ('guest', 'main'):
                pick('investigate', network, '/?')
                expect(page.locator('#transfers .burst-chart').first).to_be_visible()
                assert page.locator('#transfers .row').evaluate_all(
                    'rows=>rows.every(row=>row.scrollWidth<=row.clientWidth+1)')
                assert page.locator('#transfers .burst-chart').first.evaluate(
                    'chart=>chart.scrollWidth<=chart.clientWidth+1')
                expect(page.locator('#trace-status')).not_to_contain_text('Reading')
                pairs = page.locator('#transfers .row a').all_text_contents()
                assert pairs and all(pair.startswith('192.168.9.21') == (network=='guest') for pair in pairs)
            settings_panel(page, "general", "#preferences #widgets")
            expect(page.locator('#freshness')).not_to_contain_text('Investigate')
            settings_panel(page, "storage", "#daily-plan")
            form=page.locator('#daily-plan')
            save=form.locator('button[type=submit],button:not([type])')
            expect(save).to_be_enabled()
            form.locator('[name=enabled]').check()
            form.locator('[name=days]').fill('90')
            with page.expect_response(lambda r:r.request.method=='POST' and '/archive' in r.url) as result:
                save.click()
            assert result.value.ok
            expect(form.locator('output')).to_contain_text('reports saved')
            form.locator('[data-browse]').click()
            expect(page.locator('#daily-report')).to_contain_text('Waiting for a completed day')
            page.get_by_role('button',name='Close reports').click()
            close_settings(page)
            row=dict(Name='08:00',Total='1536',Upload='512',Download='1024')
            day=dict(Minutes=1,Total=row,Hours=[row],Rankings=[dict(Title='Devices',Rows=[dict(row,Name='Studio')])])
            page.route('**/api/v1/archive',lambda route:route.fulfill(json=dict(Dates=['2026-01-01'],Day=day)))
            page.locator('.main-nav a[href="#analytics"]').click()
            expect(page.locator('#usage-rankings [data-browse]')).to_have_count(0)
            settings_panel(page, "storage", "#daily-plan")
            form.locator('[data-browse]').click()
            expect(page.locator('#daily-report')).to_contain_text('Studio')
            page.locator('.daily-bars button').click()
            expect(page.locator('#daily-report output')).to_contain_text('08:00 UTC')
            assert page.locator('#daily-view').evaluate('d=>d.scrollWidth<=d.clientWidth+1')
            assert not errors, errors
            page.close()
        browser.close()
        print('PASS default area persistence, new arrival, resize, delete, undo, guest diagram, flow addresses, ranked devices and investigations at both widths')
finally:
    proc.terminate()
    proc.wait(timeout=15)
