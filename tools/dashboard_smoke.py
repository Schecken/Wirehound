"""Check grouped site geometry, watched map links and ranking scroll on a disposable monitor."""
import os
from pathlib import Path
import signal
import subprocess
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright
from settings_nav import close_settings, settings_panel

root = Path(__file__).resolve().parents[1]
binary = os.getenv("WIREHOUND_DEMO", root/"bin/signaturedemo")
proc = subprocess.Popen([binary], cwd=root, stdout=subprocess.PIPE, text=True)
try:
    url = proc.stdout.readline().split()[-1]
    code = proc.stdout.readline().split()[-1]
    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))
        page = browser.new_page(viewport={"width":375,"height":720})
        page.set_default_timeout(15000)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))

        def fixture(route):
            request = route.request.url
            if not request.startswith(url):
                route.abort()
            elif "/api/v1/inspector?" in request and "span=hour" in request:
                response = route.fetch()
                if response.status != 200:
                    route.fulfill(response=response)
                    return
                data = response.json()
                data["Usage"]["Sites"] = [
                    dict(Service="ChatGPT" if i<3 else "Other", Domain=f"host{i}.example.org",
                         Download="17000000", Upload="16000000", Total="33000000")
                    for i in range(4)]
                data["Usage"]["Total"]="132000000"
                route.fulfill(response=response,json=data)
            else:
                route.continue_()

        page.route("**/*",fixture)
        page.goto(url)
        page.fill("[name=code]",code)
        page.get_by_text("Sign in",exact=True).click()
        page.wait_for_selector("#ranges")
        group=page.locator("#lan-detail .mini-sites details").first
        expect(group).to_contain_text("ChatGPT",timeout=15000)
        for width in [320,375,1440]:
            page.set_viewport_size({"width":width,"height":720})
            for expanded in [False, True]:
                group.evaluate("(d,value)=>d.open=value",expanded)
                assert group.evaluate("""d=>{
                    const head=d.querySelector('summary');
                    const bounds=el=>el.getBoundingClientRect();
                    const next=d.nextElementSibling;
                    return next && bounds(head.firstElementChild).bottom<=bounds(head).bottom+1 &&
                      bounds(d).bottom<=bounds(next).top+1 && d.scrollWidth<=d.clientWidth+1;
                }"""), (width,expanded)
        nav=lambda tab: page.locator(f'.main-nav a[href="#{tab}"]').click()
        settings_panel(page, "alerts", "#edit-watch")
        page.locator("#edit-watch").click()
        for country in ("HK","AU"):
            page.locator(f'#watch-list input[value="{country}"]').check()
        page.locator("#watch-save").click()
        expect(page.locator("#watch-dialog")).to_be_hidden()
        close_settings(page)
        nav("overview")
        page.locator('#ranges [data-span="minute"]').click()
        pin=page.locator('#global .pin[href*="country=HK"]')
        for country in ("HK","AU"):
            expect(page.locator(f'#global .pin.watched[href*="country={country}"]')).to_have_count(1)
        expect(page.locator("#global .pin.watched")).to_have_count(2)
        for tile in page.locator("#global .pin.watched").all():
            expect(tile).to_have_css("background-color","rgb(66, 46, 28)")
            expect(tile).to_have_css("color","rgb(255, 190, 112)")
        with page.expect_response(lambda r: '/api/v1/local?' in r.url and 'country=HK' in r.url) as response:
            pin.click()
        assert response.value.ok
        expect(page.locator("#flow-scope")).to_contain_text("HK")
        nav("overview")
        page.locator('#ranges [data-span="hour"]').click()
        link=page.locator('#global .pin[href*="country=HK"][href*="from="]')
        with page.expect_response(lambda r: '/api/v1/local?' in r.url and 'country=HK' in r.url and 'from=' in r.url) as response:
            page.evaluate("""() => {
                document.querySelector('#lan-flows').innerHTML='<div class="lan-flow">Stale</div>';
                const original=window.fetch;
                window.fetch=async (url,...args)=>{
                    if(String(url).startsWith('/api/v1/local?')&&String(url).includes('country=HK'))
                        await new Promise(resolve=>window.releaseFlows=resolve);
                    return original(url,...args);
                };
            }""")
            link.click()
            expect(page.locator("#lan-flows .flow-loading")).to_be_visible()
            page.evaluate("window.dispatchEvent(new Event('endpoint-labels'))")
            expect(page.locator("#lan-flows .lan-flow")).to_have_count(0)
            assert page.locator("#lan-flows .flow-loading").evaluate("e=>getComputedStyle(e,'::before').animationName")=="wh-load"
            page.evaluate("window.releaseFlows()")
        assert response.value.ok
        expect(page.locator("#lan-flows .flow-loading")).to_have_count(0)
        query=parse_qs(urlsplit(response.value.url).query)
        assert query['country']==['HK'] and query['from'] and query['to']
        expect(page.locator("#flow-scope")).to_contain_text("HK")
        chip=page.locator('#flow-country')
        expect(chip).to_contain_text('Hong Kong (HK)')
        with page.expect_response(lambda r:'/api/v1/local?' in r.url and 'country=' not in r.url and 'from=' in r.url) as cleared:
            chip.click()
        params=parse_qs(urlsplit(cleared.value.url).query)
        assert params['from']==query['from'] and params['to']==query['to']
        expect(chip).to_be_hidden()
        nav("analytics")
        expect(page.locator('#hour-apps .hour-app').first).to_be_visible(timeout=15000)
        for width in [1440,375]:
            page.set_viewport_size({"width":width,"height":600})
            for name in ("Devices","Services","Trend"):
                tab=page.locator("#tab-"+name)
                before=tab.evaluate("t=>{t.scrollIntoView({block:'center'});return scrollY}")
                assert before>0
                tab.click()
                expect(page.locator("#"+name+" h3")).to_have_count(1,timeout=15000)
                after=page.evaluate("scrollY")
                expect(page.locator("#quick-details")).to_be_hidden()
                assert abs(after-before)<2,(width,name,before,after)
        # Sorting must preserve the inference icon inside the first column.
        page.locator("#tab-Protocols").click()
        expect(page.locator("#Protocols .rank").first).to_be_visible()
        row = page.locator("#Protocols .rank").first
        row.evaluate("""r=>r.firstElementChild.innerHTML='HTTPS <span class="inference">ⓘ</span>'""")
        for key in ("up","down","size"):
            page.locator(f'#sort [data-sort="{key}"]').click()
            expect(page.locator("#Protocols .rank .inference").first).to_have_text("ⓘ")
            expect(page.locator("#Protocols .rank > :first-child .lan-up")).to_have_count(0)
        assert not errors,errors
        print("PASS grouped app geometry, country filters, watch colours and scroll position")
        browser.close()
finally:
    proc.send_signal(signal.SIGINT)
    assert proc.wait(timeout=15)==0
