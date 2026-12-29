"""Exercise automatic subnet groups with a synthetic two-prefix monitor."""
import os
from pathlib import Path
import subprocess
from playwright.sync_api import expect, sync_playwright

root = Path(__file__).resolve().parents[1]
binary = os.getenv('WIREHOUND_DEMO', root / 'bin/signaturedemo')
proc = subprocess.Popen([binary, '--guest'], cwd=root, stdout=subprocess.PIPE, text=True)
try:
    url = proc.stdout.readline().split()[-1]
    code = proc.stdout.readline().split()[-1]
    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=os.getenv('CHROMIUM'))
        expect.set_options(timeout=12000)
        context = browser.new_context()
        for width, shared in [(1440, True), (320, False)]:
            page = context.new_page()
            page.set_viewport_size(dict(width=width, height=900))
            errors = []
            page.on('pageerror', lambda e: errors.append(str(e)))

            def local_only(route):
                req = route.request
                if not req.url.startswith(url):
                    route.abort()
                elif req.resource_type == 'document' and req.method == 'GET':
                    # Keep the monitor's second known prefix, without marking it
                    # as a guest network or inventing an IPv4 /24 fallback.
                    reply = route.fetch()
                    body = reply.text().replace('data-guest="192.168.9.0/24"', 'data-guest=""')
                    if not shared:
                        body = body.replace('data-shared="true"', '')
                    route.fulfill(response=reply, body=body)
                else:
                    route.continue_()

            page.route('**/*', local_only)
            page.goto(url)
            if page.locator('[name=code]').count():
                page.fill('[name=code]', code)
                page.get_by_text('Sign in', exact=True).click()
            head = page.locator('.subnet-group .machine-head')
            expect(head).to_contain_text('192.168.9.0/24')
            expect(page.locator('.subnet-group .lan-node')).to_have_count(1)
            assert page.locator('.lan-canopy > .lan-branch .lan-node').count() >= 2
            head.press('Enter')
            name = page.locator('#lan-subnet-name')
            expect(name).to_be_focused()
            name.fill('Cameras')
            dialog = page.locator('#lan-subnet')
            assert dialog.evaluate('d=>d.scrollWidth<=d.clientWidth+1')
            if shared:
                page.route('**/api/v1/workspace', lambda r: r.fulfill(status=412), times=1)
                name.press('Enter')
                expect(dialog.locator('output')).to_contain_text('Diagram changed')
                expect(name).to_have_value('Cameras')
            name.press('Enter')
            expect(head).to_contain_text('Cameras')
            page.reload()
            expect(head).to_contain_text('Cameras')
            head.click()
            name.fill('')
            dialog.locator('button[type=submit]').click()
            expect(head).to_contain_text('192.168.9.0/24')
            assert not errors, errors
            page.close()
        browser.close()
        print('PASS automatic subnet, shared and browser-only naming, conflict, reload, reset, and mobile width')
finally:
    proc.terminate()
    proc.wait(timeout=15)
