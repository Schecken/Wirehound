"""Exercise the local desktop wizard in Chromium with every request intercepted."""
import re
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ORIGIN = 'http://127.0.0.1:12345'
TOKEN = 'b' * 64
HTML = Path(__file__).with_name('index.html').read_bytes()
MODEL = '<img src=x onerror=alert(1)>'
BACKUP = '/tmp/' + 'private-' * 12 + 'settings.tar.gz'


def check_layout(page):
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert not page.locator('img[src=x]').count()


def exercise(browser, width, scenario):
    gl = scenario != 'stock'
    address = '192.168.8.1' if gl else '192.168.1.1'
    edition = 'GL.iNet' if gl else 'Standard OpenWrt'
    dashboard = f'https://{address}:8787/'
    ready = scenario in ('stock', 'gl', 'failure')
    report = dict(model=MODEL, firmware='24.10.8', edition=edition,
                  arch='aarch64_cortex-a53_neon-vfpv4', free=54, required=36,
                  ram=128, ready=ready, ticket='reviewed' if ready else '',
                  checks=[dict(name='Storage', ok=scenario != 'blocked',
                               detail='Enough space' if scenario != 'blocked'
                               else 'Not enough free space')])
    if scenario == 'existing':
        report.update(installed='1.0.0-2', dashboard=dashboard, removable=True, ticket='remove')
    if scenario == 'unsafe':
        report.update(installed='1.0.0-2', dashboard='https://other.test/')
    calls, errors = [], []
    page = browser.new_page(viewport={'width': width, 'height': 720},
                            service_workers='block')
    page.set_default_timeout(2500)
    page.on('pageerror', lambda error: errors.append(str(error)))

    def respond(route):
        request = route.request
        if request.url == ORIGIN + '/':
            route.fulfill(content_type='text/html; charset=utf-8', body=HTML)
        elif request.url == ORIGIN + '/api':
            assert request.method == 'POST'
            assert request.headers.get('x-wizard') == TOKEN
            body = request.post_data_json
            assert body['address'] == address
            calls.append(body['action'])
            if body['action'] == 'check':
                route.fulfill(json=report)
            elif body['action'] == 'uninstall':
                assert scenario == 'existing' and body['ticket'] == 'remove'
                route.fulfill(json=dict(removed=True, backup=BACKUP))
            else:
                assert calls == ['check', 'install'] and ready
                assert body['ticket'] == 'reviewed'
                if scenario == 'failure':
                    route.fulfill(json=dict(error='Install interrupted', backup=BACKUP))
                else:
                    route.fulfill(json=dict(report, ready=False, installed='1.0.0-2',
                                            guide='Open the router panel', backup=BACKUP))
        else:
            errors.append(request.url)
            route.abort()

    page.route('**/*', respond)
    if scenario == 'unsafe':
        page.goto(ORIGIN + '/')
        expect(page.get_by_role('textbox')).not_to_be_visible()
    page.goto(ORIGIN + '/#' + TOKEN)
    if scenario == 'unsafe':
        page.reload()
    check_layout(page)
    check = page.get_by_role('button', name=re.compile('check router', re.I))
    if scenario == 'unsafe':
        page.get_by_role('textbox').fill('203.0.113.1')
        check.click()
        assert not calls
    preset = 'GL.iNet default' if gl else 'OpenWrt default'
    page.get_by_role('button', name=preset).click()
    expect(page.get_by_role('textbox')).to_have_value(address)
    check.click()
    body = page.locator('body')
    expect(body).to_contain_text(MODEL)
    assert calls == ['check']
    check_layout(page)
    install = page.get_by_role('button', name=re.compile('back up and install', re.I))
    if ready:
        install.click()
        expect(body).to_contain_text(BACKUP)
        expect(body).to_contain_text('Install interrupted' if scenario == 'failure'
                                     else 'Open the router panel')
        assert calls == ['check', 'install']
    else:
        assert not install.is_visible() or install.is_disabled()
        if scenario == 'existing':
            expect(page.locator(f'a[href="{dashboard}"]')).to_be_visible()
            page.locator('#uninstall').click()
            check_layout(page)
            page.locator('#cancel-uninstall').click()
            assert calls == ['check']
            page.locator('#uninstall').click()
            page.locator('#confirm-uninstall').click()
            expect(body).to_contain_text('Wirehound uninstalled')
            expect(body).to_contain_text(BACKUP)
            assert calls == ['check', 'uninstall']
            expect(page.locator('#uninstall')).to_be_hidden()
        elif scenario == 'unsafe':
            expect(page.locator('a[href]')).to_have_count(0)
        else:
            expect(body).to_contain_text('Not enough free space')
    check_layout(page)
    assert not errors, errors
    page.close()


if __name__ == '__main__':
    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path='/usr/bin/chromium')
        for size in (320, 1366):
            for case in ('stock', 'gl', 'blocked', 'existing', 'failure', 'unsafe'):
                exercise(browser, size, case)
                print('PASS', size, case)
        browser.close()
