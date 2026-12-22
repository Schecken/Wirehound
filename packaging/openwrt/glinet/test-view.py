"""Local Vue 2 component harness. Pass an offline Vue runtime as argument."""
from pathlib import Path
import sys
from playwright.sync_api import sync_playwright, expect

here = Path(__file__).resolve().parent
icon = (here.parents[2] / 'web/hound.svg').read_bytes()
with sync_playwright() as driver:
    browser = driver.chromium.launch(executable_path='/usr/bin/chromium')
    for width in (360, 1040):
        page = browser.new_page(viewport={'width':width, 'height':800})
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        def respond(route):
            if route.request.url == 'https://router.test/':
                route.fulfill(content_type="text/html", body='<meta charset="utf-8"><body style="font-family:sans-serif"><div id="app"></div>')
            elif route.request.url == 'https://router.test/wirehound/hound.svg':
                route.fulfill(content_type='image/svg+xml', body=icon)
            else:
                errors.append(route.request.url)
                route.abort()
        page.route('**/*', respond)
        page.goto('https://router.test/')
        page.add_script_tag(path=sys.argv[1])
        page.evaluate("""() => {
          window.module = {}; window.result = 'ok'; window.calls = [];
          let saved = {enabled:false,access:'loopback',port:8787};
          window.$rpcRequest = async (op, args) => {
            if (op !== 'call' || args[1] !== 'wirehound') throw Error('wrong route');
            calls.push(args[2]);
            if (args[2]==='status' && args[3].settings) return {volume:'',hook:'',drives:['sda1']};
            if (args[2]==='apply' && args[3].settings && (args[3].volume!=='sda1'|| args[3].hook!=='https://10.0.0.2/alerts')) throw Error('options');
            if (args[2] === 'apply' && !args[3].settings && result === 'ok') saved = args[3];
            return {...saved, ip:'192.168.8.1', running:saved.enabled, result:result};
          };
        }""")
        page.add_script_tag(path=str(here / 'view.js'))
        page.evaluate("() => {new Vue(module.exports).$mount('#app')}")
        toggle = page.get_by_role('switch')
        apply = page.get_by_role('button',name='Apply')
        port = page.get_by_label('Dashboard port')
        expect(toggle).to_have_attribute('aria-checked','false')
        toggle.click()
        page.get_by_label('Dashboard access').select_option('http')
        port.fill('80')
        apply.click()
        expect(page.get_by_role('alert')).to_contain_text('1024')
        assert page.evaluate('calls') == ['status']
        port.fill('8787')
        apply.click()
        link = page.get_by_role('link')
        expect(link).to_have_attribute('href','http://192.168.8.1:8787/')
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        if len(sys.argv)>2:
            page.screenshot(path=str(Path(sys.argv[2]) / f'panel-{width}.png'),full_page=True)
        page.evaluate("window.result='restored'")
        port.fill('9900')
        apply.click()
        expect(port).to_have_value('8787')
        expect(page.get_by_role('alert')).to_contain_text('restored')
        page.evaluate("window.result='ok'")
        toggle.click()
        apply.click()
        expect(link).to_have_count(0)
        toggle.click()
        page.get_by_label('Dashboard access').select_option('password')
        page.get_by_label('Dashboard password').fill('too short')
        apply.click()
        expect(page.get_by_role('alert')).to_contain_text('12 characters')
        page.get_by_label('Dashboard password').fill('test-only password')
        apply.click()
        expect(page.get_by_role('alert')).to_contain_text('do not match')
        page.get_by_label('Confirm password').fill('test-only password')
        apply.click()
        expect(link).to_have_attribute('href','https://192.168.8.1:8787/')
        expect(page.get_by_label('Dashboard password')).to_have_value('')
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        page.get_by_role('button',name='Options',exact=True).click()
        page.get_by_label('History location').select_option('sda1')
        page.get_by_label('Private webhook').fill('https://10.0.0.2/alerts')
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        page.get_by_role('button',name='Save options').click()
        expect(page.get_by_role('status')).to_contain_text('Options saved')
        page.evaluate("delete window.$rpcRequest")
        page.get_by_role('button',name='Refresh').click()
        expect(apply).to_be_disabled()
        assert not errors, errors
        page.close()
    browser.close()
print('PASS GL native Vue controls, rollback, offline, unsupported panel, desktop and phone')
