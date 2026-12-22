"""Exercise the packaged Vue view through a local RPC bridge to isolated opkg."""
import gzip
import os
from pathlib import Path
import subprocess
import sys

from playwright.sync_api import sync_playwright, expect

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent))
from feed import member

vue, rootfs, fixtures, screenshots = map(Path, sys.argv[1:])
ipk = next((fixtures / '1/x86_64').glob('*.ipk')).read_bytes()
data = member(ipk, 'data.tar.gz')
view = gzip.decompress(member(data, 'www/views/gl-sdk4-ui-wirehound.common.js.gz')).decode()
update = next((fixtures / '2/x86_64').glob('*.whupdate'))
other = next((fixtures / '2/arm_cortex-a7').glob('*.whupdate'))
icon = member(data, 'www/wirehound/hound.svg')
proc = subprocess.Popen(['sh', here / 'test-feed.sh', rootfs, fixtures],
                        env=dict(os.environ, WH_TEST_BRIDGE='yes'), text=True,
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def update_rpc(payload):
    line = ' '.join(f'{k}={v}' for k,v in payload.items())
    assert '\n' not in line and len(line) < 34000
    proc.stdin.write(line+'\n')
    proc.stdin.flush()
    reply = proc.stdout.readline().strip()
    fields = dict(part.split('=',1) for part in reply.split())
    for k in ('offset','size'):
        if k in fields:
            fields[k] = int(fields[k])
    return fields


def run(driver):
    browser = driver.chromium.launch(executable_path='/usr/bin/chromium')
    page = browser.new_page(viewport={'width':360,'height':840})
    errors = []
    page.on('pageerror',lambda error: errors.append(str(error)))

    def respond(route):
        if route.request.url == 'http://router.test/':
            route.fulfill(content_type="text/html", body='<meta charset="utf-8"><body style="font-family:sans-serif"><div id="app"></div>')
        elif route.request.url == 'http://router.test/wirehound/hound.svg':
            route.fulfill(content_type='image/svg+xml', body=icon)
        else:
            errors.append(route.request.url)
            route.abort()
    page.route('**/*', respond)
    page.expose_function('bridge',update_rpc)
    page.goto('http://router.test/')
    page.add_script_tag(path=str(vue))
    page.evaluate("""() => {
        window.module = {};
        window.$rpcRequest = async (op,args) => {
          if(op!=='call'||args[1]!=='wirehound')throw Error('unexpected transport');
          if(args[2]==='status')return {enabled:true,access:'http',ip:'192.168.8.1',port:8787,running:true,result:'ok'};
          if(args[2]!=='update')throw Error('unexpected operation');
          return window.bridge(args[3]);
        };
    }""")
    page.add_script_tag(content=view)
    page.evaluate('() => {new Vue(module.exports).$mount("#app")}')
    picker = page.locator('input[type=file]')
    expect(page.get_by_text('Private updates · 1.0.0~rc12-1')).to_be_visible(timeout=40000)
    picker.set_input_files(other)
    expect(page.get_by_text('different router architecture',exact=False)).to_be_visible()
    picker.set_input_files(update)
    page.get_by_role('button',name='Cancel').click()
    picker.set_input_files(update)
    install=page.get_by_role('button',name='Install update')
    expect(install).to_be_enabled()
    for width in (360,1040):
        page.set_viewport_size({'width':width,'height':840})
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        page.screenshot(path=str(screenshots / f'private-{width}.png'),full_page=True)
    install.click()
    expect(page.get_by_text('Updated. Reload',exact=False)).to_be_visible(timeout=180000)
    page.reload()
    assert not errors,errors
    browser.close()


try:
    with sync_playwright() as pw:
        run(pw)
finally:
    proc.stdin.close()
    assert proc.wait(timeout=30) == 0
assert update.stat().st_size > 9000000
print('PASS packaged Vue, Lua, pinned key, chunked upload, opkg upgrade and retained port')
