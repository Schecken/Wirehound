"""Run the bundled launcher against two network-isolated OpenWrt roots, never a router."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import urllib.request

# Invoke from the repository root with the verified stock rootfs and launcher.
image, launcher = map(Path, sys.argv[1:])
assert hashlib.sha256(image.read_bytes()).hexdigest() == '5f3725bbeeb4fdfc1a0453de3b15b3f25ed15b5a56878429ea860fad1bf7e6b2'


def script(path, body):
    path.write_text('#!/bin/sh\nset -eu\n' + body)
    path.chmod(0o700)


def run(folder, kind, fixtures=None):
    root = folder / 'root'
    root.mkdir()
    subprocess.run(['tar', 'xzf', image, '-C', root], check=True)
    for d in ['proc/sys/kernel/random', 'sys/class/net/br-lan/bridge', 'var/lock',
              'var/run', 'var/state', 'tmp/.uci', 'tmp/sysinfo']:
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / 'dev/null').touch()
    (root / 'tmp/sysinfo/model').write_text('Test router\n')
    (root / 'proc/sys/kernel/random/boot_id').write_text('test-boot\n')
    (root / 'proc/meminfo').write_text('MemTotal: 256000 kB\nMemAvailable: 152000 kB\n')
    (root / 'etc/config/network').write_text("config interface 'lan'\n")
    # Supply only the hardware and backup facilities absent from a non-booted root.
    script(root / "usr/sbin/df", "echo root 131072 32768 98304 25% /")
    script(root / 'usr/sbin/ubus', """echo '{"l3_device":"br-lan","ipv4-address":[{"address":"192.168.5.1","mask":24}]}'""")
    script(root / 'usr/sbin/sysupgrade', 'test "$1" = -b && tar czf "$2" etc/config/network')
    program = launcher.resolve()
    selected = {}
    if fixtures:
        # Simulate ARM64 metadata only. opkg stages the real ARM binaries, but
        # this isolated x86 root cannot execute them. Test execution on hardware.
        program = Path(shutil.copy2(program, folder))
        selected = dict(ndpi=True, suricata=True)
        for name in selected:
            shutil.copy2(Path(fixtures)/f'wirehound-{name}-openwrt-arm64.whp', folder)
        arch = 'aarch64_cortex-a53_neon-vfpv4'
        script(root/'usr/sbin/uname', 'echo aarch64')
        with (root/'etc/openwrt_release').open('a') as f:
            f.write(f'\nDISTRIB_ARCH={arch}\n')
        with (root/'etc/opkg.conf').open('a') as f:
            f.write(f'\narch all 1\narch noarch 1\narch x86_64 10\narch {arch} 50\n')
        (root/'proc/meminfo').write_text('MemTotal: 512000 kB\nMemAvailable: 410000 kB\n')
        script(root/'usr/sbin/df', 'echo root 524288 32768 491520 6% /')
    if kind == 'GL.iNet':
        with (root / 'usr/lib/opkg/status').open('a') as f:
            f.write('\nPackage: gl-sdk4-ui-core\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n\n')
        (root / 'usr/lib/opkg/info/gl-sdk4-ui-core.list').touch()
    script(folder / 'ssh', """for cmd do :; done
exec unshare -Urnm sh -ec '
 cd "$WH_ROOT"
 mount --bind /dev/null dev/null
 exec chroot . /bin/sh -c "$1"
' _ "$cmd"
""")
    env = dict(os.environ, PATH=str(folder) + ':' + os.environ['PATH'], HOME=str(folder), WH_ROOT=str(root))
    proc = subprocess.Popen([program, '-no-browser'], env=env, stdout=subprocess.PIPE, text=True)
    try:
        proc.stdout.readline()
        url, token = proc.stdout.readline().strip().split('#')
        def api(action, ticket=''):
            req = urllib.request.Request(url+'api', json.dumps(dict(action=action, ticket=ticket, address='192.168.5.1', **selected)).encode(),
                headers={'Origin':url.rstrip('/'), 'Content-Type':'application/json','X-Wizard':token})
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=45) as response:
                return json.load(response)
        report = api('check')
        if os.getenv('WH_SCREENSHOTS') and kind == 'Standard OpenWrt':
            capture(url, token, report)
            report = api("check")
        assert report['ready'] and report['edition'] == kind, report
        result = api('install', report['ticket'])
        assert result.get('installed') and result.get('backup'), result
        if os.getenv('WH_SCREENSHOTS') and kind == 'GL.iNet':
            capture(url, token, result)
        plugins = root/'usr/share/wirehound/plugins'
        for name in selected:
            raw = (plugins/(name+'.whp')).read_bytes()
            assert (plugins/(name+'.whp.setup')).read_text().strip() == hashlib.sha256(raw).hexdigest()
            assert (folder/f'wirehound-{name}-openwrt-arm64.whp').read_bytes()[79:] == raw
        selected.clear()
        assert Path(result['backup']).stat().st_mode & 0o777 == 0o600
        assert api('install', report['ticket']).get('error')
        history = root / 'tmp/wirehound'
        history.mkdir(exist_ok=True)
        (history / 'example').write_bytes(b'preserve me')
        config = root / 'etc/config/wirehound'
        before = config.read_bytes()
        assert api('uninstall', report['ticket']).get('error')
        again = api('check')
        assert not again['ready'] and again['installed'] == result['installed']
        assert again['removable'] and not api('install', again['ticket']).get('installed')
        with config.open('a') as f:
            f.write("\toption test_note 'preserved'\n")
        assert api('uninstall', again['ticket']).get('error')
        assert (root / 'usr/bin/wirehound').exists()
        before = config.read_bytes()
        reviewed = api('check')
        removed = api('uninstall', reviewed['ticket'])
        assert removed.get('removed'), removed
        if fixtures:
            assert not list(plugins.glob('*.whp*'))
        assert (Path(removed['backup']).parent / 'wirehound.uci').read_bytes() == before
        assert not (root / 'usr/bin/wirehound').exists()
        assert not (root / 'etc/init.d/wirehound').exists()
        assert not (root / 'usr/libexec/wirehound-panel').exists()
        assert not (root / 'www/luci-static/resources/view/wirehound.js').exists()
        assert 'preserved' in config.read_text()
        assert (history / 'example').read_bytes() == b'preserve me'
        assert api('uninstall', reviewed['ticket']).get('error')
        assert not api('check')['ready']
        assert not list((root/'tmp').glob('wh-*'))
        print('PASS', kind, result['installed'], 'backup, opkg, uninstall, preserved history and settings, repeat protection, cleanup')
    finally:
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=5)


def capture(url, token, report):
    # Use the running launcher and its actual test responses. Only the example
    # file location is substituted to keep workstation paths out of the guide.
    from playwright.sync_api import sync_playwright
    out = Path(os.environ['WH_SCREENSHOTS'])
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path='/usr/bin/chromium', args=['--no-sandbox'])
        page = browser.new_page(viewport={'width':680, 'height':780})
        page.goto(url+'#'+token)
        page.fill('#address', '192.168.5.1')
        page.locator('#address').blur()
        def shot(name):
            page.locator('main').screenshot(path=out / ('setup-'+name+'.png'))
        if report['ready']:
            shot('connect')
            page.get_by_role('button', name='Check router').click()
            page.locator('#install').wait_for()
            shot('review')
        else:
            page.evaluate('r => { form.hidden = true; target = "192.168.5.1"; show(r,"install"); }',
                          dict(report, backup='~/Wirehound-backup-example/settings.tar.gz'))
            shot('finish')
            # An existing HTTPS installation opens directly from the wizard.
            page.evaluate('r => show(r,"check")',dict(report,backup='', ticket='example', removable=True, dashboard='https://192.168.5.1:8787/',
                          guide='Monitoring is running. Check the local certificate fingerprint in the router panel before signing in.'))
            shot('existing')
            page.locator('#uninstall').click()
            shot('uninstall')
            page.locator('#cancel-uninstall').click()
        browser.close()


for edition in ['Standard OpenWrt', 'GL.iNet']:
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp), edition)

    if os.getenv('WIREHOUND_SIGNED_FIXTURES'):
        with tempfile.TemporaryDirectory() as tmp:
            run(Path(tmp), edition, os.environ['WIREHOUND_SIGNED_FIXTURES'])
