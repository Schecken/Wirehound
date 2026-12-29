"""Offline installer generation tests. Never run the installer on the build host."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

from installer import HERE, render, rollback_policy


class RollbackTest(unittest.TestCase):
    """Run only the selection fragments with fake UCI, package and service calls."""
    template = (HERE / 'install.sh.in').read_text()
    rpc = (HERE.parent / 'wirehound.manage').read_text()
    setup = r"""
set -eu
state=$PWD/receipts
tmp=$PWD/work
config=$PWD/settings
manager=$state/manager.sh
old=$(cat version)
WH_CURRENT=$old
WH_TARGET=$2
action=$1
fail() { echo "$*" >&2; exit 1; }
uci() {
    case "$*" in
        '-q changes wirehound') [ ! -e pending-error ] && cat pending ;;
        '-q show wirehound.main') cat settings ;;
        '-q get wirehound.main.volume')
            [ ! -e read-error ] || return 1
            grep -q '^wirehound\.main\.volume=' settings || return 1
            sed -n "s/^wirehound\.main\.volume='\(.*\)'$/\1/p" settings ;;
        *) fail "Unexpected UCI call" ;;
    esac
}
field() { case "$1" in action) echo rollback;; target) echo "$WH_TARGET";; esac; }
"""
    # Stop at the transaction boundary. No installer, init script or package manager runs.
    boundary = """
echo stop >>calls
echo stopped >service
case "$action" in
    uninstall) echo uninstall >>calls; echo absent >version ;;
    *) echo replace >>calls; echo "$WH_TARGET" >version ;;
esac
"""

    def selection(self, action):
        if action == 'rpc':
            prelude = self.rpc[self.rpc.index('error()'):self.rpc.index('if [ "$2" = health ]')]
            apply = self.rpc[self.rpc.index('WH_TARGET=$(field target)'):self.rpc.index('# The installer rechecks')]
            # The RPC plugin handles a missing receipt itself, without set -e.
            return 'set +e\n' + prelude + apply
        selection = self.template[self.template.index('# The UI always'):self.template.index('remove_pair()')]
        return selection.replace('# @ROLLBACK_POLICY@', rollback_policy())

    def attempt(self, action, volume='luks:history', service='running', suffix='-r',
                target='8', previous='8', reason=None, current='9', staged=None,
                valid=True, legacy=False, read_error=False, pending_error=False):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / 'receipts').mkdir()
            (root / 'work').mkdir()
            prefix = '1.0.0' + suffix
            settings = "wirehound.main=wirehound\n"
            if volume is not None:
                settings += f"wirehound.main.volume='{volume}'\n"
            files = {'settings': settings if valid else '', 'version': prefix + current, 'service': service,
                     'boot': 'enabled', 'history': 'fixture', 'trust': 'fixture key',
                     'receipts/current': prefix + current,
                     'receipts/manager.sh': 'fixture' if legacy else '# Wirehound rollback guard v1\n',
                     'pending': '', 'calls': ''}
            if read_error:
                files['read-error'] = ''
            if pending_error:
                files['pending-error'] = ''
            if previous is not None:
                files['receipts/previous'] = prefix + previous
            for name, value in files.items():
                (root / name).write_text(value)
            script = self.setup + self.selection(action)
            if staged:
                script += 'new=$(head -n1 "$tmp/target")\ncp "$config" "$tmp/config"\n'
                # Simulate another operator saving settings or replacing the receipt
                # while the package download is in progress.
                if staged == 'volume':
                    files['settings'] += "wirehound.main.volume='luks:history'\n"
                    script += 'echo "wirehound.main.volume=\'luks:history\'" >>"$config"\ncp "$config" "$tmp/config"\n'
                elif staged == 'target':
                    files['receipts/previous'] = prefix + '7'
                    script += 'echo -n "$3" >"$state/previous"\n'
                elif staged == 'pending':
                    files['pending'] = 'wirehound.main.volume=history\n'
                    script += 'echo wirehound.main.volume=history >pending\n'
                elif staged == 'pending-error':
                    files['pending-error'] = ''
                    script += ': >pending-error\n'
                check = self.template.index('if [ "$action" = rollback ]', self.template.index('undo()'))
                script += self.template[check:self.template.index('mkdir -p "$state"', check)]
            script += self.boundary
            result = subprocess.run(['sh', '-c', script, 'fixture', action, prefix + target, prefix + '7'],
                                    cwd=root, text=True, capture_output=True, timeout=5)
            calls = (root / 'calls').read_text().splitlines()
            if reason:
                self.assertEqual(calls, [], result.stderr)
                self.assertIn(reason, (result.stderr + result.stdout).lower())
                self.assertEqual(result.returncode, 0 if action == 'rpc' else 1)
                for name, value in files.items():
                    self.assertEqual((root / name).read_text(), value, name)
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                remove = action == 'uninstall' or previous is None
                self.assertEqual(calls, ['stop', 'uninstall' if remove else 'replace'])

    def test_reject_incompatible_before_mutation(self):
        for action in ('rollback', 'restore-feed', 'rpc'):
            for suffix in ('-', '-r'):
                for service in ('running', 'stopped'):
                    with self.subTest(action=action, suffix=suffix, service=service):
                        self.attempt(action, service=service, suffix=suffix, reason='encrypted')

    def test_supported_rollback_and_explicit_uninstall(self):
        for action in ('rollback', 'restore-feed', 'rpc'):
            self.attempt(action, current='10', target='9', previous='9')
            for volume in ('history', '', None):
                with self.subTest(action=action, volume=volume):
                    self.attempt(action, volume=volume)
        self.attempt('uninstall', previous=None)
        self.attempt('rollback', volume='history', previous=None)

    def test_recheck_after_staging(self):
        for action in ('rollback', 'restore-feed'):
            self.attempt(action, volume=None, staged='volume', reason='encrypted')
            self.attempt(action, volume='history', staged='target', reason='revision changed')
            self.attempt(action, volume='history', staged='pending', reason='pending')
            self.attempt(action, volume='history', staged='pending-error', reason='settings')
            self.attempt(action, volume='history', staged='unchanged')

    def test_unknown_settings_fail_closed(self):
        for action in ('rollback', 'restore-feed', 'rpc'):
            self.attempt(action, valid=False, reason='settings')
            self.attempt(action, read_error=True, reason='settings')
            self.attempt(action, pending_error=True, volume='history', reason='settings')
            for volume in ('luks:', 'luks:../oops', '@list'):
                self.attempt(action, volume=volume, reason='settings')

    def test_legacy_manager_needs_guarded_standalone_installer(self):
        self.attempt('rpc', volume='history', legacy=True, reason='installer')
        self.attempt('rollback', volume='history', legacy=True)

    def test_missing_or_stale_target(self):
        self.attempt('rollback', previous=None, reason='encrypted')
        for previous in (None, '7'):
            self.attempt('restore-feed', volume='history', previous=previous, reason='matching')
            self.attempt('rpc', volume='history', previous=previous, reason='changed')


class InstallerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.files = {}
        for arch in ('aarch64_generic', 'x86_64'):
            self.files[f'trust/wirehound-{arch}.pem'] = f'public {arch}'
            for name in ('packages.adb', 'wirehound-1.0.0-r3.apk', 'luci-app-wirehound-1.0.0-r3.apk'):
                self.files[f'25.12-{arch}/{name}'] = f'{arch} {name}'
        self.files['trust/0011223344556677'] = "test'key"
        for name in ('Packages', 'Packages.sig', 'wirehound_1.0.0-3_x86_64.ipk',
                     'luci-app-wirehound_1.0.0-3_all.ipk'):
            self.files[f'24.10-x86_64/{name}'] = name
        sums = []
        for name, content in self.files.items():
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(content)
            sums.append(f'{hashlib.sha256(content.encode()).hexdigest()}  {name}\n')
        (self.root / 'SHA256SUMS').write_text(''.join(sums))

    def test_complete_shell(self):
        script = render(self.root)
        subprocess.run(['sh', '-n'], input=script, text=True, check=True)
        self.assertNotIn('@TARGETS@', script)
        self.assertNotIn('@ROLLBACK_POLICY@', script)
        self.assertIn(rollback_policy(), script)
        self.assertIn('# Wirehound rollback guard v1', script.splitlines())
        for name, content in self.files.items():
            if not name.startswith('trust/'):
                self.assertIn(hashlib.sha256(content.encode()).hexdigest(), script)

    def test_update_receipts(self):
        receipts = {}
        script = render(self.root, receipts)
        self.assertNotIn('@UPDATE_KEY@', script)
        self.assertEqual(set(receipts), {'24.10-x86_64', '25.12-x86_64', '25.12-aarch64_generic'})
        for target, content in receipts.items():
            scope, revision, *lines = content.splitlines()
            self.assertEqual(scope, target)
            self.assertIn(content.split('\n', 1)[1].strip(), script)
            self.assertEqual(len(lines), 4 if target.startswith('24.') else 3)
            for line in lines:
                digest, name = line.split('  ')
                self.assertEqual(digest, hashlib.sha256(self.files[f'{target}/{name}'].encode()).hexdigest())
                if name.endswith(('.apk', '.ipk')):
                    self.assertIn(revision, name)

    def test_reject_changed_content(self):
        for name in self.files:
            with self.subTest(name=name):
                path = self.root / name
                path.write_text('changed')
                with self.assertRaisesRegex(ValueError, 'Checksum mismatch'):
                    render(self.root)
                path.write_text(self.files[name])

    def test_reject_ambiguous_core(self):
        (self.root / '25.12-x86_64/wirehound-1.0.0-r2.apk').touch()
        with self.assertRaises(ValueError):
            render(self.root)


if __name__ == '__main__':
    unittest.main()
