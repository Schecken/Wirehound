"""Build the standalone ash installer from a trusted prepare.py snapshot."""
import argparse
import hashlib
import re
import shlex
from pathlib import Path

HERE = Path(__file__).resolve().parent


def rollback_policy():
    """Keep the standalone installer and LuCI on one saved-volume policy."""
    rpc = (HERE.parent / 'wirehound.manage').read_text()
    start = rpc.index('rollback_policy() {')
    return rpc[start:rpc.index('\n}', start) + 2]


def render(snapshot, receipts=None):
    sums = {}
    for line in (snapshot / 'SHA256SUMS').read_text().splitlines():
        digest, name = line.split('  ', 1)
        sums[name] = digest

    def checked(path):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if sums[path.relative_to(snapshot).as_posix()] != digest:
            raise ValueError(f'Checksum mismatch: {path}')
        return digest

    cases = []
    for series, arch in [('24.10', 'x86_64'), ('25.12', 'x86_64'), ('25.12', 'aarch64_generic')]:
        target = f'{series}-{arch}'
        folder = snapshot / target
        if series == '24.10':
            key, = snapshot.glob('trust/????????????????')
            if not re.fullmatch('[0-9a-f]{16}', key.name):
                raise ValueError('Invalid usign fingerprint')
            core, = folder.glob('wirehound_*_x86_64.ipk')
            version = core.name.split('_')[1]
            ui = folder / f'luci-app-wirehound_{version}_all.ipk'
            files = [folder / 'Packages', folder / 'Packages.sig', core, ui]
        else:
            key = snapshot / 'trust' / f'wirehound-{arch}.pem'
            core, = folder.glob('wirehound-*.apk')
            version = core.stem.removeprefix('wirehound-')
            ui = folder / f'luci-app-wirehound-{version}.apk'
            files = [folder / 'packages.adb', core, ui]
        if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+-r?[0-9]+', version):
            raise ValueError('Unsupported package version')
        checked(key)
        manifest = '\n'.join([version] + [f'{checked(f)}  {f.name}' for f in files])
        if receipts is not None:
            receipts[target] = f'{target}\n{manifest}\n'
        if series == '24.10':
            update_key = shlex.quote(key.read_text().strip())
        cases.append(f'{target}) key={key.name}; public={shlex.quote(key.read_text().strip())}; '
                     f'wanted={shlex.quote(manifest)} ;;')
    template = (HERE / 'install.sh.in').read_text().replace('@UPDATE_KEY@', update_key)
    template = template.replace('# @ROLLBACK_POLICY@', rollback_policy())
    return template.replace('# @TARGETS@', '\n'.join(cases))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    script = render(args.snapshot)
    with args.output.open('x') as dest:
        dest.write(script)
    print(hashlib.sha256(script.encode()).hexdigest(), args.output)
