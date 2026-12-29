"""Prepare a new signed snapshot from trusted local stock-package builds."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build import APK_VERSION, ROOT, STOCK_VERSION
from feed import member
from installer import render


def run(*args):
    return subprocess.check_output(args, timeout=60)


def stage(source, dest):
    if source.is_symlink() or not source.is_file() or not 0 < source.stat().st_size <= 32 << 20:
        raise ValueError(f'Invalid local package: {source}')
    return Path(shutil.copyfile(source, dest / source.name))


def ipks(src, work, keys, usign):
    dest = work / '24.10-x86_64'
    dest.mkdir()
    index = bytearray()
    for name, arch in [('wirehound', 'x86_64'), ('luci-app-wirehound', 'all')]:
        file = stage(src / f'{name}_{STOCK_VERSION}_{arch}.ipk', dest)
        data = file.read_bytes()
        control = member(member(data, 'control.tar.gz'), 'control').decode()
        expected = f'Package: {name}\nVersion: {STOCK_VERSION}\nArchitecture: {arch}\n'
        if not control.startswith(expected):
            raise ValueError(f'Unexpected IPK metadata: {file}')
        fields = (f'Filename: {file.name}\nSize: {len(data)}\n'
                  f'SHA256sum: {hashlib.sha256(data).hexdigest()}\n')
        index.extend((control.replace('Description: ', fields + 'Description: ', 1) + '\n').encode())
    manifest = dest / 'Packages'
    manifest.write_bytes(index)
    (dest / 'Packages.gz').write_bytes(gzip.compress(index, mtime=0))
    run(usign, '-S', '-s', keys / 'opkg.key', '-m', manifest)
    run(usign, '-V', '-p', keys / 'opkg.pub', '-m', manifest)
    kid = run(usign, '-F', '-p', keys / 'opkg.pub').decode().strip()
    shutil.copyfile(keys / 'opkg.pub', work / 'trust' / kid)


def apks(sdk, arch, work, keys):
    apk = sdk / 'staging_dir/host/bin/apk'
    source = sdk / 'wirehound-repo'
    dest = work / f'25.12-{arch}'
    dest.mkdir()
    version = APK_VERSION
    packages = []
    for name, target in [('wirehound', arch), ('luci-app-wirehound', 'noarch')]:
        file = stage(source / f'{name}-{version}.apk', dest)
        info = json.loads(run(apk, 'adbdump', '--format', 'json', file))['info']
        if (info['name'], info['arch'], info['version']) != (name, target, version):
            raise ValueError(f'Unexpected APK metadata: {file}')
        packages.append(file)
    index = dest / 'packages.adb'
    # Only SDK-produced local files are unsigned. Clients verify the signed index.
    run(apk, 'mkndx', '--allow-untrusted', '--sign-key', keys / f'{arch}.key',
        '-o', index, *packages)
    run(apk, '--keys-dir', keys / arch, 'verify', index)
    shutil.copyfile(keys / arch / 'lab.pem', work / 'trust' / f'wirehound-{arch}.pem')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--x86', type=Path, required=True)
    parser.add_argument('--arm', type=Path, required=True)
    parser.add_argument('--ipks', type=Path, default=ROOT / 'dist/openwrt/x86_64')
    parser.add_argument('--keys', type=Path, default=Path.home() / '.local/share/wirehound-lab-signing')
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    keys = args.keys.resolve()
    if keys.is_relative_to(ROOT) or args.output.resolve().is_relative_to(keys):
        raise ValueError('Keep keys outside the checkout and distribution tree')
    for path in (keys, keys / 'opkg.key', keys / 'x86_64.key', keys / 'aarch64_generic.key'):
        info = path.lstat()
        kind = stat.S_ISDIR if path == keys else stat.S_ISREG
        if not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError(f'Private signing path required: {path}')
    if args.output.exists():
        raise FileExistsError('Choose a new snapshot directory')
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        work = Path(tmp)
        (work / 'trust').mkdir()
        ipks(args.ipks, work, keys, args.x86 / 'staging_dir/host/bin/usign')
        apks(args.x86, 'x86_64', work, keys)
        apks(args.arm, 'aarch64_generic', work, keys)
        sums = ''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(work)}\n'
                       for p in sorted(work.glob('*/*')))
        (work / 'SHA256SUMS').write_text(sums)
        installer = work / 'install.sh'
        receipts = {}
        installer.write_text(render(work, receipts))
        usign = args.x86 / 'staging_dir/host/bin/usign'
        for target, content in receipts.items():
            receipt = work / target / 'update.txt'
            receipt.write_text(content)
            run(usign, '-S', '-s', keys / 'opkg.key', '-m', receipt)
            run(usign, '-V', '-p', keys / 'opkg.pub', '-m', receipt)
        with (work / 'SHA256SUMS').open('a') as manifest:
            for path in [installer, *sorted(work.glob('*/*update.txt*'))]:
                manifest.write(f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(work)}\n')
        work.rename(args.output)


if __name__ == '__main__':
    main()
