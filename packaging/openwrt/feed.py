"""Produce private files only. No upload, package publication or network service."""
import argparse
import base64
import gzip
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile

from build import build, checksums, HERE, ROOT, TARGETS, VERSION


def member(data, name):
    with tarfile.open(mode='r:gz', fileobj=io.BytesIO(data)) as tar:
        return tar.extractfile('./' + name).read()


def signed_feed(target, keys, output, usign, version=VERSION):
    secret, public = keys / 'feed.key', keys / 'feed.pub'
    if keys.resolve().is_relative_to(ROOT.resolve()) or keys.resolve().is_relative_to(output.resolve()):
        raise ValueError('Keep the signing key outside the checkout and distribution directory')
    for path in (keys, secret, public):
        info = path.lstat()
        kind = stat.S_ISDIR if path == keys else stat.S_ISREG
        if not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Use a private signing directory (0700) and key files (0600)')
    pub = public.read_bytes()
    if len(pub.splitlines()) != 2 or len(base64.b64decode(pub.splitlines()[1], validate=True)) != 42:
        raise ValueError('Expected a usign public key')
    out = output / target
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        raise FileExistsError('Use a new release directory, never overwrite a published feed')
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        work = Path(tmp)
        package = build(target, work, glinet=True, public_key=pub, version=version)
        data = package.read_bytes()
        if len(data) > 16 << 20:
            raise ValueError('Package exceeds the router import limit')
        control = member(member(data, 'control.tar.gz'), 'control').decode()
        fields = (f'Filename: {package.name}\nSize: {len(data)}\n'
                  f'SHA256sum: {hashlib.sha256(data).hexdigest()}\n')
        index = control.replace('Description: ', fields + 'Description: ').encode() + b'\n'
        manifest = work / 'Packages'
        manifest.write_bytes(index)
        compressed = work / 'Packages.gz'
        compressed.write_bytes(gzip.compress(index, mtime=0))
        signature = work / 'Packages.sig'
        subprocess.run([usign, '-S', '-s', secret, '-m', manifest, '-x', signature,
                        '-c', 'Wirehound private feed'], check=True)
        subprocess.run([usign, '-V', '-p', public, '-m', manifest, '-x', signature], check=True)
        (work / 'feed.pub').write_bytes(pub)
        bundle = package.with_suffix('.whupdate')
        header = b'WH1\n' + base64.b64encode(index) + b'\n' + base64.b64encode(signature.read_bytes()) + b'\n'
        if len(header) > 4096:
            raise ValueError('Import header too large')
        bundle.write_bytes(header + data)
        verifier = work / 'Check-installer.html'
        html = (HERE / 'glinet/check.html').read_bytes()
        for marker, value in {
            b'@PUB@': pub.splitlines()[1],
            b'@ID@': subprocess.check_output([usign, '-F', '-p', public]).strip(),
            b'@SIG@': signature.read_bytes().splitlines()[1],
            b'@INDEX@': base64.b64encode(index),
            b'@ICON@': base64.b64encode((ROOT/'web/hound.svg').read_bytes())
        }.items():
            html = html.replace(marker, value)
        verifier.write_bytes(html)
        checksums(work, [manifest, compressed, signature, package, bundle, work / 'feed.pub', verifier])
        work.rename(out)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('targets', nargs='+', choices=TARGETS)
    parser.add_argument('--keys', type=Path, default=Path.home()/'.local/share/wirehound-signing')
    parser.add_argument('--output', type=Path, default=ROOT/'dist/private-feed'/VERSION)
    parser.add_argument('--usign', default='usign')
    args = parser.parse_args()
    os.umask(0o077)
    for arch in args.targets:
        signed_feed(arch, args.keys, args.output, args.usign)
