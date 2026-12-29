"""Sign pinned private candidates. Signing alone never authorises distribution."""
import argparse
import base64
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FINGERPRINT = '8cf4635438dd4f74'


def sign(directory, target, output, keys, usign):
    if keys.resolve().is_relative_to(ROOT) or keys.resolve().is_relative_to(output.resolve()):
        raise ValueError('Keep keys outside the source and output trees')
    for path in [keys, keys/'feed.key', keys/'feed.pub']:
        if path.is_symlink() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
            raise ValueError('Expected private signing paths')
    public = keys/'feed.pub'
    if subprocess.check_output([usign, '-F', '-p', public]).decode().strip() != FINGERPRINT:
        raise ValueError('Unexpected release key')
    output.mkdir(parents=True, exist_ok=True)
    for name in ['ndpi', 'suricata']:
        manifest = 'packages.sha256' if target == 'freebsd-amd64' else {
            'ndpi': 'router_ndpi.sha256', 'suricata': 'router_ids.sha256'}[name]
        pins = (ROOT/'internal/plugins'/manifest).read_text().splitlines()
        source = directory/(name+'.whp')
        if not source.is_file() or source.is_symlink() or not 0 < source.stat().st_size <= (20 << 20)-79:
            raise ValueError('Invalid plugin size or type')
        with source.open('rb') as stream:
            data = stream.read(20 << 20)
        if [hashlib.sha256(data).hexdigest(), source.name] not in [line.split() for line in pins]:
            raise ValueError('Wrong engine build or target')
        with tempfile.TemporaryDirectory() as tmp:
            raw, sig = Path(tmp)/'payload', Path(tmp)/'payload.sig'
            raw.write_bytes(data)
            subprocess.run([usign, '-S', '-s', keys/'feed.key', '-m', raw], check=True)
            subprocess.run([usign, '-V', '-p', public, '-m', raw], check=True)
            record = base64.b64decode(sig.read_bytes().splitlines()[1], validate=True)
            if len(record) != 74 or not record.startswith(b'Ed'):
                raise ValueError('Unexpected signature encoding')
            dest = output/f'wirehound-{name}-{target}.whp'
            with dest.open('xb') as stream:
                stream.write(b'WHP1\n'+record+data)
            print(dest.name, hashlib.sha256(dest.read_bytes()).hexdigest())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('target', choices=['freebsd-amd64', 'openwrt-arm64'])
    parser.add_argument('output', type=Path)
    parser.add_argument('--keys', type=Path, default=Path.home()/'.local/share/wirehound-signing')
    parser.add_argument('--usign', default='usign')
    os.umask(0o077)
    sign(**vars(parser.parse_args()))
