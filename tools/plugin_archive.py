"""Pack reviewed source evidence, never the signing directory or scratch files."""
import argparse
import hashlib
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[1]


def bundle(source, notices, output):
    inventory = json.loads((source/'inventory.json').read_text())
    inputs = {}
    def collect(path, name, expected=None):
        if path.is_symlink() or not path.is_file() or Path(name).is_absolute() or '..' in Path(name).parts:
            raise ValueError(name)
        with path.open('rb') as handle:
            digest = hashlib.file_digest(handle, 'sha256').hexdigest()
        if expected and digest != expected:
            raise ValueError('Source digest mismatch: '+name)
        inputs[name] = path
    collect(source/'inventory.json', 'inventory.json')
    for kind in ('debian', 'freebsd'):
        for item in inventory[kind]:
            if not item['verified'] or not item['files']:
                raise ValueError(item['binary'])
            for name, size, digest in item['files']:
                name = ('distfiles/' if kind == 'freebsd' else '') + name
                collect(source/name, name, digest)
    for name in ('ports.tar.gz','ports806.tar.gz'):
        collect(source/name, name, inventory['ports'][name][1])
    for suite in ('archive-trixie','archive-trixie-backports'):
        for ext in ('.InRelease','.xz'):
            collect(source/(suite+ext),suite+ext)
    for file in [*notices.glob('README.txt'), notices/'evidence.json', *notices.glob('wirehound-*.txt'), *(notices/'common-licenses').glob('*')]:
        collect(file,'notices/'+str(file.relative_to(notices)))
    for pattern in ('LICENSE','tools/build_ndpi.py','tools/build_plugins.py','tools/stage_engine.py',
                    'tools/plugin_*.py','tools/sign_plugins.py','packaging/heavy/*','packaging/openwrt/build_engine.py',
                    'packaging/openwrt/*.deb.sha256','packaging/openwrt/glinet/README.md','internal/plugins/*.sha256'):
        for f in ROOT.glob(pattern):
            collect(f,'wirehound/'+str(f.relative_to(ROOT)))
    with tarfile.open(output, 'x') as tar:
        for name,f in sorted(inputs.items()):
            h=tarfile.TarInfo('wirehound-engine-source/'+name)
            h.size=f.stat().st_size
            with f.open('rb') as stream:
                tar.addfile(h,stream)
    with tarfile.open(output) as tar:
        if len(tar.getmembers()) != len(inputs):
            raise ValueError('Incomplete archive')
        for item in tar:
            with inputs[item.name.partition('/')[2]].open('rb') as original:
                if hashlib.file_digest(original,'sha256').digest()!=hashlib.file_digest(tar.extractfile(item),'sha256').digest():
                    raise ValueError(item.name)
    print(len(inputs),'verified archive files')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','notices','output'):
        parser.add_argument(name,type=Path)
    bundle(**vars(parser.parse_args()))
