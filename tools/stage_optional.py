"""Stage FreeBSD / OPNsense base packages without third-party engine executables.

Run after tools/package.sh in a clean public export. No private engine inputs.
"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile

import build_plugins

root = Path(__file__).resolve().parents[1]
spec = root/'packaging/opnsense'
out = root/'dist/opnsense'
stage = out/'stage'


def main():
    stage.mkdir(parents=True, exist_ok=False)
    manifest = json.loads((spec/'manifest.json').read_text())
    base = 'wirehound-' + manifest['version'].split('_')[0] + '-freebsd-amd64'
    standalone = root/'dist'/('v'+base.split('-')[1])/base
    for file in ('wirehound', 'LICENSE', 'THIRD_PARTY_NOTICES.txt'):
        shutil.copy2(standalone/file, stage/file)
    build_plugins.build(None, stage/'plugins', router=True)
    for row in (root/'internal/plugins/packages.sha256').read_text().splitlines():
        digest, name = row.split()
        if name in ('ndpi.whp', 'suricata.whp'):
            del manifest['files']['/usr/local/share/wirehound/plugins/'+name]
        elif hashlib.sha256((stage/'plugins'/name).read_bytes()).hexdigest() != digest:
            raise ValueError(name)
    for file in ('Menu.xml ACL.xml settings.inc apply.php services_wirehound.php heavy.toml '
                 'actions_wirehound.conf wirehound.inc trial.sh boot.sh halt.sh wirehound.rc').split():
        shutil.copy2(spec/file, stage/file)
    (stage/'manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    script = (spec/'build.sh').read_text().replace('plugins/ndpi.whp ', '').replace('plugins/suricata.whp ', '')
    if 'ndpi.whp' in script or 'suricata.whp' in script:
        raise ValueError('Review changed appliance recipe')
    (stage/'build.sh').write_text(script)
    subprocess.run(['tar','--sort=name','--mtime=@0','--owner=0','--group=0','--numeric-owner',
                    '-cf',out/'bundle.tar','-C',stage,'.'],check=True)
    subprocess.run(['sh', root/'tools/package-heavy.sh','--optional'],check=True)
    with tarfile.open(standalone.parent/(base.replace('wirehound-', 'wirehound-heavy-')+'.tar.gz')) as archive:
        plugins = {Path(i.name).name for i in archive if i.name.endswith('.whp')}
        if plugins != {'apps.whp','athar.whp'}:
            raise ValueError('Unexpected plugins')


if __name__ == '__main__':
    main()
