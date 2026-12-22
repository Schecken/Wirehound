"""Stage a private FreeBSD engine only from pinned offline firmware packages."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / 'packaging/heavy'
LIBS = {'libyaml':'libyaml-0.so.2','libnet':'libnet.so.9','jansson':'libjansson.so.4',
        'liblz4':'liblz4.so.1','hyperscan':'libhs.so.5','pcre2':'libpcre2-8.so.0'}


def configuration(stock):
    return ('%YAML 1.1\n---\n' + stock[stock.index('\nvars:'):stock.index('\ndefault-log-dir:')]
            + stock[stock.index('\napp-layer:'):stock.index('\nasn1-max-frames:')]
            + '\n' + (SPEC / 'engine.yaml').read_text())


def stage(repo, out):
    out.mkdir(mode=0o755, parents=True, exist_ok=False)
    notices = []
    for line in (SPEC / 'packages.sha256').read_text().splitlines():
        digest, name = line.split()
        path = repo / name
        if path.is_symlink() or path.stat().st_size > 40 << 20 or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError('offline package mismatch: ' + name)
        def tar(*args):
            return subprocess.check_output(['tar', '--absolute-names', *args])
        names = tar('-tf', str(path)).decode().splitlines()
        def read(member):
            return tar('-xOf', str(path), member)
        meta = json.loads(read('+COMPACT_MANIFEST'))
        kind = meta['name']
        notices.append((name+' '+digest+'\n').encode())
        for item in sorted(names):
            if '/share/licenses/' in item and not item.endswith(('catalog.mk','/')):
                notices.append(read(item)+b'\n')
        if kind in LIBS:
            lib = LIBS[kind]
            actual, = [n for n in names if n.startswith('/usr/local/lib/'+lib+'.')]
            (out / lib).write_bytes(read(actual))
        elif kind == 'suricata':
            (out / 'suricata').write_bytes(read('/usr/local/bin/suricata'))
            (out / 'suricata').chmod(0o755)
            for f in ('classification.config','reference.config','threshold.config','suricata.yaml'):
                data = read('/usr/local/etc/suricata/'+f+'.sample')
                if f == 'suricata.yaml':
                    data = configuration(data.decode()).encode()
                (out / f).write_bytes(data)
            rules = sorted(n for n in names if '/share/suricata/rules/' in n and n.endswith('.rules'))
            if not rules:
                raise ValueError('no bundled rules')
            (out / 'default.rules').write_bytes(b'\n'.join(read(n) for n in rules))
        else:
            raise ValueError('unexpected package')
    (out / 'NOTICES').write_bytes(b'\n'.join(notices))
    expected = set(LIBS.values()) | {'suricata','NOTICES','classification.config','reference.config',
                                    'threshold.config','suricata.yaml','default.rules'}
    if {p.name for p in out.iterdir()} != expected:
        raise ValueError('engine inventory incomplete')
    for f in sorted(out.iterdir()):
        print(hashlib.sha256(f.read_bytes()).hexdigest(), f.name)


if __name__ == '__main__':
    stage(Path(sys.argv[1]), Path(sys.argv[2]))
