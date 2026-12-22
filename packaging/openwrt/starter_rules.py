"""Print a small passive ruleset from the pinned ARM64 Suricata bundle."""
import hashlib
import re
import sys
import tarfile
from pathlib import Path

# DNS names and messages, HTTP request framing, TLS heartbeat and SNI.
IDS = {2240002, 2240003, 224008, 224010,
       2221005, 2221007, 2221015, 2221032,
       2230012, 2230013, 2230014, 2230016, 2230018}


def select(path):
    manifest = Path(__file__).resolve().parents[2] / 'internal/plugins/router_ids.sha256'
    hashes = {name: digest for digest, name in
              (line.split() for line in manifest.read_text().splitlines())}
    with path.open('rb') as f:
        if path.stat().st_size > 24 << 20 or hashlib.file_digest(f, 'sha256').hexdigest() != hashes['suricata.whp']:
            raise ValueError('Expected the pinned ARM64 Suricata package')
        f.seek(0)
        with tarfile.open(fileobj=f, mode='r:gz') as bundle:
            rules = bundle.extractfile('default.rules').read(1 << 20)
    if hashlib.sha256(rules).hexdigest() != hashes['default.rules']:
        raise ValueError('Rule source mismatch')
    selected = {}
    for line in rules.splitlines():
        sid = re.search(rb';\s*sid:\s*(\d+)\s*;', line)
        if sid and int(sid[1]) in IDS:
            if int(sid[1]) in selected or not line.startswith(b'alert ') or not line.endswith(b')'):
                raise ValueError('Unexpected signature')
            selected[int(sid[1])] = line
    if selected.keys() != IDS:
        raise ValueError('Missing signatures')
    return b''.join(line + b'\n' for line in selected.values())


if __name__ == '__main__':
    sys.stdout.buffer.write(select(Path(sys.argv[1])))
