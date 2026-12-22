"""Rebuild an offline ARM64 module from hash-locked Debian packages."""
import hashlib
import gzip
import io
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

here = Path(__file__).resolve().parent


def collect(root, name):
    files = {}
    libs = root / "usr/lib/aarch64-linux-gnu"
    pending = [root / ("usr/bin/ndpiReader" if name == "ndpi" else "usr/bin/suricata"),
               libs / "ld-linux-aarch64.so.1"]
    while pending:
        path = pending.pop()
        if path.name in files:
            continue
        if not path.resolve(strict=True).is_relative_to(root):
            raise ValueError(path)
        data = path.read_bytes()
        if data[:4] != b"\x7fELF" or data[18:20] != b"\xb7\0":
            raise ValueError(path)
        files[path.name] = data
        elf = subprocess.check_output(["readelf", "-d", path], text=True, env={"LC_ALL":"C"})
        pending.extend(libs / dep for dep in re.findall(r"NEEDED.*?\[(.*?)\]", elf))
    files["NOTICES"] = b"\n".join(path.read_bytes() for path in sorted((root / "usr/share/doc").glob("*/copyright")) if not path.is_symlink())
    if name == "suricata":
        for key in ("classification.config", "reference.config", "threshold.config"):
            files[key] = (root / "etc/suricata" / key).read_bytes()
        sys.path.insert(0, str(here.parents[1] / "tools"))
        import stage_engine
        config = root / "etc/suricata"
        files["default.rules"] = b"\n".join(p.read_bytes() for p in sorted((config / "rules").glob("*.rules")))
        files["suricata.yaml"] = stage_engine.configuration((config / "suricata.yaml").read_text()).encode()
    return files


def build(source, dest, name):
    if name not in ("ndpi", "suricata"):
        raise ValueError(name)
    with tempfile.TemporaryDirectory() as tmp:
        for line in (here / (name + ".deb.sha256")).read_text().splitlines():
            digest, filename = line.split()
            path = source / filename
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError(filename)
            subprocess.run(["dpkg-deb", "-x", path, tmp], check=True)
        files = collect(Path(tmp), name)
    dest.mkdir(exist_ok=True, parents=True)
    output = dest / (name + ".whp")
    with tarfile.open(output, "w", format=tarfile.USTAR_FORMAT) as tar:
        for key, data in sorted(files.items()):
            info = tarfile.TarInfo(key)
            info.mode = 0o700 if key in ("ld-linux-aarch64.so.1", "ndpiReader", "suricata") else 0o600
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
            print(hashlib.sha256(data).hexdigest(), key)
    if name=="suricata":
        output.write_bytes(gzip.compress(output.read_bytes(), compresslevel=6, mtime=0))
    print(hashlib.sha256(output.read_bytes()).hexdigest(), output.name)


if __name__ == "__main__":
    build(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
