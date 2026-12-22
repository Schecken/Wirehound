"""Assemble the optional offline FreeBSD reader from pinned package members."""
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile


def build(repo, output):
    files = {}
    notices = []
    pins = Path(__file__).resolve().parents[1] / "packaging/heavy/ndpi.sha256"
    for line in pins.read_text().splitlines():
        digest, name = line.split()
        path = repo / name
        if path.stat().st_size > 20 << 20 or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("offline package mismatch: " + name)
        notices.append((line + "\n").encode())

        def tar(*args):
            return subprocess.check_output(["tar", "--absolute-names", *args])

        for member in sorted(tar("-tf", str(path)).decode().splitlines()):
            if "/share/licenses/" in member and not member.endswith(("catalog.mk", "/")):
                notices.append(tar("-xOf", str(path), member) + b"\n")
            if member == "/usr/local/bin/ndpiReader":
                files["ndpiReader"] = tar("-xOf", str(path), member)
            for lib in ("libndpi.so.5", "libgcrypt.so.20", "libgpg-error.so.0", "libjson-c.so.5"):
                if member.startswith("/usr/local/lib/" + lib + "."):
                    files[lib] = tar("-xOf", str(path), member)
    if len(files) != 5:
        raise ValueError("incomplete nDPI runtime")
    files["ndpi-NOTICES"] = b"".join(notices)
    path = output / "ndpi.whp"
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(files.items()):
            header = tarfile.TarInfo(name)
            header.size = len(data)
            header.mode = 0o755 if name == "ndpiReader" else 0o644
            archive.addfile(header, io.BytesIO(data))
            print(hashlib.sha256(data).hexdigest(), name, file=sys.stderr)
    print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name)


if __name__ == "__main__":
    build(Path(sys.argv[1]), Path(sys.argv[2]))
