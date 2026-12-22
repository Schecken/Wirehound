"""Create deterministic offline plugin archives from pinned local files only."""
from pathlib import Path
import hashlib
import io
import tarfile
import sys

root = Path(__file__).resolve().parents[1]
spec = root / "packaging/heavy"


def build(engine, output, *, router=False):
    output.mkdir(exist_ok=True, parents=True)
    packages = {}
    if engine is not None:
        packages["suricata"] = {}
        for line in (spec / "assets.sha256").read_text().splitlines():
            digest, name = line.split()
            file = engine / name
            if hashlib.sha256(file.read_bytes()).hexdigest() != digest:
                raise ValueError("engine input differs from reviewed digest")
            packages["suricata"][name] = file
        packages["athar"] = {"athar.json": spec / "athar.json"}
    if router:
        packages["athar"] = {"athar.json": spec / "athar.json"}
    packages["apps"] = {"apps.tsv": spec / "apps.tsv"}
    for key, files in packages.items():
        path = output / (key + ".whp")
        # Use uncompressed USTAR to make the exact content reproducible.
        with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as archive:
            for name, source in sorted(files.items()):
                data = source.read_bytes()
                header = tarfile.TarInfo(name)
                header.size = len(data)
                header.mode = 0o755 if name == "suricata" else 0o644
                archive.addfile(header, io.BytesIO(data))
        print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name)


if __name__ == "__main__":
    build(None if sys.argv[1] == "--apps-only" else Path(sys.argv[1]), Path(sys.argv[2]))
