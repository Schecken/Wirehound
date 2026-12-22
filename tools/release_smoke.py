"""Acceptance checks on an unpacked, offline Linux archive and synthetic data."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / os.getenv("WIREHOUND_BINARY", "bin/wirehound")
VERSION = subprocess.check_output([APP, "version"], text=True).split()[1]
DIST = ROOT / "dist" / ("v" + VERSION)
NAME = f"wirehound-{VERSION}-linux-amd64"


def main():
    entries = (DIST / "SHA256SUMS").read_text().splitlines()
    assert len(entries) == 8
    for line in entries:
        digest, name = line.split()
        with (DIST / name).open("rb") as stream:
            assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
    contracts = json.loads((ROOT / "contracts/openapi.json").read_text())["components"]["schemas"]
    for schema in contracts.values():
        Draft202012Validator.check_schema(schema)
    with tempfile.TemporaryDirectory() as folder:
        with tarfile.open(DIST / (NAME + ".tar.gz")) as archive:
            archive.extractall(folder, filter="data")
        base = Path(folder, NAME)
        app = base / "wirehound"
        assert app.read_bytes() == APP.read_bytes()

        def cli(*args, raw=None, ok=True):
            result = subprocess.run([app, *args], cwd=base, input=raw, capture_output=True,
                                    timeout=15, env={"HOME": folder, "PATH": ""})
            assert (result.returncode == 0) == ok, (args, result.stderr)
            return result.stdout

        assert VERSION.encode() in cli("version")
        target = ["--data-dir", "data"]
        cli("import", *target, "--dataset", "demo", "--local-cidr", "192.168.1.0/24", "contracts/flow.ndjson")
        for kind in ["evidence", "eve"]:
            cli(kind, *target, "--dataset", "demo", f"contracts/{kind}.ndjson")
        rules = ["--policy", "contracts/policy.json"]
        cli("rules", *target, *rules, "--dataset", "demo", "--apply")
        cli("backup", *target, *rules, "copy")
        cli("restore", *target, "copy", ok=False)
        cli("restore", "--data-dir", "restored", "copy")
        cli("dispatch", "--data-dir", "restored", *rules, "--apply", ok=False)
        assert (base / "restored/delivery.paused").is_file()
        assert not (base / "copy/ring").exists()
        db = sqlite3.connect(base / "restored/wirehound.db")
        assert db.execute("SELECT sum(bytes_decimal),min(identity) FROM contribution").fetchone() == (5500, "Test TV")
        assert db.execute("SELECT count(*) FROM finding").fetchone()[0] == 2
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        db.close()
        os.chmod(base / "restored/wirehound.db", 0o644)
        cli("compact", "--data-dir", "restored", "--dataset", "demo", ok=False)
        raw = subprocess.check_output(["go", "run", "./tools/demo"], cwd=ROOT)
        (base / "source.pcap").write_bytes(raw)
        cli("record", *target, "--profile", "medium", "--segment", "6s", "-", raw=raw)
        manifest = json.loads(cli("ring", *target))
        Draft202012Validator(contracts["Recordings"]).validate(dict(Manifest=manifest,Decoder=False,Export=False))
        assert len(manifest["Segments"]) == 4
        first = manifest["Segments"][0]["ID"]
        cli("pin", *target, "--id", first)
        cli("record", *target, "--profile", "medium", "--files", "1", "source.pcap")
        retained = json.loads(cli("ring", *target))
        assert retained["Expired"] == 3 and len(retained["Segments"]) == 2
        assert retained["Segments"][0]["Pinned"]
        cli("unpin", *target, "--id", first)
        print("Checksums, native archive, backup, restore, permissions, stdin rotation and pins passed")
        if shutil.which("tshark"):
            def fields(path):
                return subprocess.check_output(["tshark","-n","-r",path,"-T","fields",
                    "-e","frame.time_epoch","-e","frame.len","-e","frame.cap_len","-e","ip.src","-e","ip.dst",
                    "-e","ip.proto","-e","udp.srcport","-e","udp.dstport"],cwd=base).splitlines()
            src = fields("source.pcap")
            assert fields(ROOT / "logs/ring.pcapng") == [src[0],src[6]]
            print("Cross-segment browser export matches TShark on timestamps, lengths, IPs, protocol and ports")
        else:
            print("Skipped TShark comparison")


if __name__ == "__main__":
    main()
