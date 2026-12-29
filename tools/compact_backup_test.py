"""Exercise the OPNsense snapshot helper on isolated, synthetic files."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main(base):
    run = base / "run"
    upgrade = run / "wirehound-upgrade"
    upgrade.mkdir(parents=True)
    upgrade.chmod(0o755)
    lock = run / "wirehound-apply.lock"
    lock.touch()
    state = upgrade / "state"
    state.write_text("confirmed\n")
    state.chmod(0o644)
    # Only the synthetic script gets different roots and maps both owners to
    # the caller. No runtime path or account overrides exist in the real tool.
    src = Path(__file__).resolve().parents[1] / "packaging/opnsense/compact-backup.sh"
    script = src.read_text()
    for before, after in [
        ('service=$(id -u wirehound); [ "$service" -gt 0 ] || exit 77', "service=$(id -u)"),
        ("const OWNER = 0;", f"const OWNER = {os.getuid()};"),
        ("const STAGE = '/var/tmp';", f"const STAGE = '{base}';"),
        ("const RUN = '/var/run';", f"const RUN = '{run}';"),
    ]:
        assert script.count(before) == 1
        script = script.replace(before, after)
    helper = base / "compact.sh"
    helper.write_text(script)

    def snapshot(n, payload):
        stage = base / f"wh{n}.A2b4c6d8"
        saved = base / f"wh{n}bak.Z2y4x6w8" / "saved"
        stage.mkdir()
        saved.mkdir(parents=True)
        (stage / "state").write_text("confirmed\n")
        (stage / "recovery.path").write_text(str(saved.parent) + "\n")
        files = {"wirehound.db": payload, "wirehound.toml": b'profile = "heavy"\n'}
        for name, body in files.items():
            (saved / name).write_bytes(body)
        manifest = {name: sha(body) for name, body in files.items()}
        (saved / "manifest.json").write_text(json.dumps(manifest, separators=(",", ":")))
        return stage, saved / "wirehound.db"

    old = bytes(range(256)) * 1051
    newer = old + b"new"
    a, raw = snapshot(130, old)
    b, latest = snapshot(131, newer)
    root = raw.parent.parent
    archive = root / "wirehound.db.zst"
    checksum = root / "wirehound.db.zst.sha256"
    notes = root / "RESTORE.txt"
    records = (a, b, sha(old), str(len(old)))

    def check(mode, *args, reject=False):
        cmd = ["sh", helper, mode, *(args or records)]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        assert str(base) not in r.stderr + r.stdout
        assert r.returncode == int(reject), (mode, r.returncode, r.stderr)
        if reject:
            assert not r.stdout and r.stderr.strip() and len(r.stderr.splitlines()) == 1
            assert "/" not in r.stderr and sha(old) not in r.stderr and "Unexpected failure" not in r.stderr
        else:
            assert not r.stderr
        assert latest.read_bytes() == newer
        return r.stdout

    check("dry-run")
    assert not archive.exists()
    check("finish", reject=True)
    check("prepare", a, b, sha(newer), str(len(old)), reject=True)
    check("prepare", a, b, sha(old), str(len(old) + 1), reject=True)
    check("prepare", b, a, sha(newer), str(len(newer)), reject=True)
    check("inventory", a, a, reject=True)
    check("inventory", str(a) + "/../" + a.name, reject=True)
    with lock.open() as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        check("prepare", reject=True)
    state.write_text("testing\n")
    check("prepare", reject=True)
    state.write_text("confirmed\n")
    raw.chmod(0o644)
    check("prepare", reject=True)
    raw.chmod(0o600)
    alias = base / "linked"
    os.link(raw, alias)
    check("prepare", reject=True)
    alias.unlink()
    manifest = raw.parent / "manifest.json"
    original_manifest = manifest.read_bytes()
    manifest.write_bytes(original_manifest.replace(b"wirehound.toml", b"../../other"))
    check("prepare", reject=True)
    manifest.write_bytes(original_manifest)
    archive.symlink_to(latest)
    check("prepare", reject=True)
    archive.unlink()
    check("prepare")
    check("prepare")
    packed = archive.read_bytes()
    assert raw.read_bytes() == old and len(packed) < len(old)
    assert subprocess.check_output(["zstd", "-qdc", archive]) == old
    check("inventory", a, b, reject=True)
    # A failed prepare may have published the archive before one or both
    # sidecars. Reject conflicting data and never rewrite an existing file.
    note = notes.read_bytes()
    archive_id = archive.stat().st_ino
    notes.unlink()
    checksum.unlink()
    check("dry-run")
    check("finish", reject=True)
    check("verify", reject=True)
    check("inventory", a, b, reject=True)
    archive.write_bytes(packed[:-1])
    check("prepare", reject=True)
    archive.write_bytes(subprocess.check_output(["zstd", "-qc"], input=old[::-1]))
    check("prepare", reject=True)
    archive.write_bytes(packed)
    raw.write_bytes(old[::-1])
    check("prepare", reject=True)
    raw.write_bytes(old)
    assert not notes.exists() and not checksum.exists()
    checksum.write_text(sha(old))
    check("prepare", reject=True)
    assert checksum.read_text() == sha(old) and not notes.exists()
    checksum.unlink()
    notes.write_text("unrelated")
    check("prepare", reject=True)
    assert notes.read_text() == "unrelated" and not checksum.exists()
    notes.unlink()
    check("prepare")
    for missing, keep in [(notes, checksum), (checksum, notes)]:
        missing.unlink()
        previous = keep.stat()
        check("prepare")
        assert keep.stat().st_ino == previous.st_ino and keep.stat().st_mtime_ns == previous.st_mtime_ns
        assert archive.stat().st_ino == archive_id and archive.read_bytes() == packed
        assert notes.read_bytes() == note and checksum.read_text().strip() == sha(packed)
    for bad in (packed[:-1], packed + b"garbage"):
        archive.write_bytes(bad)
        checksum.write_text(sha(bad) + "\n")
        check("finish", reject=True)
        assert raw.read_bytes() == old
    archive.write_bytes(packed)
    check("finish", reject=True)
    checksum.write_text(sha(packed) + "\n")
    (b / "state").write_text("pending\n")
    check("finish", reject=True)
    (b / "state").write_text("confirmed\n")
    check("verify")
    assert raw.read_bytes() == old
    check("finish")
    check("finish")
    check("verify")
    assert not raw.exists() and archive.read_bytes() == packed and manifest.read_bytes() == original_manifest
    report = upgrade / "backups.json"
    check("inventory", a, b)
    assert not report.exists()
    report.write_text("unrelated")
    report.chmod(0o644)
    check("publish", a, b, reject=True)
    assert report.read_text() == "unrelated"
    report.unlink()
    result = json.loads(check("publish", a, b))
    assert json.loads(report.read_text()) == result and stat.S_IMODE(report.stat().st_mode) == 0o644
    assert result.pop("AsOf") > 0
    assert result == {"Version": 1, "Backups": 2, "Compressed": 1,
                      "Bytes": len(packed) + len(newer), "OriginalBytes": len(old) + len(newer)}
    notes.write_text("Legacy recovery note\n")
    assert json.loads(check("publish", a, b))["OriginalBytes"] is None
    checksum.unlink()
    check("prepare", reject=True)
    assert not checksum.exists() and archive.read_bytes() == packed
    print("PASS synthetic preparation, interruption recovery, comparison, refusal, idempotence and inventory")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        main(Path(directory).resolve())
