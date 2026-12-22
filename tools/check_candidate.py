"""Offline audit of the rc.12 appliance kit. Run from a trusted checkout."""
import argparse
import hashlib
import json
import tarfile
from pathlib import Path
import re
import stat
import subprocess
import sys

ARCHIVE = "wirehound-1.0.0-rc.12-"
PACKAGE = "os-wirehound-1.0.0.r12_53.pkg"
BINARY = "wirehound-freebsd-amd64"
TARGETS = ("darwin-arm64", "freebsd-amd64", "linux-amd64", "linux-arm64")
HEAVY = ARCHIVE.replace("wirehound-", "wirehound-heavy-") + "freebsd-amd64"
FILES = {ARCHIVE + target + ".tar.gz" for target in TARGETS} | {
    PACKAGE, BINARY, "trial.sh", "bundle.tar", HEAVY + ".tar.gz"
}


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path, limit=128 << 20):
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit,
          "invalid type or size for " + path.name)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def member(archive, name, expected):
    # Only examine previously authenticated archives. Never unpack or execute.
    with subprocess.Popen(["tar", "-xOf", str(archive), name], stdout=subprocess.PIPE) as proc:
        try:
            got = hashlib.file_digest(proc.stdout, "sha256").hexdigest()
        finally:
            proc.stdout.close()
        check(proc.wait() == 0 and got == expected, "mismatch in " + archive.name)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result, "duplicate package metadata")
        result[key] = value
    return result


def check_metadata(full, compact, source, files, size):
    expected = dict(source, files=files, flatsize=size, abi="FreeBSD:14:amd64",
                    arch="freebsd:14:x86:64", annotations={"FreeBSD_version": "1403000"})
    check(set(files) == set(source["files"]), "unexpected package file inventory")
    check(full == expected, "package metadata, checksums or install hooks differ")
    check(compact == {k: v for k, v in expected.items() if k not in ("files", "scripts")},
          "compact package metadata differs")


def inspect_package(archive, source):
    # Inspect the authenticated package as a stream. Do not run any hooks or
    # materialise paths from the archive. FreeBSD pkg uses owner/group names.
    executables = {"/usr/local/sbin/wirehound", "/usr/local/etc/rc.d/wirehound",
                   "/usr/local/etc/rc.syshook.d/start/50-wirehound",
                   "/usr/local/etc/rc.syshook.d/stop/50-wirehound"}
    metadata = {"+MANIFEST", "+COMPACT_MANIFEST"}
    remaining = set(source["files"]) | metadata
    manifests, files, total = {}, {}, 0
    with subprocess.Popen(["zstd", "-dqc", "--", str(archive)], stdout=subprocess.PIPE) as proc:
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as package:
                for entry in package:
                    name = entry.name
                    check(name in remaining and entry.isreg() and not entry.issparse(),
                          "unexpected package member")
                    remaining.remove(name)
                    check((entry.uname, entry.gname) == ("root", "wheel") and
                          entry.mode == (0o755 if name in executables else 0o644),
                          "unexpected ownership or mode")
                    check(0 < entry.size <= (65536 if name in metadata else (32 << 20)),
                          "invalid package entry size")
                    with package.extractfile(entry) as stream:
                        if name in metadata:
                            manifests[name] = json.load(stream, object_pairs_hook=unique_fields)
                        else:
                            total += entry.size
                            check(total <= 64 << 20, "package too large")
                            files[name] = "1$" + hashlib.file_digest(stream, "sha256").hexdigest()
            check(not remaining and not proc.stdout.read(1 << 16).strip(b"\0"),
                  "incomplete package or trailing payload")
        finally:
            proc.stdout.close()
        check(proc.wait() == 0, "package decompression failed")
    check_metadata(manifests["+MANIFEST"], manifests["+COMPACT_MANIFEST"], source, files, total)
    return files


def verify_release(folder, verifier, public_key, pin, signature, expected_manifest):
    """Require the offline signer's independently pinned, distinct public key."""
    check(digest(public_key, 512) == pin, "untrusted release key")
    key = bytes.fromhex(public_key.read_text("ascii").strip())
    lab = bytes.fromhex((folder / "LAB-PUBLIC").read_text("ascii").strip())
    check(len(key) == 32 and key != lab, "release key must differ from lab key")
    digest(signature, 512)
    manifest = folder / "SHA256SUMS"
    check(digest(manifest, 4096) == expected_manifest, "manifest changed after audit")
    subprocess.run([verifier, "verify", public_key, manifest, signature], check=True,
                   stdout=subprocess.DEVNULL, timeout=30)
    check(digest(manifest, 4096) == expected_manifest, "manifest changed during verification")


def audit(folder, verifier, fingerprint):
    key = folder / "LAB-PUBLIC"
    check(digest(key, 512) == fingerprint, "untrusted lab key")
    manifest = folder / "SHA256SUMS"

    def verify(path):
        sig = path.with_name(path.name + ".sig")
        digest(sig, 512)
        subprocess.run([verifier, "verify", key, path, sig], check=True,
                       stdout=subprocess.DEVNULL, timeout=30)

    original = digest(manifest, 4096)
    verify(manifest)
    hashes = {}
    for line in manifest.read_text("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        check(match and match[2] in FILES and match[2] not in hashes, "invalid manifest")
        hashes[match[2]] = match[1]
    check(hashes.keys() == FILES, "incomplete manifest")
    for name, expected in hashes.items():
        path = folder / name
        check(digest(path) == expected, "wrong digest for " + name)
        verify(path)
    stem = ARCHIVE + "freebsd-amd64"
    member(folder / (stem + ".tar.gz"), stem + "/wirehound", hashes[BINARY])
    root = Path(__file__).resolve().parents[1]
    manifest_path = root / "packaging/opnsense/manifest.json"
    member(folder / "bundle.tar", "manifest.json", digest(manifest_path))
    entries = inspect_package(folder / PACKAGE, json.loads(manifest_path.read_bytes()))
    heavy = folder / (HEAVY + ".tar.gz")
    member(heavy, HEAVY + "/wirehound", hashes[BINARY])
    member(heavy, HEAVY + "/heavy.toml", digest(root / "packaging/opnsense/heavy.toml"))
    for line in (root / "internal/plugins/packages.sha256").read_text().splitlines():
        sha, asset = line.split()
        member(folder / "bundle.tar", "plugins/" + asset, sha)
        member(heavy, HEAVY + "/plugins/" + asset, sha)
        check(entries["/usr/local/share/wirehound/plugins/" + asset] == "1$" + sha, "private engine mismatch")
    check(entries["/usr/local/sbin/wirehound"] == "1$" + hashes[BINARY], "package binary differs")
    check(entries["/usr/local/share/wirehound/THIRD_PARTY_NOTICES.txt"] ==
          "1$" + digest(root / "THIRD_PARTY_NOTICES.txt"), "package notices differ")
    member(folder / "bundle.tar", "wirehound", hashes[BINARY])
    member(folder / "bundle.tar", "trial.sh", hashes["trial.sh"])
    trial = Path(__file__).resolve().parents[1] / "packaging/opnsense/trial.sh"
    check(digest(trial) == hashes["trial.sh"], "checkout trial script differs")
    model = "/usr/local/opnsense/mvc/app/models/OPNsense/Wirehound/"
    for name, installed in {
        "Menu.xml": model + "Menu/Menu.xml",
        "ACL.xml": model + "ACL/ACL.xml",
        "services_wirehound.php": "/usr/local/www/services_wirehound.php",
        "settings.inc": "/usr/local/opnsense/scripts/Wirehound/settings.inc",
        "apply.php": "/usr/local/opnsense/scripts/Wirehound/apply.php",
        "actions_wirehound.conf": "/usr/local/opnsense/service/conf/actions.d/actions_wirehound.conf",
        "wirehound.rc": "/usr/local/etc/rc.d/wirehound",
        "wirehound.inc": "/usr/local/etc/inc/plugins.inc.d/wirehound.inc",
        "heavy.toml": "/usr/local/etc/wirehound-heavy.toml",
        "boot.sh": "/usr/local/etc/rc.syshook.d/start/50-wirehound",
        "halt.sh": "/usr/local/etc/rc.syshook.d/stop/50-wirehound",
    }.items():
        expected = digest(trial.parent / name)
        member(folder / "bundle.tar", name, expected)
        check(entries[installed] == "1$" + expected, "package differs for " + name)
    check(digest(manifest, 4096) == original, "manifest changed during audit")
    return original


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kit", type=Path)
    parser.add_argument("trusted_verifier", type=Path)
    parser.add_argument("trusted_public_key_sha256")
    parser.add_argument("--release", nargs=3, metavar=("PUBLIC", "KEY_SHA256", "SIGNATURE"),
                        help="also verify an independent offline signature of SHA256SUMS")
    args = parser.parse_args()
    try:
        folder, verifier = args.kit.resolve(), args.trusted_verifier.resolve()
        checked = audit(folder, verifier, args.trusted_public_key_sha256)
        if args.release:
            key, pin, signature = args.release
            verify_release(folder, verifier, Path(key), pin, Path(signature), checked)
            print("PASS independent release signature and lab audit")
        else:
            print("PASS lab integrity only. Independent release signature unchecked.")
    except (ValueError, OSError, tarfile.TarError, subprocess.SubprocessError) as exc:
        sys.exit("Candidate rejected: " + str(exc))
