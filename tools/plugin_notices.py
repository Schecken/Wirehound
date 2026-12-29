"""Collect supplemental notices for all four WHP candidates after plugin_sources.py.

Use only the private verified inventory and pinned candidates. This does not
replace human review of the actual builds, linkage, rules, and upstream terms.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile

PINS = Path(__file__).resolve().parents[1] / "internal/plugins"
COMMON = Path("/usr/share/common-licenses")
TEXTS = ("Apache-2.0 Artistic CC0-1.0 GFDL-1.2 GFDL-1.3 GPL GPL-1 GPL-2 GPL-3 "
         "LGPL LGPL-2 LGPL-2.1 LGPL-3").split()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def payload(plugin, engine, pin):
    if plugin.stat().st_size > 20 << 20:
        raise ValueError(plugin)
    data = plugin.read_bytes()
    raw = data[79:]
    pins = [line.split() for line in (PINS / (pin + ".sha256")).read_text().splitlines()]
    if not data.startswith(b"WHP1\n") or [digest(raw), engine + ".whp"] not in pins:
        raise ValueError("Unexpected package " + plugin.name)
    notice = "ndpi-NOTICES" if pin == "packages" and engine == "ndpi" else "NOTICES"
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        texts = archive.extractfile(notice).read(8 << 20)
        rules = archive.extractfile("default.rules").read(1 << 20) if engine == "suricata" else None
    return digest(data), texts, rules


def collect(source, item, rules):
    name, size, sha = next(entry for entry in item["files"] if entry[0].endswith(".tar.gz"))
    if not item["verified"] or ".." in Path(name).parts or Path(name).is_absolute():
        raise ValueError(name)
    path = source / name
    with path.open("rb") as f:
        if path.stat().st_size != size or hashlib.file_digest(f, "sha256").hexdigest() != sha:
            raise ValueError(path)
    upstream = {}
    notices = {}
    with tarfile.open(path, "r|gz") as archive:
        for entry in archive:
            if not entry.isfile():
                continue
            part = entry.name.partition("/")[2]
            base = Path(part).name.lower()
            if part.startswith("rules/") and part.endswith(".rules"):
                upstream[part] = archive.extractfile(entry).read(1 << 20)
            elif re.fullmatch(r"(license|copying|copyright|notice|licence)([._-].*)?", base):
                if entry.size > 1 << 20:
                    raise ValueError(part)
                notices.setdefault(archive.extractfile(entry).read(entry.size), []).append(part)
            elif part.startswith(("src/", "example/")) and part.endswith((".c", ".h", ".rs")):
                # Retain leading copyright and attribution blocks, including
                # constituent third-party code such as Cisco's classifier.
                head = archive.extractfile(entry).read(65536)
                match = re.match(rb"(?:\s*(?:/\*.*?\*/|//[^\n]*\n))+", head, re.S)
                if match and re.search(rb"copyright|license|SPDX", match[0], re.I):
                    notices.setdefault(match[0], []).append(part)
    if rules is not None:
        if not upstream or rules != b"\n".join(data for _, data in sorted(upstream.items())):
            raise ValueError("Rules differ from " + name)
    result = bytearray()
    for content, filenames in notices.items():
        if content and b"\0" not in content:
            result.extend(("\n--- " + ", ".join(filenames) + " ---\n").encode())
            result.extend(content + b"\n")
    if rules is None and b"Cisco Systems" not in result:
        raise ValueError("Missing classifier attribution")
    return bytes(result), dict(archive=name, sha256=sha, rules=sorted(upstream))


def dependency_notices(source, items, engine):
    """Retain distribution credits omitted from abbreviated port notices."""
    result = bytearray()
    if engine == "suricata":
        # Both upstream tarballs omit rust-phf's licence file. Attribution
        # from the matched Debian debian/copyright entry rust/vendor/phf*/*.
        mit = (PINS.parents[1] / "LICENSE").read_bytes().split(b"\n\n", 2)[2]
        result.extend(b"\nrust-phf (phf and phf_shared), MIT License\n"
                      b"Copyright (c) 2014-2016 Steven Fackler <sfackler@gmail.com>\n\n" + mit)
    for item in items:
        if item["engine"] != engine:
            continue
        for name, size, sha in item["files"]:
            if Path(name).name != name or not item["verified"]:
                raise ValueError(name)
            path = source / "distfiles" / name
            with path.open("rb") as f:
                if path.stat().st_size != size or hashlib.file_digest(f, "sha256").hexdigest() != sha:
                    raise ValueError(name)
            with tarfile.open(path, "r|*") as archive:
                for entry in archive:
                    parts = Path(entry.name).parts
                    if not entry.isfile() or len(parts) not in (2, 3):
                        continue
                    if not re.fullmatch(r"authors|(?:licen[cs]es?|copying|copyright|notice)(?:[._-].*)?", parts[-1], re.I):
                        continue
                    if not 0 < entry.size <= 1 << 20:
                        continue
                    text = archive.extractfile(entry).read(entry.size)
                    if b"\0" not in text:
                        result.extend(("\n--- " + entry.name + " ---\n").encode() + text + b"\n")
    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sources", "signed", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    inventory = json.loads((args.sources / "inventory.json").read_text())
    out = args.output
    out.mkdir(parents=True, exist_ok=False)
    (out / "common-licenses").mkdir()
    for license_name in TEXTS:
        (out / "common-licenses" / license_name).write_bytes((COMMON / license_name).read_bytes())
    evidence = {}
    for engine in ("ndpi", "suricata"):
        credits = dependency_notices(args.sources, inventory["freebsd"], engine)
        for target, section in (("freebsd-amd64", "freebsd"), ("openwrt-arm64", "debian")):
            filename = "wirehound-" + engine + "-" + target
            is_deb = section == "debian"
            pin = ("router_ndpi" if engine == "ndpi" else "router_ids") if is_deb else "packages"
            wrapped, text, rules = payload(args.signed / (filename + ".whp"), engine, pin)
            item = next(p for p in inventory[section] if p["source"].split("/")[-1] == engine)
            headers, info = collect(args.sources if is_deb else args.sources / "distfiles", item, rules)
            (out / (filename + ".txt")).write_bytes(
                b"Original package notices. See common-licenses/ for the GNU and Debian texts.\n"
                + text + b"\nAdditional upstream notices and source headers.\n" + headers + credits)
            evidence[filename + ".whp"] = dict(info, wrapper_sha256=wrapped)
    (out / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")


if __name__ == "__main__":
    main()
