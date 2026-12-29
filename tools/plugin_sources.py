"""Collect source evidence for optional plugins. Success does not certify redistribution.

Pass --deb twice for the directories holding pinned nDPI and IDS binary packages.
Pass --pkg twice for the equivalent FreeBSD package directories. Use --fetch only
when populating a private scratch directory, then rerun offline before review.
Requires Python 3.14 (zstd tar), gpgv, Debian archive keys and dpkg-deb.
The fixed Debian snapshot is historical evidence, never a package update feed.
The ports digests pin observed upstream trees, not signed build provenance.
Review licenses, build flags, patches and reproduction independently.
"""
import argparse
import concurrent.futures
import hashlib
import json
import lzma
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1] / "packaging"
DEBIAN = "https://snapshot.debian.org/archive/debian/20261219T000000Z/"
PORTS = "https://codeload.github.com/opnsense/ports/tar.gz/refs/tags/26.1.11"
PORTS_HASH = "26e2bbfc9a594f941e96d2eaa321af41de49c9d6f6f6d337ddba091770af0b10"


DISTFILES = {
    "boost_1_75_0.tar.gz": "https://downloads.sourceforge.net/project/boost/boost/1.75.0/",
    "intel-hyperscan-v5.4.2_GH0.tar.gz": "https://codeload.github.com/intel/hyperscan/tar.gz/v5.4.2",
    "ntop-nDPI-5.0.d20251224-6ddf2ea_GH0.tar.gz": "https://codeload.github.com/ntop/nDPI/tar.gz/6ddf2ea",
    "libgpg-error-1.61.tar.bz2": "https://gnupg.org/ftp/gcrypt/libgpg-error/",
    "libgcrypt-1.12.2.tar.bz2": "https://gnupg.org/ftp/gcrypt/libgcrypt/",
    "json-c-0.18.tar.gz": "https://s3.amazonaws.com/json-c_releases/releases/",
    "suricata-8.0.6.tar.gz": "https://www.openinfosecfoundation.org/download/",
    "jansson-2.15.0.tar.bz2": "https://github.com/akheron/jansson/releases/download/v2.15.0/",
    "pcre2-10.47.tar.bz2": "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.47/",
    "yaml-0.2.5.tar.gz": "https://pyyaml.org/download/libyaml/",
    "libnet-1.3.tar.gz": "https://github.com/libnet/libnet/releases/download/v1.3/",
    "lz4-1.10.0.tar.gz": "https://github.com/lz4/lz4/releases/download/v1.10.0/",
}

PORT_TREES = {
    "ports.tar.gz": (PORTS, PORTS_HASH),
    "ports806.tar.gz": ("https://codeload.github.com/opnsense/ports/tar.gz/"
                        "05ad7898a96d4028fdce05fe4dc2cb10d7c5548f",
                        "356165c7e8319f6dc5e7a105093f2f33f9b1d7d6e81ef8f0f100f9679c526f0d"),
}


def port_version(recipe):
    fields = dict(re.findall(r"^(PORTVERSION|DISTVERSION|PORTREVISION|PORTEPOCH)=\s*(\S+)",
                             recipe, re.M))
    version = fields.get("PORTVERSION") or fields["DISTVERSION"]
    for key, prefix in (("PORTREVISION", "_"), ("PORTEPOCH", ",")):
        if fields.get(key, "0") != "0":
            version += prefix + fields[key]
    return version


def port_sources(out, pkg, fetch):
    # 26.1.11 ships Suricata 8.0.5. The later 8.0.6 port commit
    # also changes Jansson, so use that revision for Suricata only.
    for filename, (url, sha) in PORT_TREES.items():
        tree = obtain(out / filename, url, fetch, 130_000_000, sha)
        selected = [i for i in pkg if (i["source"] == "opnsense/suricata")
                    == (filename == "ports806.tar.gz")]
        wanted = {i["source"] + "/" + n for i in selected for n in ("Makefile", "distinfo")}
        recipes = {}
        with tarfile.open(tree, "r|gz") as archive:
            for entry in archive:
                name = entry.name.partition("/")[2]
                if entry.isfile() and name in wanted:
                    recipes[name] = archive.extractfile(entry).read(1048576).decode()
                if recipes.keys() == wanted:
                    break
        for item in selected:
            port = item["source"]
            if port_version(recipes[port + "/Makefile"]) != item["version"]:
                raise ValueError("Wrong port revision: " + port)
            info = recipes[port + "/distinfo"]
            sizes = dict(re.findall(r"^SIZE \((.+?)\) = (\d+)$", info, re.M))
            files = [(n, int(sizes[n]), h) for n, h in
                     re.findall(r"^SHA256 \((.+?)\) = ([0-9a-f]{64})$", info, re.M)]
            if not files or len(files) != len(sizes):
                raise ValueError(port)
            item.update(tree=filename, files=files)
            for name, size, checksum in files:
                base = DISTFILES[name]
                yield "distfiles/" + name, (size, checksum, base + name if base.endswith("/") else base)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def obtain(path, url, allow, size=None, sha=None):
    limit = size if size is not None else 1048576
    if path.is_symlink() or any(p.is_symlink() for p in path.parents) or limit > 250_000_000:
        raise ValueError(path)
    if not path.exists() and allow:
        path.parent.mkdir(exist_ok=True, parents=True)
        with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
            with urllib.request.urlopen(url, timeout=90) as response:
                while chunk := response.read(131072):
                    if tmp.tell() + len(chunk) > limit:
                        raise ValueError(url)
                    tmp.write(chunk)
            tmp.flush()
            if sha and digest(Path(tmp.name)) != sha:
                raise ValueError(url)
            path.hardlink_to(tmp.name)
    if not path.is_file() or path.stat().st_size > limit or (sha and digest(path) != sha):
        raise ValueError(path)
    return path


def inventory(kind, dirs):
    entries = []
    files = {"deb": ["openwrt/ndpi.deb", "openwrt/suricata.deb"],
             "pkg": ["heavy/ndpi", "heavy/packages"]}
    for engine, manifest in zip(("ndpi", "suricata"), files[kind]):
        for line in (ROOT / (manifest + ".sha256")).read_text().splitlines():
            expected, filename = line.split()
            path = next((d / filename for d in dirs if (d / filename).is_file()), None)
            if not path or digest(path) != expected:
                raise ValueError(filename)
            item = dict(engine=engine, binary=filename, sha256=expected)
            if kind == "deb":
                ctrl = subprocess.check_output(["dpkg-deb", "-f", path], text=True)
                fields = dict(re.findall(r"^([^ \n:]+): (.+)$", ctrl, re.M))
                name, _, version = fields.get("Source", fields["Package"]).partition(" (")
                item.update(source=name, version=version.rstrip(")") or fields["Version"])
            else:
                with tarfile.open(path) as t:
                    data = json.loads(t.extractfile("+MANIFEST").read(1048576))
                    item.update(source=data["origin"], version=data["version"],
                                licenses=data.get("licenses", []),
                                abi=data.get("abi"), options=data.get("options"),
                                required_libraries=data.get("shlibs_required", []))
            entries.append(item)
    return entries


def index(out, suite, fetch, wanted):
    base = DEBIAN + "dists/" + suite + "/"
    meta = obtain(out / ("archive-" + suite + ".InRelease"), base + "InRelease", fetch)
    subprocess.run(["gpgv", "--keyring", "/usr/share/keyrings/debian-archive-keyring.gpg",
                    meta], check=True)
    signed = meta.read_text()
    if "\nCodename: " + suite + "\n" not in signed:
        raise ValueError(suite)
    path = "main/source/Sources.xz"
    sha, size = re.findall(r"^ ([0-9a-f]{64}) +([0-9]+) main/source/Sources\.xz$", signed, re.M)[0]
    src = obtain(out / ("archive-" + suite + ".xz"), base + path, fetch, int(size), sha)
    with lzma.open(src, "rt") as f:
        block = []
        for line in f:
            if line != "\n":
                block.append(line)
                continue
            section = "".join(block)
            block.clear()
            name = section.split("\n", 1)[0].removeprefix("Package: ")
            if name not in wanted:
                continue
            version = re.search(r"^Version: (.+)$", section, re.M)[1]
            directory = re.search(r"^Directory: (pool/main/[^ ]+?)$", section, re.M)[1]
            files = re.findall(r"^ ([0-9a-f]{64}) +(\d+) +(\S+)$", section, re.M)
            if not files or not any(n.endswith(".dsc") for _, _, n in files):
                raise ValueError(name)
            yield (name, version), [(directory + "/" + n, int(size), sha)
                                   for sha, size, n in files]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--deb", type=Path, action="append", required=True)
    parser.add_argument("--pkg", type=Path, action="append", required=True)
    parser.add_argument("--fetch", action="store_true")
    args = parser.parse_args()
    out = args.out
    out.mkdir(exist_ok=True, parents=True)
    deb = inventory("deb", args.deb)
    pkg = inventory("pkg", args.pkg)
    wanted = {i["source"] for i in deb}
    available = {}
    for suite in ("trixie", "trixie-backports"):
        available.update(index(out, suite, args.fetch, wanted))
    tasks = {}
    for i in deb:
        i["files"] = available.get((i["source"], i["version"]), [])
        for name, size, sha in i["files"]:
            if ".." in Path(name).parts:
                raise ValueError(name)
            tasks[name] = (size, sha, DEBIAN + name)
    tasks.update(port_sources(out, pkg, args.fetch))
    if sum(v[0] for v in tasks.values()) > 800_000_000:
        raise ValueError("Source budget exceeded")

    def check(name):
        size, sha, url = tasks[name]
        try:
            obtain(out / name, url, args.fetch, size, sha)
        except (OSError, ValueError) as error:
            print(name, error, flush=True)
            return name

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        missing = set(filter(None, pool.map(check, tasks)))
    for i in deb:
        i["verified"] = bool(i["files"]) and all(n not in missing for n, _, _ in i["files"])
    for i in pkg:
        i["verified"] = all("distfiles/" + n not in missing for n, _, _ in i["files"])
    report = dict(debian=deb, freebsd=pkg, ports=PORT_TREES, archive=DEBIAN)
    with tempfile.NamedTemporaryFile(mode="w", dir=out, delete=False) as result:
        json.dump(report, result, indent=2)
        result.write("\n")
    Path(result.name).replace(out / "inventory.json")
    print("Debian:", len(deb), "entries,", sum(i["verified"] for i in deb), "verified")
    print("FreeBSD:", len(pkg), "entries,", sum(i["verified"] for i in pkg), "verified")
    if not all(i["verified"] for i in deb + pkg):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
