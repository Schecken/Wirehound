"""Offline layout check against an OPNsense core +MANIFEST. No installation."""
import argparse
import json
from pathlib import Path


def check(path, version):
    with path.open("rb") as source:
        raw = source.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("oversize manifest")
    core = json.loads(raw)
    if (core["name"], core["version"], core["abi"]) != ("opnsense", version, "FreeBSD:14:amd64"):
        raise ValueError("unexpected core package, version or ABI")
    files = set(core["files"])
    plugin = Path(__file__).resolve().parents[1] / "packaging/opnsense/manifest.json"
    conflicts = set(json.loads(plugin.read_text())["files"]) & files
    if conflicts:
        raise ValueError("plugin would overwrite core files")
    for name in ("/usr/local/etc/inc/plugins.inc", "/usr/local/sbin/configctl"):
        if name not in files:
            raise ValueError("missing " + name)
    for folder in ("etc/inc/plugins.inc.d", "etc/rc.syshook.d/start",
                   "etc/rc.syshook.d/stop", "opnsense/service/conf/actions.d"):
        if not any(name.startswith("/usr/local/" + folder + "/") for name in files):
            raise ValueError("missing integration directory " + folder)
    print("Layout only, OPNsense", version, core["abi"], "no core path conflicts")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("version")
    args = parser.parse_args()
    check(args.manifest, args.version)
