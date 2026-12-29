"""Build offline opkg archives using only Go and Python's standard library."""
import argparse
import sys
import gzip
import hashlib
import io
import os
import re
from pathlib import Path
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TARGETS = {"arm_cortex-a7": "arm", "arm_cortex-a7_neon-vfpv4": "arm",
           "aarch64_cortex-a53": "arm64", "aarch64_generic": "arm64",
           "aarch64_cortex-a53_neon-vfpv4": "arm64",
           "aarch64_cortex-a72": "arm64", "x86_64": "amd64"}
VERSION = "1.0.0-9"


def stock_versions(recipe):
    """Read the same literal version fields used by sdk/build.sh."""
    def field(name, pattern):
        values = re.findall(rf"^{name}:=(.*)$", recipe, re.MULTILINE)
        if len(values) != 1 or not re.fullmatch(pattern, values[0]):
            raise ValueError(f"Expected one literal {name} in sdk/Makefile")
        return values[0]

    version = field("PKG_VERSION", r"[0-9]+[.][0-9]+[.][0-9]+")
    release = field("PKG_RELEASE", r"[1-9][0-9]*")
    return f"{version}-{release}", f"{version}-r{release}"


STOCK_VERSION, APK_VERSION = stock_versions((HERE / "sdk/Makefile").read_text())


def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as tar:
        # opkg expects parent directory entries before the files they contain.
        parents = {str(d) for path in files for d in Path(path).parents if str(d) != "."}
        for parent in sorted(parents):
            item = tarfile.TarInfo("./" + parent + "/")
            item.type = tarfile.DIRTYPE
            item.mode = 0o755
            tar.addfile(item)
        for path, (data, mode) in files.items():
            item = tarfile.TarInfo("./" + path)
            item.size = len(data)
            item.mode = mode
            tar.addfile(item, io.BytesIO(data))
    return gzip.compress(out.getvalue(), compresslevel=6, mtime=0)


def package(directory, name, arch, depends, description, files, service=False, version=VERSION):
    header = (f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n"
              f"Depends: {depends}\nSection: net\nPriority: optional\n"
              "Maintainer: Wirehound\n"
              f"Installed-Size: {sum(len(body) for body, _ in files.values())}\n")
    if name == "wirehound-gl":
        header += "Conflicts: wirehound, luci-app-wirehound\n"
    elif name == "wirehound":
        header += "Conflicts: wirehound-gl\n"
    control = {}
    if service:
        header += "Require-User: wirehound:wirehound\n"
        control["conffiles"] = (b"/etc/config/wirehound\n", 0o644)
    header += f"Description: {description}\n"
    control["control"] = (header.encode(), 0o644)
    for hook in ("postinst", "prerm"):
        script = ('#!/bin/sh\n[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0\n'
                  '. "${IPKG_INSTROOT}/lib/functions.sh"\n'
                  f'default_{hook} "$0" "$@"\n')
        control[hook] = (script.encode(), 0o755)
    if name == "luci-app-wirehound":
        control["postinst-pkg"] = (b'#!/bin/sh\n[ -n "$IPKG_INSTROOT" ] || /etc/init.d/rpcd reload\n', 0o755)
    result = directory / f"{name}_{version}_{arch}.ipk"
    result.write_bytes(archive({"debian-binary": (b"2.0\n", 0o644),
                                "data.tar.gz": (archive(files), 0o644),
                                "control.tar.gz": (archive(control), 0o644)}))
    return result


def build(target, directory, glinet=False, public_key=None, version=VERSION):
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "wirehound"
        env = dict(os.environ, GOOS="linux", GOARCH=TARGETS[target], CGO_ENABLED="0",
                   GOARM="7", GOARM64="v8.0", GOAMD64="v1", GOPROXY="off", GOTOOLCHAIN="local")
        subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w",
                        "-tags=wirehound_openwrt", "-o", binary, "./cmd/wirehound"],
                       cwd=ROOT, env=env, check=True)
        files = {
            "usr/bin/wirehound": (binary.read_bytes(), 0o755),
            "usr/share/wirehound/LICENSE": ((ROOT / "LICENSE").read_bytes(), 0o644),
            "usr/share/wirehound/THIRD_PARTY_NOTICES.txt": ((ROOT / "THIRD_PARTY_NOTICES.txt").read_bytes(), 0o644),
            "usr/libexec/wirehound-volume": ((HERE / "wirehound-volume").read_bytes(), 0o755),
            "usr/share/wirehound/usb.toml": ((HERE / "usb.toml").read_bytes(), 0o644),
            "etc/init.d/wirehound": ((HERE / "wirehound.init").read_bytes(), 0o755),
            "usr/libexec/wirehound-start": ((HERE / "wirehound-start").read_bytes(), 0o755),
            "etc/config/wirehound": ((HERE / "wirehound.config").read_bytes(), 0o600),
            "usr/share/wirehound/router.toml": ((HERE / "router.toml").read_bytes(), 0o644)
        }
        sys.path.insert(0, str(ROOT / "tools"))
        import build_plugins
        build_plugins.build(None, Path(tmp), router=True)
        files["usr/share/wirehound/plugins/athar.whp"] = ((Path(tmp) / "athar.whp").read_bytes(), 0o644)
        files["usr/share/wirehound/plugins/apps.whp"] = ((Path(tmp) / "apps.whp").read_bytes(), 0o644)
        depends = "procd, netifd, uci"
        if glinet:
            panel = HERE / "glinet"
            view = (panel / "view.js").read_bytes()
            if public_key is not None:
                view = view.replace(b"var privateUpdates = null;", (panel / "updates.js").read_bytes())
            files.update({
                "usr/share/oui/menu.d/wirehound.json": ((panel / "menu.json").read_bytes(), 0o644),
                "www/views/gl-sdk4-ui-wirehound.common.js.gz": (
                    gzip.compress(view, mtime=0), 0o644),
                "www/wirehound/hound.svg": ((ROOT / "web/hound.svg").read_bytes(), 0o644),
                "usr/lib/oui-httpd/rpc/wirehound": ((panel / "rpc.lua").read_bytes(), 0o644),
                "usr/libexec/wirehound-panel": ((panel / "panel.sh").read_bytes(), 0o755),
            })
            if public_key is not None:
                depends += ", usign"
                files["usr/share/wirehound/import.pub"] = (public_key, 0o644)
                files["usr/libexec/wirehound-import"] = ((panel / "import.sh").read_bytes(), 0o755)
            core = package(directory, "wirehound-gl", target, depends + ", gl-sdk4-ui-core, jsonfilter",
                           "Wirehound local traffic monitor for GL.iNet Admin Panel", files, service=True, version=version)
            checksums(directory, [core])
            return core
        config = "etc/config/wirehound"
        files[config] = (files[config][0] + b"\toption setup_pending '1'\n", 0o600)
        core = package(directory, "wirehound", target, depends,
                       "Wirehound local LAN traffic dashboard", files, service=True, version=STOCK_VERSION)
    ui = package(directory, "luci-app-wirehound", "all", f"wirehound (= {STOCK_VERSION}), luci-base",
                 "Wirehound controls for LuCI", {
        "usr/share/luci/menu.d/luci-app-wirehound.json": ((HERE / "menu.json").read_bytes(), 0o644),
        "usr/share/rpcd/acl.d/luci-app-wirehound.json": ((HERE / "acl.json").read_bytes(), 0o644),
        "usr/libexec/rpcd/wirehound.setup": ((HERE / "wirehound.setup").read_bytes(), 0o755),
        "usr/libexec/rpcd/wirehound.manage": ((HERE / "wirehound.manage").read_bytes(), 0o755),
        "www/luci-static/resources/wirehound/setup.js": ((HERE / "setup.js").read_bytes(), 0o644),
        "www/luci-static/resources/view/wirehound.js": ((HERE / "wirehound.js").read_bytes(), 0o644),
        "www/luci-static/resources/wirehound/hound.svg": ((ROOT / "web/hound.svg").read_bytes(), 0o644)
    }, version=STOCK_VERSION)
    checksums(directory, [core, ui])


def checksums(directory, packages):
    sums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in packages)
    (directory / "SHA256SUMS").write_text(sums)
    print(sums, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("arch", choices=TARGETS)
    parser.add_argument("--glinet", action="store_true", help="one GL SDK4 native IPK without LuCI")
    args = parser.parse_args()
    build(args.arch, ROOT / "dist" / ("glinet" if args.glinet else "openwrt") / args.arch, args.glinet)
