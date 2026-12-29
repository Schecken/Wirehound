"""Build a private desktop installer from this checkout without using a package feed."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import build


def installed_size(ipk):
    with tarfile.open(ipk) as package:
        with tarfile.open(fileobj=package.extractfile("./control.tar.gz")) as control:
            fields = control.extractfile("./control").read().decode().splitlines()
    return int(next(line.split(": ")[1] for line in fields if line.startswith("Installed-Size:")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=build.TARGETS, nargs="+")
    parser.add_argument("--output", type=Path, default=build.ROOT / "dist/Wirehound-Setup")
    parser.add_argument("--packages", type=Path, help="also export the bundled IPKs and checksums")
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    os.environ["PATH"] = subprocess.check_output(["go", "env", "GOROOT"], text=True).strip() + "/bin:" + os.environ["PATH"]
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)
        (dest / "go.mod").write_text("module wirehound\n\ngo 1.27.5\n")
        verifier = Path("internal/whpsign/verify.go")
        (dest / verifier.parent).mkdir(parents=True)
        shutil.copyfile(build.ROOT / verifier, dest / verifier)
        for name in ["main.go", "options.go", "signed.go", "index.html", "probe.sh", "install.sh", "uninstall.sh"]:
            shutil.copyfile(HERE / name, dest / name)
        for arch in dict.fromkeys(args.arch):
            for kind in ["gl", "stock"]:
                folder = dest / "files" / arch / kind
                build.build(arch, folder, glinet=kind == "gl")
                if args.packages:
                    shutil.copytree(folder, args.packages / arch / kind, dirs_exist_ok=True)
                sizes = 0
                for ipk in folder.glob("*.ipk"):
                    sizes += installed_size(ipk)
                    ipk.rename(folder / ("ui.ipk" if ipk.name.startswith("luci-") else "core.ipk"))
                (folder / "version").write_text(build.VERSION if kind == "gl" else build.STOCK_VERSION)
                (folder / "bytes").write_text(str(sizes))
                (folder / "SHA256SUMS").unlink()
        subprocess.run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", args.output.resolve(),
                        "main.go", "options.go", "signed.go"], cwd=dest, check=True, env=dict(os.environ, CGO_ENABLED="0", GOPROXY="off"))


if __name__ == "__main__":
    main()
