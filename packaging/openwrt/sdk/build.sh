#!/bin/bash
# Run from the repository root with an unpacked, dedicated 25.12 SDK.
set -euo pipefail
umask 022
sdk=$(realpath "${1:?provide the SDK directory}")
test -x "$sdk/staging_dir/host/bin/apk"
case "${2:-x86_64}" in
    x86_64|aarch64_generic) arch=${2:-x86_64} ;;
    *) echo "Unsupported SDK architecture" >&2; exit 1 ;;
esac
test -d "$sdk/staging_dir/target-${arch}_musl"
pkg=$sdk/package/wirehound
mkdir "$pkg"
cp packaging/openwrt/sdk/Makefile "$pkg/"
export PATH="$(go env GOROOT)/bin:$PATH"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 - "$tmp" "$arch" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, "packaging/openwrt")
from build import build
build(sys.argv[2], Path(sys.argv[1]))
PY
for name in wirehound luci-app-wirehound; do
    mkdir "$pkg/$name"
    tar -xzOf "$tmp/${name}_"*.ipk ./data.tar.gz | tar -xzC "$pkg/$name"
done
cd "$sdk"
make defconfig
make package/wirehound/clean package/wirehound/compile V=s
# Authenticate packages via the signed APK repository index, as in the SDK.
chmod 600 private-key.pem
repo=$sdk/wirehound-repo
mkdir "$repo" "$repo/keys"
cp public-key.pem "$repo/keys/"
version=$(sed -n 's/^PKG_VERSION:=//p' "$pkg/Makefile")
release=$(sed -n 's/^PKG_RELEASE:=//p' "$pkg/Makefile")
cp bin/packages/"$arch"/base/{wirehound,luci-app-wirehound}-"$version-r$release.apk" "$repo/"
apk=$sdk/staging_dir/host/bin/apk
"$apk" mkndx --allow-untrusted --sign-key private-key.pem -o "$repo/packages.adb" "$repo/"*.apk
"$apk" --keys-dir "$repo/keys" verify "$repo/packages.adb"
