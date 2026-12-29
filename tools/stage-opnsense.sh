#!/bin/sh
# Prepare a transfer archive for a clean, offline OPNsense/FreeBSD amd64 guest.
set -eu
cd "$(dirname "$0")/.."
export CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local GOOS=freebsd GOARCH=amd64
stage=dist/opnsense/stage
mkdir -p "$stage"
repo=${WIREHOUND_FREEBSD_PACKAGES:-logs/target/repo/All}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 tools/stage_engine.py "$repo" "$work/engine" >"$work/assets"
cmp packaging/heavy/assets.sha256 "$work/assets"
python3 tools/build_plugins.py "$work/engine" "$work/plugins" >"$work/packages"
python3 tools/build_ndpi.py "$repo" "$work/plugins" >>"$work/packages"
cmp internal/plugins/packages.sha256 "$work/packages"
mkdir -p "$stage/plugins"
cp "$work/plugins/"*.whp "$stage/plugins/"
go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$stage/wirehound" ./cmd/wirehound
cp packaging/opnsense/Menu.xml packaging/opnsense/ACL.xml packaging/opnsense/settings.inc packaging/opnsense/apply.php packaging/opnsense/services_wirehound.php "$stage/"
cp packaging/opnsense/build.sh packaging/opnsense/manifest.json packaging/opnsense/heavy.toml \
    packaging/opnsense/actions_wirehound.conf packaging/opnsense/wirehound.inc \
    packaging/opnsense/trial.sh packaging/opnsense/boot.sh packaging/opnsense/halt.sh packaging/opnsense/wirehound.rc packaging/opnsense/guest-test.sh packaging/opnsense/standalone-test.sh LICENSE THIRD_PARTY_NOTICES.txt "$stage/"
tar -cf dist/opnsense/bundle.tar -C "$stage" plugins/ndpi.whp plugins/apps.whp plugins/athar.whp plugins/suricata.whp Menu.xml ACL.xml settings.inc apply.php services_wirehound.php wirehound build.sh manifest.json heavy.toml \
    actions_wirehound.conf wirehound.inc trial.sh boot.sh halt.sh wirehound.rc guest-test.sh standalone-test.sh LICENSE THIRD_PARTY_NOTICES.txt
(cd dist/opnsense && sha256sum bundle.tar stage/wirehound >SHA256SUMS && sha256sum -c SHA256SUMS)
