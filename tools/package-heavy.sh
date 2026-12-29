#!/bin/sh
# Offline development packaging. Keep the four standalone archives independent.
set -eu
cd "$(dirname "$0")/.."
version=$(go run ./cmd/wirehound version | cut -d " " -f 2)
base=wirehound-$version-freebsd-amd64
output=dist/v$version
stage=dist/opnsense/stage
cmp "$output/$base/wirehound" "$stage/wirehound"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
name=wirehound-heavy-$version-freebsd-amd64
mkdir -p "$work/$name/plugins" "$work/$name/showcase/guide"
cp docs/showcase/guide/first-run.png "$work/$name/showcase/guide/"
cp "$stage/LICENSE" "$stage/wirehound" "$stage/heavy.toml" "$stage/THIRD_PARTY_NOTICES.txt" docs/quickstart.md "$work/$name/"
checks="$PWD/internal/plugins/packages.sha256"
if [ "${1:-}" = --optional ]; then
    grep -E ' (apps|athar)\.whp$' "$checks" > "$work/base.sha256"
    checks="$work/base.sha256"
fi
while read -r checksum asset; do
    cp "$stage/plugins/$asset" "$work/$name/plugins/"
done <"$checks"
(cd "$work/$name/plugins" && sha256sum -c "$checks")
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' -C "$work" -cf "$work/archive.tar" "$name"
gzip -n -c "$work/archive.tar" >"$output/$name.tar.gz"
(cd "$output" && sha256sum "$name.tar.gz" >HEAVY-SHA256SUMS)
