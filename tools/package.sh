#!/bin/sh
# Development only. Reproducible offline builds use the existing module cache.
set -eu
cd "$(dirname "$0")/.."
export CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local
version=$(go run ./cmd/wirehound version | cut -d " " -f 2)
test -n "$version"
output=dist/v$version
mkdir -p "$output"
case "$(go version)" in
  *" go1.27.5 "*) ;;
  *) echo 'Release baseline uses Go 1.27.5. Checksums can differ.' >&2 ;;
esac
for target in linux-amd64 linux-arm64 freebsd-amd64 darwin-arm64; do
    folder="wirehound-$version-$target"
    root="$output/$folder"
    mkdir -p "$root"
    GOOS=${target%-*} GOARCH=${target#*-} go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$root/wirehound" ./cmd/wirehound
    cp LICENSE THIRD_PARTY_NOTICES.txt "$root/"
    sed "1s/^# Wirehound .*/# Wirehound $version/" docs/quickstart.md > "$root/quickstart.md"
    mkdir -p "$root/contracts" "$root/profiles" "$root/showcase/guide"
    cp docs/showcase/guide/first-run.png "$root/showcase/guide/"
    cp contracts/passive-example.yaml contracts/application-test.rules contracts/directory-example.json contracts/packet-test.rules contracts/flow.ndjson contracts/eve.ndjson contracts/evidence.ndjson contracts/policy.json contracts/privacy.json "$root/contracts/"
    cp profiles/*.toml "$root/profiles/"
    chmod 755 "$root/wirehound"
    (cd "$output" && tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' -cf "$folder.tar" "$folder" && gzip -n -f "$folder.tar")
done
(cd "$output" && sha256sum wirehound-*/wirehound wirehound-*.tar.gz > SHA256SUMS && sha256sum -c SHA256SUMS)
