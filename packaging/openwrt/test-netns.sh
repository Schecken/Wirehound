#!/bin/sh
# Run from the repository root on a Linux development machine.
set -eu
dir=$(mktemp -d)
trap 'rm -f "$dir/source.test"; rmdir "$dir"' EXIT
CGO_ENABLED=0 go test -c -tags wirehound_openwrt -o "$dir/source.test" ./internal/source
unshare -Urn sh -ec '
 ip link add wh-test0 type veth peer name wh-test1
 ip link set wh-test1 address 02:00:00:00:00:02 up
 ip link set wh-test0 up
 ip addr add 192.0.2.1/24 dev wh-test0
 ip neigh add 192.0.2.2 lladdr 02:00:00:00:00:02 dev wh-test0 nud permanent
 WH_SYNTHETIC_VETH=1 "$1" -test.run "^TestRouter" -test.v
' _ "$dir/source.test"
