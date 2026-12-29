#!/bin/sh
# Run only on a clean disposable lab guest after install and before opening LuCI.
set -eu
[ "$(uci get wirehound.main.setup_pending)" = 1 ]
[ "$(uci get wirehound.main.enabled)" = 0 ]
before=$(sha256sum /etc/config/wirehound)
rev=$(ubus call wirehound.setup inspect | jsonfilter -e '@.revision')
[ "$rev" = "${before%% *}" ]
reject() {
    reply=$(ubus call wirehound.setup finish "$(printf '{"revision":"%s","network":"%s","volume":"%s","access":"%s","port":"%s","verifier":""}' "$1" "$2" "$3" "$4" "$5")")
    result=$(echo "$reply" | jsonfilter -e '@.error')
    [ "$result" = "$6" ] || { echo "Expected $6, got $result"; exit 1; }
    [ "$before" = "$(sha256sum /etc/config/wirehound)" ]
    if /etc/init.d/wirehound running; then exit 1; fi
    echo "PASS rejected $6"
}
reject stale lan '' loopback 8789 changed
reject "$rev" wan '' loopback 8789 network
reject "$rev" lan missing-drive loopback 8789 volume
reject "$rev" lan '' password 8789 password
reject "$rev" lan '' http 8789 access
# Use a temporary unprivileged port inside the allowed range for the conflict.
uhttpd -f -h /www -p 127.0.0.1:8898 &
listener=$!
trap 'kill "$listener" 2>/dev/null || true' EXIT
sleep 1
kill -0 "$listener"
reject "$rev" lan '' loopback 8898 port
