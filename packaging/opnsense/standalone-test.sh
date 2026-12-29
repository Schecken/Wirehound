#!/bin/sh
# Disposable, disconnected FreeBSD amd64 guest only. No plugin is needed.
set -eu
[ "${WIREHOUND_DISPOSABLE_VM:-}" = yes ] || exit 64
[ "$(uname -s)-$(uname -m)" = FreeBSD-amd64 ] && [ "$(id -u)" = 0 ]
[ -x ./wirehound ] || exit 65
if pkg info -e os-wirehound || pgrep -x wirehound >/dev/null; then exit 66; fi
if id whfixture >/dev/null 2>&1 || pw groupshow whfixture >/dev/null 2>&1; then exit 67; fi
umask 077
work=$(mktemp -d /tmp/wh-test.XXXXXXXX)
iface=
pid=
owned=
cleanup() {
    if [ -n "$pid" ]; then kill -INT "$pid" 2>/dev/null || :; wait "$pid" || :; fi
    if [ -n "$iface" ]; then ifconfig "$iface" destroy; fi
    if [ -n "$owned" ]; then
        pw userdel whfixture
        if pw groupshow whfixture >/dev/null 2>&1; then pw groupdel whfixture; fi
    fi
}
trap cleanup EXIT
pw useradd whfixture -d /nonexistent -s /usr/sbin/nologin -w no
owned=yes
uid=$(id -u whfixture)
gid=$(id -g whfixture)
chmod 711 "$work"
install -d -m 700 -o "$uid" -g "$gid" "$work/data"
iface=$(ifconfig epair create)
other=${iface%a}b
ifconfig "$iface" inet 192.0.2.1/24 up
ifconfig "$other" up
mac=$(ifconfig "$other" | awk '/ether /{print $2;exit}')
arp -s 192.0.2.2 "$mac"
GOMEMLIMIT=192MiB GOMAXPROCS=2 ./wirehound monitor --profile heavy --data-dir "$work/data" \
    --dataset live --scope lan --local-cidr 192.0.2.1/32 --interface "$iface" \
    --uid "$uid" --gid "$gid" --listen 127.0.0.1:8788 --packet-rules >"$work/access" 2>&1 &
pid=$!
for i in $(jot 30); do
    grep -q '^Open http://127.0.0.1:8788/' "$work/access" && break
    kill -0 "$pid"
    sleep 1
done
test "$(ps -o uid= -p "$pid" | tr -d ' ')" = "$uid"
url=http://127.0.0.1:8788
fetch -qo - "$url/" | grep -q 'Open Wirehound'
awk '/One-time code/{printf "code=%s",$NF}' "$work/access" | curl -fsS -o /dev/null -c "$work/jar" -H "Origin: $url" --data-binary @- "$url/session"
ping -n -c 3 -s 100 -t 5 192.0.2.2 >/dev/null || :
sleep 4
curl -fsS -b "$work/jar" "$url/api/v1/local?dataset=live&layout=wires" | grep -q '192.0.2.2'
kill -INT "$pid"
wait "$pid"
pid=
test "$(sqlite3 "$work/data/wirehound.db" "select sum(bytes_decimal) from contribution where peer='192.0.2.2' and direction='upload'")" = 384
echo "PASS standalone monitor, unprivileged account, authenticated Wires and 384 bytes"
