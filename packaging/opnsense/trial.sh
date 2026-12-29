#!/bin/sh
# First-install trial only. Run from a trusted root-owned location.
# A detached local watchdog owns the trial. The launch shell can disappear.
set -eu
umask 077
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] || exit 64
base=/var/run/wirehound-trial
rc=/usr/local/etc/rc.d/wirehound
lan=/usr/local/etc/wirehound.lan
options=/usr/local/etc/wirehound.options
marker=/usr/local/etc/wirehound.enabled
healthy() {
    "$rc" status >/dev/null 2>&1 &&
    env -i PATH="$PATH" NO_PROXY=127.0.0.1 fetch -A -T 3 -qo - http://127.0.0.1:8787/ | grep -q 'Open Wirehound'
}
rollback() {
    echo "Rolling back first installation"
    if [ -x "$rc" ]; then "$rc" stop || return 1; fi
    if pkg info -e os-wirehound; then
        [ "$(pkg query '%n-%v' os-wirehound)" = "$(cat "$base/package")" ] || return 1
        pkg delete -y os-wirehound || return 1
    fi
    if [ -f "$lan" ] && cmp -s "$lan" "$base/lan"; then mv "$lan" "$base/retired.lan" || return 1; fi
    if [ -f "$base/options" ] && [ -f "$options" ] && cmp -s "$options" "$base/options"; then
        mv "$options" "$base/retired.options" || return 1
    fi
    if pgrep -x wirehound >/dev/null || pkg info -e os-wirehound; then return 1; fi
    echo reverted >"$base/status"
}
case "${1:-}" in
begin|begin-hour|begin-header-hour)
    [ "$#" = 4 ] || { echo "Usage: trial.sh begin PACKAGE TRUSTED_SHA256 LAN_FILE"; exit 64; }
    [ ! -e /usr/local/etc/wirehound.options ] && [ ! -L /usr/local/etc/wirehound.options ] &&
    [ ! -e "$lan" ] && [ ! -L "$lan" ] && [ ! -e "$marker" ] && [ ! -L "$marker" ] &&
    [ ! -e "$rc" ] && [ ! -e /var/db/wirehound ] && [ ! -e /usr/local/sbin/wirehound ] || exit 65
    if pkg info -e os-wirehound || pgrep -x wirehound >/dev/null || id wirehound >/dev/null 2>&1 || pw groupshow wirehound >/dev/null 2>&1; then exit 65; fi
    [ -f "$2" ] && [ -f "$4" ] && [ "$(stat -f %z "$2")" -lt 67108864 ] &&
    [ "$(stat -f %z "$4")" -le 128 ] || exit 65
    mkdir -m 700 "$base"
    install -m 600 "$2" "$base/candidate.pkg"
    [ "$(sha256 -q "$base/candidate.pkg")" = "$3" ] || exit 66
    [ "$(pkg query -F "$base/candidate.pkg" '%n')" = os-wirehound ] || exit 66
    pkg query -F "$base/candidate.pkg" '%n-%v' >"$base/package"
    install -m 600 "$4" "$base/lan"
    install -m 700 "$0" "$base/guard"
    if [ "$1" != begin ]; then touch "$base/hour"; fi
    if [ "$1" = begin-header-hour ]; then printf '8787 0\n' >"$base/options"; fi
    echo starting >"$base/status"
    daemon -f -P "$base/supervisor.pid" -o "$base/log" /bin/sh "$base/guard" supervise
    echo "Check trial.sh status. Confirmation requires independent gateway checks."
    ;;
supervise)
    [ "$0" = "$base/guard" ] && [ "$(cat "$base/status")" = starting ] || exit 65
    trap 'exit 1' HUP TERM INT
    trap 'rollback || echo recovery-required >"$base/status"' EXIT
    pkg add "$base/candidate.pkg"
    install -m 600 "$base/lan" "$lan"
    if [ -f "$base/options" ]; then install -m 600 "$base/options" "$options"; fi
    "$rc" start
    healthy
    checks=60
    if [ -f "$base/hour" ]; then
        checks=900
        date +%s >"$base/started"
        touch "$base/heartbeat"
    fi
    echo pending >"$base/status"
    i=0
    while [ "$i" -lt "$checks" ]; do
        [ ! -e "$base/abort" ] && [ ! -e "$marker" ] && healthy || exit 1
        if [ -f "$base/hour" ]; then
            now=$(date +%s)
            age=$((now - $(stat -f %m "$base/heartbeat")))
            elapsed=$((now - $(cat "$base/started")))
            [ "$age" -ge 0 ] && [ "$age" -lt 120 ] &&
                [ "$elapsed" -ge 0 ] && [ "$elapsed" -lt 4500 ] || exit 1
        fi
        if [ -f "$base/confirm" ]; then
            if [ -f "$base/hour" ]; then [ "$elapsed" -ge 3600 ] || exit 1; fi
            trap - EXIT
            echo confirmed >"$base/status"
            exit 0
        fi
        sleep 5
        i=$((i+1))
    done
    exit 1
    ;;
status) cat "$base/status" ;;
heartbeat)
    [ "$(cat "$base/status")" = pending ] && [ -f "$base/hour" ] &&
        [ ! -e "$base/abort" ] || exit 65
    now=$(date +%s)
    age=$((now - $(stat -f %m "$base/heartbeat")))
    [ "$age" -ge 0 ] && [ "$age" -lt 120 ] || exit 65
    touch "$base/heartbeat"
    ;;
confirm|abort)
    [ "$(cat "$base/status")" = pending ] || exit 65
    if [ "$1" = confirm ]; then
        if [ -f "$base/hour" ]; then
            elapsed=$(($(date +%s) - $(cat "$base/started")))
            [ "$elapsed" -ge 3600 ] && [ "$elapsed" -lt 4500 ] || exit 65
        fi
        healthy || exit 1
    fi
    touch "$base/$1"
    ;;
*) echo 'Usage: trial.sh begin|begin-hour|begin-header-hour|heartbeat|status|abort|confirm' >&2; exit 64 ;;
esac
