#!/bin/sh
# Only the built-in GL admin RPC can invoke this helper through the web UI.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
service=/etc/init.d/wirehound
lock=/tmp/wirehound-panel.lock
umask 077

valid() {
	case "$1:$2" in 0:password|1:password|0:http|1:http|0:loopback|1:loopback) ;; *) return 1 ;; esac
	case "$3" in ''|0*|*[!0-9]*|??????*) return 1 ;; esac
	[ "$3" -ge 1024 ] && [ "$3" -le 65535 ]
}

read_config() {
	enabled=$(uci -q get wirehound.main.enabled) || return 1
	access=$(uci -q get wirehound.main.access) || return 1
	verifier=$(uci -q get wirehound.main.verifier || :)
 case "$verifier" in *[!a-f0-9]*) return 1;; esac
 port=$(uci -q get wirehound.main.port) || return 1
	[ "$(uci -q get wirehound.main.network)" = lan ] && valid "$enabled" "$access" "$port"
}

running() {
	"$service" running >/dev/null 2>&1 && [ -s /tmp/wirehound-run/access ]
}

report() {
	read_config || exit 1
	active=0
	running && active=1
	ip=$(ubus call network.interface.lan status 2>/dev/null | jsonfilter -e '@["ipv4-address"][0].address' 2>/dev/null)
	case "$ip" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) ;; *) ip=0 ;; esac
	printf '%s %s %s %s %s %s\n' "$enabled" "$active" "$access" "$port" "$ip" "$1"
	exit 0
}

save() {
	uci -q batch >/dev/null <<END
set wirehound.main.enabled='$1'
set wirehound.main.access='$2'
set wirehound.main.port='$3'
set wirehound.main.verifier='$4'
commit wirehound
END
}

restart() {
	"$service" stop >/dev/null 2>&1 || :
	for n in 1 2 3 4 5; do
  "$service" running >/dev/null 2>&1 || break
  sleep 1
 done
 if "$service" running >/dev/null 2>&1; then return 1; fi
	[ "$1" = 1 ] || return 0
	"$service" start >/dev/null 2>&1 || return 1
	for i in 1 2 3 4 5; do
		sleep 1
		running && return 0
	done
	return 1
}

if [ "$#" -eq 3 ] && [ "$1" = options ]; then
 mkdir "$lock" 2>/dev/null || report busy
 trap 'rmdir "$lock"' EXIT
 read_config || exit 1
 [ -z "$(uci -q changes wirehound)" ] || report busy
 if [ "$2" != @ram ]; then /usr/libexec/wirehound-volume "$2" >/dev/null || report invalid; fi
 backup=$(mktemp /tmp/wirehound-config.XXXXXXXX) || exit 1
 cp -p /etc/config/wirehound "$backup" || exit 1
 trap 'rm -f "$backup";rmdir "$lock"' EXIT
 uci -q delete wirehound.main.volume || :
 uci -q delete wirehound.main.webhook || :
 if [ "$2" != @ram ]; then uci set "wirehound.main.volume=$2" || exit 1; fi
 if [ "$3" != @off ]; then uci set "wirehound.main.webhook=$3" || exit 1; fi
 if uci commit wirehound && restart "$enabled";then report ok;fi
 uci revert wirehound
 if cp -p "$backup" /etc/config/wirehound && restart "$enabled";then report restored;fi
 report failed
fi
[ "$#" -eq 1 ] && [ "$1" = status ] && report ok
{ [ "$#" -eq 4 ] || { [ "$#" -eq 5 ] && [ "$5" = set ] && [ "$3" = password ]; }; } && [ "$1" = apply ] && valid "$2" "$3" "$4" || exit 1
mkdir "$lock" 2>/dev/null || report busy
trap 'rmdir "$lock"' EXIT
read_config || exit 1
[ -z "$(uci -q changes wirehound)" ] || report busy
next=
if [ "$3" = password ]; then
 if [ "${5:-}" = set ]; then
  next=$(/usr/bin/wirehound dashboard-verifier) || report invalid
 elif [ "$access" = password ]; then next=$verifier; fi
 [ "${#next}" = 96 ] || report invalid
 case "$next" in *[!a-f0-9]*) report invalid;; esac
fi
if save "$2" "$3" "$4" "$next" && restart "$2"; then report ok; fi
if save "$enabled" "$access" "$port" "$verifier" && restart "$enabled"; then report restored; fi
report failed
