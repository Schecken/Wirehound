#!/bin/sh
# Only run on a disposable, disconnected OPNsense guest with no existing install.
set -eu
[ "${WIREHOUND_DISPOSABLE_VM:-}" = yes ] || exit 64
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ]
[ ! -e /var/db/wirehound ] && [ ! -e /usr/local/etc/wirehound.lan ] || exit 65
pkg info -e os-wirehound && exit 66
set -- ./os-wirehound-*.pkg
[ "$#" = 1 ] && [ -f "$1" ] || exit 67
pkg add "$1"
rc=/usr/local/etc/rc.d/wirehound
if "$rc" start; then echo "Unconfigured service started"; exit 1; fi
iface=$(ifconfig epair create)
other=${iface%a}b
ifconfig "$iface" inet 192.0.2.1/24 up
ifconfig "$other" up
mac=$(ifconfig "$other" | awk '/ether /{print $2;exit}')
arp -s 192.0.2.2 "$mac"
echo "$iface 192.0.2.1/32" >/usr/local/etc/wirehound.lan
"$rc" start
"$rc" status
"$rc" start
test "$(pgrep -xu wirehound wirehound | wc -l | tr -d ' ')" = 1
sockstat -4l | grep '127.0.0.1:8787'
fetch -qo - http://127.0.0.1:8787/ | grep 'Open Wirehound'
# The code stays in the guest. Test the same local API as the dashboard.
url=http://127.0.0.1:8787
umask 077
jar=$(mktemp)
awk '/One-time code/{printf "code=%s",$NF}' /var/run/wirehound/access.txt | curl -fsS -o /dev/null -c "$jar" -H "Origin: $url" --data-binary @- "$url/session"
csrf=$(curl -fsS -b "$jar" "$url/" | sed -n 's/.*id="updates" data-csrf="\([^"]*\)".*/\1/p')
test -n "$csrf"
upload() {
 curl -sS -b "$jar" -H "Origin: $url" -H "X-Wirehound-CSRF: $csrf" --data-binary @- "$url/api/v1/packet-rules"
}
plugin() {
 curl -fsS -b "$jar" -H "Origin: $url" -H "X-Wirehound-CSRF: $csrf" -H "X-Wirehound-Remove: confirm" -X POST "$url/api/v1/plugins/$1/$2" >/dev/null
}
if pgrep -xu wirehound suricata; then exit 1; fi
plugin athar install
plugin athar enable
plugin suricata install
if pgrep -xu wirehound suricata; then exit 1; fi
plugin suricata enable
plugin athar disable
plugin athar remove
test ! -e /var/db/wirehound/plugins/athar
plugin suricata disable
if pgrep -xu wirehound suricata; then exit 1; fi
plugin suricata remove
test ! -e /var/db/wirehound/plugins/suricata
plugin suricata install
plugin suricata enable
plugin athar install
plugin athar enable
echo "PASS offline manager install, activation, independence and removal"
test "$(pgrep -xu wirehound suricata | wc -l | tr -d ' ')" = 1
curl -fsS -b "$jar" "$url/" | grep -q 'Active rules: 427'
echo 'alert icmp $HOME_NET any -> $EXTERNAL_NET any (msg:"Fixture echo"; itype:8; icode:0; sid:9900081; rev:2;)' | upload | grep 'Active rules: 1'
echo 'not a valid rule' | upload | grep 'unchanged'
ping -n -c 3 -s 100 -t 5 192.0.2.2 >/dev/null || :
sleep 3
ps -o user,rss,comm -p "$(pgrep -xu wirehound wirehound)"
"$rc" restart
"$rc" status
test -e /var/db/wirehound/plugins/athar.enabled
test "$(pgrep -xu wirehound suricata | wc -l | tr -d ' ')" = 1
"$rc" stop
if "$rc" status; then exit 1; fi
db=/var/db/wirehound/wirehound.db
amount=$(sqlite3 "$db" "select sum(bytes_decimal) from contribution where peer='192.0.2.2' and direction='upload'")
echo "Expected 384 bytes, observed $amount"
test "$amount" = 384
test "$(sqlite3 "$db" "SELECT sum(hits) FROM signature WHERE rule=9900081 AND revision=2 AND action='allowed'")" = 3
test -s /var/db/wirehound/suricata.rules
echo "PASS three native signature alerts and unchanged byte totals"
"$rc" start
pkg delete -y os-wirehound
test -s "$db"
test ! -e "$rc"
if pgrep -xu wirehound wirehound || pgrep -xu wirehound suricata; then exit 1; fi
ifconfig "$iface" destroy
echo "PASS standalone Heavy lifecycle and accounting"
