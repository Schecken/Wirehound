#!/bin/sh
# x86-64 development host only. Requires a previously downloaded official
# OpenWrt 24.10.2 x86-64 rootfs.tar.gz. Never run these commands on a router.
set -eu
image=${1:?path to the x86-64 OpenWrt 24.10.2 rootfs.tar.gz}
echo "5f3725bbeeb4fdfc1a0453de3b15b3f25ed15b5a56878429ea860fad1bf7e6b2  $image" | sha256sum -c -
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
tar xzf "$image" -C "$root"
packages=${2:-dist/openwrt/x86_64}
cp "$packages"/wirehound_*_x86_64.ipk "$packages"/luci-app-wirehound_*_all.ipk contracts/flow.ndjson "$root/tmp/"
touch "$root/dev/null"
cat >"$root/tmp/check.sh" <<'TEST'
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /var/lock /var/run /var/state /tmp/.uci
opkg install /tmp/wirehound_*.ipk /tmp/luci-app-wirehound_*.ipk
test "$(id -u wirehound)" -ne 0
test "$(uci get wirehound.main.enabled)" = 0
test "$(uci get wirehound.main.access)" = loopback
test -x /etc/rc.d/S99wirehound
test -s /www/luci-static/resources/wirehound/hound.svg
test -s /usr/share/luci/menu.d/luci-app-wirehound.json
for pass in 1 2; do
 /usr/libexec/wirehound-start doctor --data-dir /tmp/test --config /usr/share/wirehound/router.toml
 grep -q 'offline by default' /tmp/wirehound-run/access
done
wirehound import --data-dir /tmp/test --config /usr/share/wirehound/router.toml --dataset demo --local-cidr 192.168.1.0/24 /tmp/flow.ndjson
uci set wirehound.main.port=8888
uci commit wirehound
opkg --force-reinstall install /tmp/wirehound_*.ipk
test "$(uci get wirehound.main.port)" = 8888
# Test the real UCI and procd functions without running a booted system.
# Supply synthetic netifd results and record the service request instead.
cat >/tmp/service.sh <<'SERVICE'
initscript=/etc/init.d/wirehound
. /lib/functions.sh
. /lib/functions/procd.sh
. /etc/init.d/wirehound
ubus() { [ "$2" = service ] && echo "$4" >/tmp/service.json; }
uci set wirehound.main.enabled=1
uci set wirehound.main.access=http
uci commit wirehound
network=lan; access=http; port=8888
. /lib/functions/network.sh
router_network || exit 1
port=80; if router_network; then exit 1; fi
port=8888; network=wan; if router_network; then exit 1; fi
network=guest; if router_network; then exit 1; fi
access=loopback; router_network || exit 1
uci set wirehound.main.volume=luks:missing
uci commit wirehound
if (start_service) 2>/dev/null; then exit 1; fi
[ ! -e /tmp/wirehound ] && [ ! -e /mnt/missing ] || exit 1
uci delete wirehound.main.volume
uci commit wirehound
procd_open_service wirehound /etc/init.d/wirehound
start_service || exit 1
procd_close_service
SERVICE
cat >>/lib/functions/network.sh <<'STUB'
network_get_device() { device=br-lan; }
network_get_ipaddr() { addr=192.168.8.1; }
network_get_subnet() { subnet=192.168.8.1/24; }
STUB
sh /tmp/service.sh
grep -q '127.0.0.1:8888' /tmp/service.json
grep -q 'WIREHOUND_HTTPS_LAN' /tmp/service.json
grep -q 'br-lan' /tmp/service.json
opkg remove luci-app-wirehound
opkg remove wirehound
test ! -e /usr/bin/wirehound
test ! -e /etc/rc.d/S99wirehound
test ! -e /usr/share/luci/menu.d/luci-app-wirehound.json
echo 'PASS isolated opkg install, configuration, import, reinstall, procd arguments and removal'
TEST
# Map the service UID as well as root so procd can create a private directory.
unshare -Urnm --map-auto sh -ec '
 cd "$1"
 mount --bind /dev/null dev/null
 chroot . /bin/sh -e /tmp/check.sh
' _ "$root"
