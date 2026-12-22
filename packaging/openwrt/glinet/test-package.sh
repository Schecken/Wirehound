#!/bin/sh
# Run from the checkout on Linux. No router access. Use an isolated test root.
set -eu
image=${1:?path to the x86-64 OpenWrt 24.10.2 rootfs.tar.gz}
echo "5f3725bbeeb4fdfc1a0453de3b15b3f25ed15b5a56878429ea860fad1bf7e6b2  $image" | sha256sum -c -
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
tar xzf "$image" -C "$root"
touch "$root/dev/null"
cp dist/glinet/x86_64/*.ipk "$root/tmp/"
cat >"$root/tmp/test.sh" <<'TEST'
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /var/lock /var/run /var/state /tmp/.uci /tmp/wirehound-run
# Represent the SDK4 UI dependency only inside the temporary stock test root.
cat >>/usr/lib/opkg/status <<'STUB'

Package: gl-sdk4-ui-core
Version: 1
Architecture: all
Status: install ok installed

STUB
touch /usr/lib/opkg/info/gl-sdk4-ui-core.list
opkg install /tmp/wirehound-gl_*.ipk
test -s /usr/lib/oui-httpd/rpc/wirehound
test -s /usr/share/oui/menu.d/wirehound.json
gzip -t /www/views/gl-sdk4-ui-wirehound.common.js.gz
test ! -e /www/luci-static/resources/view/wirehound.js
test "$(uci get wirehound.main.enabled)" = 0
# The service manager is not booted here. Simulate a listener conflict on 8888.
mv /etc/init.d/wirehound /tmp/real
cat >/etc/init.d/wirehound <<'MOCK'
#!/bin/sh
case "$1" in
 running) test -e /tmp/active ;;
 stop) rm -f /tmp/active ;;
 start) [ "$(uci get wirehound.main.port)" != 8888 ] || exit 1
        touch /tmp/active; echo ready >/tmp/wirehound-run/access ;;
 *) exit 1 ;;
esac
MOCK
chmod +x /etc/init.d/wirehound
cat >/usr/sbin/ubus <<'MOCK'
#!/bin/sh
echo '{"ipv4-address":[{"address":"192.168.8.1"}]}'
MOCK
chmod +x /usr/sbin/ubus
panel=/usr/libexec/wirehound-panel
test "$("$panel" status)" = '0 0 loopback 8787 192.168.8.1 ok'
test "$("$panel" apply 1 http 9898)" = '1 1 http 9898 192.168.8.1 ok'
test "$("$panel" apply 1 loopback 8888)" = '1 1 http 9898 192.168.8.1 restored'
if "$panel" apply 1 http 80; then exit 1; fi
mkdir /tmp/wirehound-panel.lock
test "$("$panel" apply 0 loopback 8787)" = '1 1 http 9898 192.168.8.1 busy'
rmdir /tmp/wirehound-panel.lock
test "$("$panel" apply 0 loopback 8787)" = '0 0 loopback 8787 192.168.8.1 ok'
mv /tmp/real /etc/init.d/wirehound
rm /usr/sbin/ubus
opkg remove wirehound-gl
test ! -e /usr/bin/wirehound
test ! -e /usr/share/oui/menu.d/wirehound.json
test ! -e /usr/lib/oui-httpd/rpc/wirehound
echo 'PASS isolated GL package, UCI settings, simulated failed restart, concurrent edit and removal'
TEST
unshare -Urnm sh -ec '
 cd "$1"
 mount --bind /dev/null dev/null
 chroot . /bin/sh /tmp/test.sh
' _ "$root"
