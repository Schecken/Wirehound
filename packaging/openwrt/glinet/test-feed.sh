#!/bin/sh
# Two locally signed test releases, stock offline OpenWrt rootfs.
set -eu
image=${1:?supply x86-64 OpenWrt 24.10.2 rootfs.tar.gz}
fixtures=${2:?signed fixtures with 1/x86_64 and 2/x86_64 and 2/arm_cortex-a7}
echo "5f3725bbeeb4fdfc1a0453de3b15b3f25ed15b5a56878429ea860fad1bf7e6b2  $image" | sha256sum -c - >&2
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
tar xzf "$image" -C "$root"
touch "$root/dev/null"
echo "tmpfs /tmp tmpfs rw 0 0" >"$root/proc/mounts"
cp -R "$fixtures/1/x86_64" "$root/feed"
cp -R "$fixtures/2/x86_64" "$root/next"
cp -R "$fixtures/2/arm_cortex-a7" "$root/other"
cp packaging/openwrt/glinet/test-import.lua "$root/test.lua"
cat >"$root/tmp/test.sh" <<'TEST'
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /var/lock /var/run /var/state /tmp/.uci
cat >>/usr/lib/opkg/status <<'STUB'

Package: gl-sdk4-ui-core
Version: 1
Architecture: all
Status: install ok installed

STUB
touch /usr/lib/opkg/info/gl-sdk4-ui-core.list
# Only in this disposable root. The actual update helper pins its own key.
echo 'src/gz wirehound file:///feed' >/etc/opkg/distfeeds.conf
opkg-key add /feed/feed.pub
opkg update
opkg install wirehound-gl
test "$(uci get wirehound.main.enabled)" = 0
uci set wirehound.main.port=9999
uci commit wirehound
rm /etc/opkg/keys/"$(usign -F -p /feed/feed.pub)"
: >/etc/opkg/distfeeds.conf
echo 'PASS signed offline opkg feed install'
TEST
unshare -Urnm sh -ec '
 cd "$1"
 mount --bind /dev/null dev/null
 chroot . /bin/sh /tmp/test.sh >&2
 lua5.1 test.lua
 chroot . /bin/sh -ec "test \"\$(uci get wirehound.main.port)\" = 9999; opkg status wirehound-gl | grep ^Version"
' _ "$root"
