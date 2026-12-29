set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$(id -u)" = 0 ] && [ -r /etc/openwrt_release ] || exit 1
. /etc/openwrt_release
[ "${DISTRIB_ID:-}" = OpenWrt ] || exit 1
printf 'model=%s\n' "$(head -n 1 /tmp/sysinfo/model 2>/dev/null || uname -m)"
echo "release=$DISTRIB_RELEASE"
echo "arch=$DISTRIB_ARCH"
echo "kernel=$(uname -m)"
if command -v opkg >/dev/null; then
 echo manager=opkg
 opkg print-architecture | awk -v arch="$DISTRIB_ARCH" '$2==arch {print "match=yes"}'
 packages=$(opkg list-installed)
elif command -v apk >/dev/null; then
 echo manager=apk
 packages=$(apk --no-network --repositories-file /dev/null list --installed)
else
 exit 1
fi
version() {
 printf '%s\n' "$packages" | awk -v p="$1" '$1==p && $2=="-" {print $3;exit} index($1,p "-") == 1 && substr($1,length(p)+2,1) ~ /[0-9]/ {print substr($1,length(p)+2);exit}'
}
kind=stock
if [ -f /etc/glversion ] || [ -n "$(version gl-sdk4-ui-core)" ]; then
 kind=gl
 if [ -f /etc/glversion ]; then echo "gl=$(head -1 /etc/glversion)"; fi
fi
echo "kind=$kind"
for p in wirehound wirehound-gl luci-app-wirehound; do echo "$p=$(version "$p")"; done
for f in /etc/config/wirehound /usr/share/wirehound/plugins/ndpi.whp /usr/share/wirehound/plugins/ndpi.whp.setup /usr/share/wirehound/plugins/suricata.whp /usr/share/wirehound/plugins/suricata.whp.setup /usr/bin/wirehound /etc/init.d/wirehound /etc/wirehound-installer /tmp/wirehound /usr/libexec/wirehound-panel /www/luci-static/resources/view/wirehound.js; do
 if [ -e "$f" ] || [ -L "$f" ]; then echo existing=yes; break; fi
done
if [ "$(uci -q get wirehound.main.access || :)" = password ] && [ -x /etc/init.d/wirehound ] && /etc/init.d/wirehound running >/dev/null 2>&1; then
 echo "https=$(uci -q get wirehound.main.port || :)"
fi
deps="procd netifd uci"
if [ "$kind" = gl ]; then deps="$deps gl-sdk4-ui-core jsonfilter"; else deps="$deps luci-base rpcd"; fi
missing=""
for p in $deps; do [ -n "$(version "$p")" ] || missing="$missing $p"; done
for tool in tar sysupgrade ubus jsonfilter flock mktemp sha256sum; do command -v "$tool" >/dev/null || missing="$missing $tool"; done
echo "missing=$missing"
lan=$(ubus call network.interface.lan status || :)
dev=$(echo "$lan" | jsonfilter -e '@.l3_device' || :)
echo "address=$(echo "$lan" | jsonfilter -e '@["ipv4-address"][0].address' || :)"
echo "mask=$(echo "$lan" | jsonfilter -e '@["ipv4-address"][0].mask' || :)"
case "$dev" in lo|wan*) dev="" ;; esac
if [ -n "$dev" ] && [ -d "/sys/class/net/$dev/bridge" ]; then echo bridge=yes; fi
df -k / | awk 'END {print "free="$(NF-2)}'
df -k /tmp | awk 'END {print "tmp="$(NF-2)}'
awk '/^MemAvailable:/ {print "ram="$2} /^MemTotal:/ {print "total="$2}' /proc/meminfo
echo "boot=$(cat /proc/sys/kernel/random/boot_id)"
if [ -e /etc/wirehound-installer ] || [ -L /etc/wirehound-installer ]; then echo managed=yes; fi
if [ -f /etc/config/wirehound ] && [ ! -L /etc/config/wirehound ] && [ -x /etc/init.d/wirehound ]; then
 sha256sum /etc/config/wirehound | awk '{print "config="$1}'
 if ! changes=$(uci -q changes wirehound) || [ -n "$changes" ]; then echo pending=yes; fi
fi
echo done=yes
