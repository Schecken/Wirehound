# Appended to the preflight script. Parameters come only from the trusted bundle.
set -eu
umask 077
exec 9</etc/openwrt_release
flock -n 9 || exit 1
fresh() {
 for f in /etc/config/wirehound /usr/bin/wirehound /etc/init.d/wirehound /etc/wirehound-installer /tmp/wirehound /usr/libexec/wirehound-panel /www/luci-static/resources/view/wirehound.js; do
  [ ! -e "$f" ] && [ ! -L "$f" ] || return 1
 done
 inventory=$(opkg list-installed) || return 1
 [ -n "$inventory" ] || return 1
 ! printf '%s\n' "$inventory" | grep -Eq '^(wirehound|wirehound-gl|luci-app-wirehound) - '
}
fresh
dir=$(mktemp -d /tmp/wh-setup.XXXXXXXX)
trap 'rm -f "$dir/core.ipk" "$dir/ui.ipk"; rmdir "$dir"' EXIT
cd "$dir"
tar -xf -
echo "$1  core.ipk" | sha256sum -c -
if [ "$kind" = stock ]; then
 echo "$2  ui.ipk" | sha256sum -c -
 set -- ./core.ipk ./ui.ipk
else
 set -- ./core.ipk
fi
opkg --noaction install "$@"
fresh
opkg install "$@"
[ -x /usr/bin/wirehound ] && [ -f /etc/config/wirehound ] || exit 1
if [ "$kind" = gl ]; then
 [ -x /usr/libexec/wirehound-panel ]
else
 [ -f /www/luci-static/resources/view/wirehound.js ]
fi
echo WIZARD_OK
