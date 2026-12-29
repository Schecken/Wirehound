# Only the unmanaged IPKs identified during review may be removed.
set -eu
umask 077
exec 9</etc/openwrt_release
flock -n 9 || exit 1
config=/etc/config/wirehound
init=/etc/init.d/wirehound
[ ! -e /etc/wirehound-installer ] && [ ! -L /etc/wirehound-installer ] || exit 1
[ -f "$config" ] && [ ! -L "$config" ] && [ -x "$init" ] || exit 1
check_edits() {
 changes=$(uci -q changes wirehound) || exit 1
 [ -z "$changes" ] || exit 1
}
check_edits
packages=$(opkg list-installed)
expected=$1
digest=$2
if [ "$kind" = gl ]; then
 [ "$(version wirehound-gl)" = "$expected" ] && [ -z "$(version wirehound)$(version luci-app-wirehound)" ] || exit 1
 set -- wirehound-gl
else
 [ "$(version wirehound)" = "$expected" ] && [ "$(version luci-app-wirehound)" = "$expected" ] && [ -z "$(version wirehound-gl)" ] || exit 1
 set -- luci-app-wirehound wirehound
fi
opkg --noaction remove "$@"
echo "$digest  $config" | sha256sum -c -
dir=$(mktemp -d /tmp/wh-remove.XXXXXXXX)
trap 'rm -f "$dir/settings"; rmdir "$dir"' EXIT
cp -p "$config" "$dir/settings"
if "$init" running >/dev/null 2>&1; then
 "$init" stop
 i=0
 while "$init" running >/dev/null 2>&1; do
  [ "$i" -lt 20 ] || exit 1
  sleep 1
  i=$((i+1))
 done
fi
check_edits
cmp -s "$config" "$dir/settings"
opkg remove "$@" || status=$?
if [ ! -e "$config" ] && [ ! -L "$config" ]; then cp -p "$dir/settings" "$config"; fi
cmp -s "$config" "$dir/settings"
[ "${status:-0}" = 0 ] || exit 1
packages=$(opkg list-installed)
[ -n "$packages" ] && [ -z "$(version wirehound-gl)$(version wirehound)$(version luci-app-wirehound)" ] || exit 1
[ ! -e "$init" ] && [ ! -e /usr/bin/wirehound ] || exit 1
check_edits
cmp -s "$config" "$dir/settings"
uci set wirehound.main.enabled=0
uci commit wirehound
[ "$(uci get wirehound.main.enabled)" = 0 ]
# Only remove unmodified setup-owned copies. Never touch plugin data or history.
for name in ndpi suricata; do
 file=/usr/share/wirehound/plugins/$name.whp
 [ ! -L /usr/share/wirehound ] && [ ! -L /usr/share/wirehound/plugins ] || continue
 [ -f "$file" ] && [ ! -L "$file" ] && [ -f "$file.setup" ] && [ ! -L "$file.setup" ] || continue
 [ "$(wc -c < "$file.setup")" -eq 65 ] || continue
 actual=$(sha256sum "$file")
 [ "${actual%% *}" = "$(cat "$file.setup")" ] || continue
 rm -f "$file" "$file.setup"
done
echo WIZARD_REMOVED
