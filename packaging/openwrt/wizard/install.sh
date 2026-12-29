# Appended to the preflight script. Parameters come only from the trusted bundle.
set -eu
umask 077
exec 9</etc/openwrt_release
flock -n 9 || exit 1
fresh() {
 for f in /etc/config/wirehound /usr/share/wirehound/plugins/ndpi.whp /usr/share/wirehound/plugins/ndpi.whp.setup /usr/share/wirehound/plugins/suricata.whp /usr/share/wirehound/plugins/suricata.whp.setup /usr/bin/wirehound /etc/init.d/wirehound /etc/wirehound-installer /tmp/wirehound /usr/libexec/wirehound-panel /www/luci-static/resources/view/wirehound.js; do
  [ ! -e "$f" ] && [ ! -L "$f" ] || return 1
 done
 inventory=$(opkg list-installed) || return 1
 [ -n "$inventory" ] || return 1
 ! printf '%s\n' "$inventory" | grep -Eq '^(wirehound|wirehound-gl|luci-app-wirehound) - '
}
fresh
dir=$(mktemp -d /tmp/wh-setup.XXXXXXXX)
stage=
trap 'if [ -n "$stage" ]; then rm -f "$stage/body" "$stage/marker"; rmdir "$stage"; fi; rm -f "$dir/core.ipk" "$dir/ui.ipk" "$dir/ndpi.whp" "$dir/suricata.whp"; rmdir "$dir"' EXIT
cd "$dir"
tar -xf -
echo "$1  core.ipk" | sha256sum -c -
if [ -n "$ndpi" ]; then echo "$ndpi  ndpi.whp" | sha256sum -c -; fi
if [ -n "$suricata" ]; then echo "$suricata  suricata.whp" | sha256sum -c -; fi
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
stage_plugin() {
 src=$1.whp
 dest=/usr/share/wirehound/plugins/$src
 [ -d /usr/share/wirehound/plugins ] && [ ! -L /usr/share/wirehound/plugins ] && [ ! -L /usr/share/wirehound ] || exit 1
 # Verify on flash before publishing without overwriting existing files.
 stage=$(mktemp -d /usr/share/wirehound/plugins/.setup.XXXXXXXX)
 cat "$src" > "$stage/body"
 echo "$2  $stage/body" | sha256sum -c -
 echo "$2" > "$stage/marker"
 chmod 644 "$stage/body" "$stage/marker"
 ln "$stage/body" "$dest"
 ln "$stage/marker" "$dest.setup"
 rm "$stage/body" "$stage/marker"
 rmdir "$stage"
 stage=
}
if [ -n "$ndpi" ]; then stage_plugin ndpi "$ndpi"; fi
if [ -n "$suricata" ]; then stage_plugin suricata "$suricata"; fi
echo WIZARD_OK
