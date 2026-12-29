#!/bin/sh
# Run inside the isolated FreeBSD amd64 build guest.
set -eu
cd "$(dirname "$0")"
[ "$(uname -s)-$(uname -m)" = FreeBSD-amd64 ]
stage=$(mktemp -d)
prefix=$stage/usr/local
install -d "$prefix/sbin" "$prefix/etc/rc.d" "$prefix/etc/inc/plugins.inc.d" "$prefix/opnsense/service/conf/actions.d" "$prefix/share/wirehound"
install -m 755 wirehound "$prefix/sbin/wirehound"
install -d "$prefix/share/wirehound/plugins"
install -m 644 plugins/ndpi.whp plugins/apps.whp plugins/athar.whp plugins/suricata.whp "$prefix/share/wirehound/plugins/"
install -m 755 wirehound.rc "$prefix/etc/rc.d/wirehound"
install -d "$prefix/etc/rc.syshook.d/start" "$prefix/etc/rc.syshook.d/stop"
install -m 755 boot.sh "$prefix/etc/rc.syshook.d/start/50-wirehound"
install -m 755 halt.sh "$prefix/etc/rc.syshook.d/stop/50-wirehound"
install -m 644 heavy.toml "$prefix/etc/wirehound-heavy.toml"
install -m 644 wirehound.inc "$prefix/etc/inc/plugins.inc.d/"
install -m 644 actions_wirehound.conf "$prefix/opnsense/service/conf/actions.d/"
install -m 644 LICENSE THIRD_PARTY_NOTICES.txt "$prefix/share/wirehound/"
model="$prefix/opnsense/mvc/app/models/OPNsense/Wirehound"
scripts="$prefix/opnsense/scripts/Wirehound"
install -d "$model/Menu" "$model/ACL" "$scripts" "$prefix/www"
install -m 644 Menu.xml "$model/Menu/"
install -m 644 ACL.xml "$model/ACL/"
install -m 644 services_wirehound.php "$prefix/www/"
install -m 644 settings.inc apply.php "$scripts/"
pkg create -T 1 -l 3 -M manifest.json -r "$stage" -o .
