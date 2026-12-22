#!/bin/sh
# No filenames, URLs, package names or commands are supplied by the browser.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
work=/tmp/wirehound-import
key=/usr/share/wirehound/import.pub
reject() { echo "$1"; exit 1; }
case "$1" in
	lock)
		mkdir -m 700 "$work" 2>/dev/null || {
			[ -d "$work" ] && [ ! -L "$work" ] || reject unavailable
			ls -nd "$work" | awk '$1=="drwx------" && $3=="0" {ok=1} END {exit !ok}' || reject unavailable
		}
		mkdir "$work/lock" 2>/dev/null || reject busy
		echo locked; exit 0 ;;
	unlock) rmdir "$work/lock"; echo unlocked; exit 0 ;;
esac
cd "$work"
[ -d lock ] || reject unavailable
[ -f "$key" ] || reject unavailable
field() { sed -n "s/^$1: //p" "$2"; }
opkg status wirehound-gl > installed
current=$(field Version installed)
arch=$(field Architecture installed)
[ -n "$current" ] && [ -n "$arch" ] || reject unavailable
if [ "$1" = info ]; then
	echo "info $current $arch $(usign -F -p "$key")"
	exit 0
fi

# Verify before parsing, and independently repeat verification at install time.
usign -V -q -p "$key" -m Packages -x Packages.sig || reject signature
[ "$(field Package Packages)" = wirehound-gl ] || reject package
[ "$(field Architecture Packages)" = "$arch" ] || reject architecture
version=$(field Version Packages)
opkg compare-versions "$version" '>>' "$current" || reject version
sha=$(field SHA256sum Packages)
size=$(field Size Packages)
case "$size" in ''|*[!0-9]*) reject size ;; esac
[ "$size" -gt 0 ] && [ "$size" -le 16777216 ] || reject size
case "$1" in
	begin)
		rm -f wirehound-gl.ipk active
		space=$(df -k /tmp | awk 'END{print $(NF-2)}')
		[ "$space" -gt $((size / 1024 + 8192)) ] || reject space
		printf '%s %s' "$sha" "$size" >active
		: >wirehound-gl.ipk
		echo "ready $version $arch $size $sha" ;;
	install)
		[ "$(wc -c <wirehound-gl.ipk)" -eq "$size" ] || reject size
		[ "$(sha256sum wirehound-gl.ipk | cut -d' ' -f1)" = "$sha" ] || reject digest
		mkdir /tmp/wirehound-panel.lock 2>/dev/null || reject busy
		trap 'rmdir /tmp/wirehound-panel.lock; rm -f active wirehound-gl.ipk' EXIT
		# No catalogue refresh, no dependency downloads. Keep the normal
		# opkg compatibility, dependency and free space checks enabled.
		mkdir -p empty
		opkg --lists-dir "$work/empty" --noaction install ./wirehound-gl.ipk >result 2>&1 || reject preflight
		opkg --lists-dir "$work/empty" install ./wirehound-gl.ipk >result 2>&1 || reject install
		opkg status wirehound-gl > installed
		[ "$(field Version installed)" = "$version" ] || reject install
		echo updated ;;
	*) reject invalid ;;
esac
