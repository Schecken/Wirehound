#!/bin/sh
set -eu
. "$(dirname "$0")/upgrade-checks.sh"
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
printf 'MemAvailable: 229376 kB\n' > "$d/mem"
wh_memory 229376 "$d/mem"
if wh_memory 229377 "$d/mem";then exit 1;fi
mkdir "$d/new"
echo "test" >"$d/new/wirehound.ipk"
ln "$d/new/wirehound.ipk" "$d/rollback"
hash=$(sha256sum "$d/rollback"|cut -d' ' -f1)
echo confirmed >"$d/state"
if wh_prune "$d" "$hash";then exit 1;fi
echo restored >"$d/state"
if wh_prune "$d" wrong;then exit 1;fi
wh_prune "$d" "$hash"
test -s "$d/rollback"
test ! -e "$d/new/wirehound.ipk"
netstat(){ echo 'tcp 0 0 127.0.0.1:8888 127.0.0.1:51222 TIME_WAIT'; }
wh_drain 8787
if wh_ids_preflight "$d/mem";then exit 1;fi
printf 'MemAvailable: 245760 kB\n' > "$d/mem"
wh_ids_preflight "$d/mem"
