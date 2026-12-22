#!/bin/sh
# Create two throwaway builds without using the private release key.
set -eu
umask 077
out=${1:?choose an empty output directory}
k=$(mktemp -d)
trap 'rm -f "$k/feed.key" "$k/feed.pub";rmdir "$k"' EXIT
usign -G -s "$k/feed.key" -p "$k/feed.pub"
PYTHONPATH=packaging/openwrt python3 - "$k" "$out" <<'PY'
from feed import signed_feed
from pathlib import Path
import sys
for rev, arch in [('1','x86_64'),('2','x86_64'),('2','arm_cortex-a7')]:
    signed_feed(arch,Path(sys.argv[1]),Path(sys.argv[2])/rev,'usign','1.0.0~rc12-'+rev)
PY
