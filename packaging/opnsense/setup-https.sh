#!/bin/sh
set -eu
umask 077
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] && [ "$#" = 1 ] || exit 64
ip=$1
php -r '$ip=$argv[1]; exit(filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4) && preg_match("/^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)/",$ip) ? 0 : 1);' "$ip"
read -r iface subnet extra </usr/local/etc/wirehound.lan
[ -z "$extra" ] && [ "$subnet" = "${ip%.*}.0/24" ] || exit 65
ifconfig "$iface" inet | awk -v ip="$ip" '$1=="inet" && $2==ip && $4=="0xffffff00" { ok=1 } END { exit !ok }'
id wirehound >/dev/null
dir=/usr/local/etc/wirehound-https
test ! -e "$dir" && test ! -L "$dir" || exit 65
install -d -o root -g wheel -m 755 "$dir"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -subj /CN=Wirehound -addext "subjectAltName=IP:$ip" -addext "basicConstraints=critical,CA:FALSE" -keyout "$dir/key.pem" -out "$dir/cert.pem"
openssl rand -hex 16 >"$dir/access"
tr -d '\n' <"$dir/access" | sha256 -q >"$dir/code.sha256"
chgrp "$(id -g wirehound)" "$dir/key.pem" "$dir/code.sha256" "$dir/cert.pem"
chmod 640 "$dir/key.pem" "$dir/code.sha256" "$dir/cert.pem"
printf '%s/24\n' "$ip" >"$dir/address"
chmod 644 "$dir/address"
openssl x509 -in "$dir/cert.pem" -noout -fingerprint -sha256
