#!/bin/sh
# Simulate mount metadata without mounting devices or changing the host.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
sed 's|/proc/mounts|mounts|g;s|/usr/bin/wirehound doctor|./doctor|;s|\[ ! -L /mnt \]|[ ! -L ./mnt ]|;s|v="/mnt/|v="./mnt/|' "$(dirname "$0")/wirehound-volume" >"$dir/check"
cd "$dir"
mkdir -p mnt/sda1
printf '#!/bin/sh\necho "drwxr-xr-x 2 0 0"\n' >ls
printf '#!/bin/sh\necho "disk 0 0 ${FREE:-999999} 0%%"\n' >df
chmod +x ls df
export PATH="$dir:$PATH"
echo '/dev/sda1 /mnt/sda1 ext4 rw,relatime 0 0' >mounts
test "$(sh check @list)" = sda1
test "$(sh check sda1)" = ./mnt/sda1/wirehound
reject(){ if sh check "$1" >/dev/null 2>&1;then exit 1;fi; }
reject ../sda1
reject missing
FREE=200 reject sda1
ln -s sda1 mnt/sdb1
echo '/dev/sdb1 /mnt/sdb1 ext4 rw 0 0' >>mounts
reject sdb1
for entry in '/dev/ubi0_3 /mnt/sda1 ext4 rw' '/dev/sda1 /mnt/sda1 vfat rw' '/dev/sda1 /mnt/sda1 ext4 ro';do
 echo "$entry" >mounts
 reject sda1
done
# A mapper name is only a candidate. The Go mount check must succeed too.
cat >doctor <<'GUARD'
#!/bin/sh
[ "$*" = "--require-encrypted-storage --data-dir ./mnt/sda1" ] && [ "${VERIFIED:-0}" = 1 ]
GUARD
chmod +x doctor
for source in /dev/mapper/lab /dev/dm-2; do
 echo "$source /mnt/sda1 ext4 rw,relatime 0 0" >mounts
 reject sda1
 reject luks:sda1
 test -z "$(sh check @list)"
 test "$(VERIFIED=1 sh check @list)" = luks:sda1
 test "$(VERIFIED=1 sh check luks:sda1)" = ./mnt/sda1/wirehound
done
echo '/dev/sda1 /mnt/sda1 ext4 rw 0 0' >mounts
VERIFIED=1 reject luks:sda1
reject luks:../sda1
reject luks:
echo PASS
