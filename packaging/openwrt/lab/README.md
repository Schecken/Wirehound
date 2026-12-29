# Private stock OpenWrt feeds

Serve only the matching directory on each guest’s simulated WAN. Keep the lab isolated from physical networks. The example IP belongs to the test network.

| Guest firmware | Directory | Index | Trust file |
| --- | --- | --- | --- |
| 24.10 x86-64 | `24.10-x86_64` | `Packages.gz` and `Packages.sig` | usign public key named by fingerprint |
| 25.12 x86-64 | `25.12-x86_64` | `packages.adb` | `wirehound-x86_64.pem` |
| 25.12 ARMv8 | `25.12-aarch64_generic` | `packages.adb` | `wirehound-aarch64_generic.pem` |

Only the two stock packages are hosted in each directory. Keep GL.iNet packages separate. HTTP is confined to each isolated segment. The client checks the signed index and the package hashes. Anyone on that segment could read the files. Do not bridge these networks to a physical interface.

See the [automated installer](INSTALL.md) for the verified download, supported targets and package lifecycle commands.

## Prepare a snapshot

**Build both formats from the same checkout.** The [stock builds](../README.md) and feed builder read `PKG_VERSION` and `PKG_RELEASE` from `packaging/openwrt/sdk/Makefile`. Revision 15 produces IPK `1.0.0-15` and APK `1.0.0-r15`. Rebuild both core and LuCI for each target after a revision change. Never rename old packages. GL.iNet has its own release number and feed.

Keep lab keys under `~/.local/share/wirehound-lab-signing` outside the checkout (directory 0700, private files 0600). Use a dedicated usign pair (`opkg.key`, `opkg.pub`) and one P-256 pair per APK architecture (`ARCH.key`, `ARCH/lab.pem`). Preserve keys across upgrades. Never use production or temporary SDK keys.

For matching releases only, run from the repository root with a new destination.

```sh
python3 packaging/openwrt/lab/prepare.py \
  --x86 /path/to/x86-64-sdk --arm /path/to/armv8-sdk \
  dist/lab-candidate
(cd dist/lab-candidate && sha256sum -c SHA256SUMS)
```

The script generates `install.sh`, checks package metadata, signs and verifies indexes, and exports public keys to `trust/`. Keep `update.txt` and `update.txt.sig` at each feed root. They bind the target and version to the package and index hashes. Guests must verify signatures. Only the SDK index builder accepts unsigned local artifacts.

LuCI uses `/etc/wirehound-installer/manager.sh`. Changing installer logic or trust keys requires a separately verified installer over SSH.

## Serve and update the snapshot

1. Transfer by authenticated SSH to private staging. Compare manifests and run `sha256sum -c SHA256SUMS`.
2. Place the three package directories in a new root-owned directory under `/srv/wirehound-lab/`. Use 0644 files and 0755 directories. Keep manifests, trust files, and keys outside served trees. Add [versioned releases](INSTALL.md#compatibility-and-release-preparation).
3. Atomically switch one numeric guest symlink at a time to its matching directory. Restart [wirehound-feed@ID.service](wirehound-feed@.service) and check discovery and downloads. Reverting a link restores availability only. Keep the previous release.
4. For new guests, wait for `wirehound-lab.service` to create `/run/netns/wh<ID>1`, then run `systemctl enable --now wirehound-feed@ID.service`. Substitute the guest ID. Verify the listener with `ip netns exec wh<ID>1 ss -lnt`. It must be absent from host `ss -lnt`.

## Guest configuration

Install the matching public key through the authenticated lab management channel. Verify it against the build workstation. A package manager trust key can authorize other packages too, so keep lab keys on isolated guests only. The default distribution feeds stay intact. Public mirror refreshes may fail in the isolated lab. Use the commands below for private-only refreshes.

### OpenWrt 25.12

Put the matching public PEM in `/etc/apk/keys/`. The file `/etc/apk/repositories.d/wirehound.list` contains one line.

```text
http://198.51.100.2:8181/packages.adb
```

```sh
repo=/etc/apk/repositories.d/wirehound.list
apk --repositories-file "$repo" --force-refresh update
apk --repositories-file "$repo" policy wirehound luci-app-wirehound
```

### OpenWrt 24.10

Put the public key under its fingerprint in `/etc/opkg/keys/`. The file `/etc/opkg/wirehound.conf` contains one line.

```text
src/gz wirehound http://198.51.100.2:8181
```

```sh
d=$(mktemp -d) || exit 1
ln -s /etc/opkg/wirehound.conf "$d/wirehound.conf"
OPKG_CONF_DIR="$d" opkg update
rm "$d/wirehound.conf"
rmdir "$d"
opkg list | grep wirehound
```

Package installation and upgrades stay manual. Review [recovery and upgrade instructions](../README.md#upgrades-and-rollback) first. Recheck keys, feed paths and package format after a firmware change.

## Repeat first-run acceptance

Use a disposable clone per profile with no previous Wirehound settings. Follow [the installer guide](INSTALL.md) without `--start`. Run `sh test-wizard.sh` inside the guest to check server-side rejection and unchanged settings. Port 8898 must be free for its brief loopback-only test listener.

On a fresh guest, **Services → Wirehound** should open the setup wizard before any traffic is recorded.

![LuCI showing the first of six setup steps on a test guest](../../../docs/showcase/guide/setup-luci.png)

On a workstation with Playwright, pass an authenticated, English-language LuCI page at **Services → Wirehound** to `await require('./test-wizard.cjs')(page, options)`. This starts monitoring on port 8789. Use a fresh clone for each case. Password tests generate a disposable random password. The test does not print or save it.

| Profile | Options |
| --- | --- |
| Main x86-64 | `{ password: true, defer: true }` |
| 24.10 with dedicated ext4 drive mounted at `/mnt/lab` | `{ volume: 'lab' }` |
| 256 MiB, 390 px browser width | `{ lowMemory: true }` |
| ARM64 | `{ password: true }` |

Check the service is enabled, compare the original network, DHCP and firewall configuration hashes, and verify forwarding across the isolated guest. Confirm router-only access refuses LAN connections. Retire the disposable clones after the run.

## Repeat management acceptance

Install a managed pair with monitoring enabled on each disposable clone. Serve the next signed snapshot with both releases retained. From an authenticated Playwright page on Services → Wirehound, run `await require('./test-management.cjs')(page, '1.0.0-r7', '1.0.0-r8')` for APK. Use `1.0.0-7` and `1.0.0-8` for IPK. The test upgrades, verifies the current version, rolls back and reapplies. Compare saved configuration hashes, check boot enablement and test forwarding afterwards.

## Guest restart checks

Use disposable guests only. Keep all probe results in a private directory outside the checkout or under ignored logs. Do not record the UCI verifier, dashboard codes or SSH keys.

1. Before a guest restart, save checksums of the Wirehound, network, DHCP and firewall configuration files, the installer receipt and the local installer. Record the guest boot ID. For mounted history, record the inode of the database on the dedicated drive.
2. Restart the guest. Verify the boot ID changed, compare the checksums, check the init service and run `ubus call wirehound.manage health`. Verify the expected LAN access, a signed update check and a byte-for-byte transfer across the isolated guest.
3. With a deliberately unmounted drive, check monitoring stays stopped and no replacement database appears in RAM or on root storage. Remount the original drive, restart Wirehound and verify the same database inode and responsive dashboard.
4. Separately test a running instance with boot startup disabled on both package managers. Use a compatible verified guarded installer for rollback and upgrade. Verify the service is still running and `/etc/init.d/wirehound enabled` is still false after each operation.

## Restoring the managed test guests

Guest images, credentials and traffic data belong in protected storage outside Git. The private archive has an offline VMA and a separate history and settings tar file per guest. A disk image alone omits RAM history.

1. Verify the archive checksum manifest and the VMA files. Confirm the target IDs and isolated bridges are unused. Restore only onto isolated networks, with the ARM64 direct-boot kernel available at the configured location.
2. Restore the private feed paths, including the actual previous revision. Check the network and feed units before starting the guests. Do not attach any test link to a physical LAN.
3. With monitoring stopped, retain the restored disk configuration and compare it to the archived settings. Preserve any newer history separately. Restore the archived Wirehound data directory under `/tmp` with its original numeric owners and permissions. Check database integrity and restart monitoring. A later reboot clears RAM history again.
4. Verify the managed revision, dashboard, update check and rollback prompt. Revision 3 predates the managed LuCI controls. Returning from that version requires SSH and a verified installer.

The four original guests were a one-time supervised migration. Their package payloads and previous revision were known. The general installer still refuses to take over an unknown manual installation.
