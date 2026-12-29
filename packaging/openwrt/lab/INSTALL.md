# Automated stock OpenWrt installer

For managed stock OpenWrt packages on an isolated simulated WAN. For a spare opkg router, use [Wirehound Setup](../START-HERE.md).

## Run on a clean lab guest

Log in over SSH as root. Use a trusted copy of `install.sh` from the build workstation or verify the downloaded file against the workstation's SHA-256 digest. Use the generated checksum for your snapshot. From the verified installer directory, run `sh install.sh install`.

## First-run setup

A fresh install leaves monitoring disabled. Sign into LuCI over trusted HTTPS and open **Services → Wirehound**. Refresh LuCI if the menu is absent.

![OpenWrt first-run screen with Continue and Set up later controls](../../../docs/showcase/guide/setup-luci.png)

1. Choose **Set up later** to leave monitoring off, or review firmware, RAM, and possible offload gaps.
2. Select a private, active IPv4 network (/24 to /30). Guest networks require router-only access.
3. Choose temporary RAM or a mounted ext4 or F2FS drive under `/mnt` with at least 768 MiB free. For [Encrypted LUKS](../README.md#encrypted-history), use a compatible release and unlock the drive first. Configure mounting before startup. Missing drive? Restore the mount, run `/etc/init.d/wirehound restart`, and verify the path.
4. Choose a free port (1024–65535). Use [SSH access](../START-HERE.md#4-open-the-dashboard-and-check-traffic) or, on the main LAN with trusted HTTPS LuCI and Web Crypto, **Password · HTTPS**. Enter 12 or more characters (128 UTF-8 bytes maximum) twice. Verify the dashboard certificate before sign-in.
5. Select **Start monitoring**, then **Manage Wirehound**. On failure, setup attempts to restore prior settings and boot state. Reload before retrying.

For a fresh loopback install without the wizard, use `sh install.sh install --start`. Tunnel port 8787 and read the one-time code privately from `/tmp/wirehound-run/access`.

## Service health and updates

In **Services → Wirehound**, check the interface, RAM, history space, boot setting, and dashboard. Check traffic and losses separately.

- **Check for updates** verifies signed metadata on demand and compares both installed versions with the receipt. A failed check leaves update availability unknown.
- **Update to …** pauses monitoring. Save or revert edits, back up data, confirm the version, and keep power connected. Allow extra time on emulated ARM64.
- **Roll back to …** requires a guarded installer, compatible settings, and a previous receipt. LuCI never substitutes removal.

On lost contact, reload and verify the service, revision, and dashboard before retrying. Use `ubus call wirehound.manage health` or a verified `sh install.sh check` over SSH.

LuCI updates packages only. To update the installer too, use the new release’s verified `sh install.sh upgrade`. Use SSH for managed removal and for upgrades from older builds without the controls. Keep manual packages on their original workflow.

### Rollback protection

Package updates alone cannot protect an older installer. Even a same-version upgrade leaves it unchanged. Use a verified guarded installer over SSH. Never edit the guard marker.

Apply or revert edits first. The guard checks saved settings before staging and again before changing packages. Revision 8 cannot read `luks:` selections. Only `1.0.0-9` and `1.0.0-r9` are recognised rollback targets for encrypted history. Unknown targets stay blocked. Restore the original unlocked mount. Never bypass refusal by switching storage. Verify service and dashboard afterwards.

## Commands

Run these from the directory containing the verified installer. The example download directory is temporary and disappears on reboot.

| Command | Effect |
| --- | --- |
| `sh install.sh check` | Reports firmware, CPU and package target, RAM, free space and installed revisions. Checks local prerequisites without registering a feed or downloading packages. |
| `sh install.sh install` | Registers the platform key and feed, installs the core and LuCI pair and verifies the executable and UI files. Repeating it checks the managed version. |
| `sh install.sh install --start` | Also enables monitoring now and at boot on a fresh install and checks the loopback dashboard. |
| `sh install.sh upgrade` | Uses the **new release's verified installer**. Stages both revisions before stopping the old process. Preserves existing UCI settings and verifies the dashboard if the service was running. |
| `sh install.sh rollback` | Reinstalls a compatible previous managed pair with current settings. Without a previous receipt, the direct command still acts as uninstall for verified RAM or plain storage. The guard refuses this fallback for encrypted or unreadable settings. Use explicit uninstall for intentional removal. |
| `sh install.sh uninstall` | Stops and removes the pair and removes only unchanged feed and key files created by this installer. Keeps settings disabled and leaves history and external volumes intact. |

Keep both releases on the private feed. The installer tracks one previous release under `/etc/wirehound-installer` and refuses unmanaged or externally changed versions. Rollback does not restore databases. Keep an independent snapshot.

If recovery fails, inspect the staging directory before rebooting. Power loss or interruption may require snapshot recovery. Never force architecture or bypass signature checks.

## Compatibility and release preparation

Requires LuCI, 208 MiB kernel-reported RAM, 80 MiB available, 36 MiB free on root, and 40 MiB in temporary storage. Lab targets are 24.10.8 x86-64 opkg and 25.12.7 x86-64 or ARM SystemReady armv8 apk. Other ARM64 targets, GL.iNet bundles, and conflicting keys are unsupported.

[Check release compatibility](README.md#prepare-a-snapshot) first. To generate only the installer from a verified snapshot, run

```sh
python3 packaging/openwrt/lab/installer.py /path/to/snapshot /path/to/new/install.sh
```

Keep the trusted checksum. Each architecture directory needs `install.sh` and an immutable `releases/VERSION/` containing the matching index, signature if applicable, and both packages. Use native version spelling (`1.0.0-r8` for APK or `1.0.0-8` for IPK). Carry forward previous directories. Keep the normal current index and packages at the feed root for package discovery.
