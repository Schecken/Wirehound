# Wirehound for OpenWrt and GL.iNet

**[Download Wirehound Setup](https://github.com/Schecken/Wirehound/releases/latest/download/Wirehound-Setup)** · [Manual IPKs](../../packaging/openwrt/START-HERE.md#manual-installation)

Use a **spare router or isolated VM**. Choose [Wirehound Setup](START-HERE.md) on Linux for a guided opkg install or removal. Enter the LAN address and select **Check router**. The package leaves firmware intact.

![Wirehound Setup connection screen with router address and Check router button](../../docs/showcase/setup-connect.png)

| Firmware | Packages | Management |
| --- | --- | --- |
| Stock OpenWrt 24.10 (opkg) | `wirehound` IPK + optional `luci-app-wirehound` | **Services → Wirehound** in LuCI |
| Stock OpenWrt 25.12 (apk) | [Matching APK pair](#openwrt-25127-apk-lab) | Same LuCI page |
| GL.iNet SDK4 | [One GL.iNet plug-in](glinet/README.md) | **Applications → Wirehound** |

Stock packages require netifd, procd, and an active Ethernet LAN bridge with private IPv4 (/24 to /30). Tests on x86-64 VMs running 24.10.8 and 25.12.7 don’t establish hardware compatibility.

For [managed updates](lab/INSTALL.md), use a verified signed lab snapshot. Manual packages have no managed receipt. See [isolated lab hosting](lab/README.md) for local feeds. There’s no public feed.

## Test the current source on an isolated VM

Use stock OpenWrt 24.10.8 x86-64 with LuCI and opkg. Isolate the test client on the guest LAN and a server on its simulated WAN. Keep console access and a VM snapshot.

Start with a clean VM and an empty build directory.

### 1. Build and verify the chosen commit

From the repository root on Linux, use Bash, Go 1.27.5 or newer, Python 3, and cached modules. Save the commit ID and checksums. Only committed files are tested.

```bash
set -euo pipefail
commit=$(git rev-parse HEAD)
printf 'Testing %s\n' "$commit"
work=$(mktemp -d)
git archive "$commit" -- cmd contracts go.mod go.sum internal packaging profiles tools web |
  tar -xf - -C "$work"
cd "$work"
export PATH="$(go env GOROOT)/bin:$PATH"
go version
CGO_ENABLED=0 go test -count=1 -tags wirehound_openwrt ./internal/store -run '^TestProvider'
python3 -B packaging/openwrt/build.py x86_64
cd dist/openwrt/x86_64
sha256sum -c SHA256SUMS
```

### 2. Install the matching pair

In the same shell, replace `openwrt-lab` with the isolated guest's SSH name or address. Verify its SSH host key against the console.

```bash
LAB=root@openwrt-lab
ssh "$LAB" 'ubus call system board; opkg print-architecture; opkg list-installed luci-base; opkg list-installed "wirehound*"; df -h / /tmp; free'
```

Require the expected firmware, `x86_64`, LuCI, space for unpacking and temporary files, and no previous installation.

```bash
ssh "$LAB" 'test ! -e /etc/config/wirehound && mkdir -m 700 /tmp/wh-test'
scp -O wirehound_1.0.0-15_x86_64.ipk luci-app-wirehound_1.0.0-15_all.ipk SHA256SUMS "$LAB:/tmp/wh-test/"
ssh "$LAB" 'cd /tmp/wh-test && sha256sum -c SHA256SUMS && opkg install ./wirehound_1.0.0-15_x86_64.ipk ./luci-app-wirehound_1.0.0-15_all.ipk'
```

### 3. Start and check the dashboard

Refresh LuCI. Under **Services → Wirehound**, choose **Main LAN**, **Router RAM · clears on reboot**, **Router only · SSH tunnel** and port **8787**. Select **Start monitoring**, then open the tunnel from your workstation.

```bash
ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:8787:127.0.0.1:8787 "$LAB"
```

In that SSH session run `ubus call wirehound.manage health`. Expect `dashboard` to be `ready`. A manual install reports `managed` as false. Read the one-time code privately with `cat /tmp/wirehound-run/access`. Leave the session open and sign in at [the local dashboard](http://127.0.0.1:8787/).

1. Download a known file from the simulated WAN to the LAN client. Check device, direction, capture misses, queue losses, forwarding, and DNS. Expect header overhead. Router-originated downloads bypass this test.
2. Check Daily privacy and the Inspector. [Provider estimates](../../docs/ad-privacy.md) may be absent and must never inflate hostname coverage or ad totals.
3. Exit SSH and restore the clean VM snapshot or [remove the packages](#stop-restore-or-remove). Test managed upgrades separately.

## Build on a workstation

Check the router with `ubus call system board`, `opkg print-architecture`, `df -h /overlay /tmp` and `free`. Match the exact package architecture. For apk use the separate SDK procedure below. Never force a package architecture or install packages from a different firmware feed.

With Go 1.27.5 or newer, Python 3 and the Go modules cached, run from the repository root

```sh
python3 packaging/openwrt/build.py aarch64_cortex-a53
python3 packaging/openwrt/build.py x86_64
```

Each `dist/openwrt/<architecture>` directory contains both IPKs and SHA256SUMS. Allow extra space for journals and rollback. Python, Node, libpcap, and internet access aren’t required at runtime.

## OpenWrt 25.12.7 APK lab

From the repository root, use a freshly unpacked, checksum-verified [x86-64 SDK](https://downloads.openwrt.org/releases/25.12.7/targets/x86/64/) or [ARMv8 SDK](https://downloads.openwrt.org/releases/25.12.7/targets/armsr/armv8/) in a private directory. Use the Go and Python prerequisites above plus the SDK build prerequisites. The script expects a dedicated SDK and refuses to overwrite an existing package directory. It stages the same files as the IPK build and lets the SDK generate APK lifecycle scripts, dependencies and account metadata.

```sh
bash packaging/openwrt/sdk/build.sh /path/to/x86-64-sdk x86_64
bash packaging/openwrt/sdk/build.sh /path/to/armv8-sdk aarch64_generic
```

The SDK's disposable private key stays on the build machine. Transfer only the contents of `wirehound-repo/` to `/tmp/whrepo/` on an isolated test guest over a trusted channel. Verify the public key independently before use. The index authenticates the two APKs. Install with the guest's signature checks enabled and no external repositories.

```sh
apk --keys-dir /tmp/whrepo/keys --repositories-file /dev/null \
  --repository /tmp/whrepo/packages.adb --no-network add luci-app-wirehound
```

LuCI pulls in the core. Fresh installs start disabled. Reboot clears the temporary repository. Check retained `/etc/config/wirehound` and any `.apk-new` before reinstalling because monitoring and LAN access could resume.

For a [private feed](lab/README.md), serve the APKs beside the signed index. Transfer only the trusted public key separately. Keep the SDK and private keys outside the served directory.

### Upgrades and rollback

Keep a settings backup, both previous packages, and space for another unpacked executable. Since revision 3, APK upgrades restart a running service. For downgrades, stop Wirehound first, install both matching versions, and restart explicitly. On space failure, repair both packages before starting. Verify installed versions, running executable, and version pins.

Before a firmware upgrade, back up independently. Check retained settings and install packages for the new firmware.

## Try IPKs on a spare lab device

Keep a recovery route to the router. Back up any existing settings and retain the prior packages. Copy the matching IPKs and checksum file from a trusted build to an empty directory on the device. Checksums detect corruption. They do not authenticate an unknown publisher.

```sh
sha256sum -c SHA256SUMS
opkg install ./wirehound_*.ipk
# Optional when the firmware already has compatible LuCI
opkg install ./luci-app-wirehound_*.ipk
```

In LuCI open **Services → Wirehound** and follow the [first-run setup wizard](lab/INSTALL.md#first-run-setup). On subsequent visits use **Monitor now and at boot** and **Save & Apply** to change the service state. The service starts disabled. No firewall, routing, DNS, acceleration or IDS settings are changed. The existing LAN must use an RFC1918 IPv4 address with a /24 through /30 prefix. The package follows netifd's active device. The guest network allows router-only access.

For a headless lab, use these equivalent commands

```sh
uci set wirehound.main.enabled=1
uci set wirehound.main.network=lan
uci set wirehound.main.access=loopback
uci set wirehound.main.port=8787
uci commit wirehound
/etc/init.d/wirehound restart
/etc/init.d/wirehound running
```

**Router only** binds to loopback. Forward the port from a workstation with `ssh -L 8787:127.0.0.1:8787 root@ROUTER`. In that shell read `cat /tmp/wirehound-run/access` privately. Visit http://127.0.0.1:8787 and use the one-time code. Restarting the service rotates the code.

**Password · HTTPS** requires the main LAN. Open LuCI over trusted HTTPS and set a password of at least 12 characters and at most 128 UTF-8 bytes. The browser derives a salted verifier locally. Leave the field blank to retain an existing password. The dashboard generates a self-signed certificate on each start. Use the authenticated router console to check its fingerprint before entering a password.

**Trusted main LAN** adds unencrypted HTTP on the router's private address. Anyone on that subnet can access the dashboard without a code. Use this only on a trusted network. Never forward its port to the WAN.

## Small passive ruleset

For the optional ARM64 Suricata plugin, generate the selection on a development computer with Python 3.11 or later. Use the matching offline Wirehound plugin archive. The tool verifies its digest and reads the bundled signatures locally.

```sh
python3 packaging/openwrt/starter_rules.py /path/to/suricata.whp > starter.rules
```

In **Settings → Plugins**, install and enable Suricata. Back up your rules before replacing them under **Intrusion detection**. Confirm 13 active rules. Scheduled updates can replace the selection.

These rules check DNS messages, HTTP framing, and TLS heartbeats and server names. Encrypted content, missing packets, and acceleration limit coverage. Avoid running two IDS engines.

## Resource and visibility limits

| Resource | Default or limit |
| --- | --- |
| RAM history | `/tmp/wirehound` clears on reboot, including names, layout, and app state. UCI settings persist. |
| Lite | 32 MiB metadata, one hour of detail, five-minute summaries and alerts retained for one day. Pressure can shorten retention. Recording and automatic downloads are off. |
| Scheduling | Low priority, one Go CPU, 48 MiB soft Go memory limit, 512 queued records. Check free RAM separately. |
| Input | Up to 16 frames per read, four 64 KiB blocks. Socket requests up to 8 MiB with 224 MiB available at startup, otherwise 2 MiB. Kernel limits apply. |
| Suricata | Requires 224 MiB available and at most 1 MiB of rules. Stops below 160 MiB available, above 144 MiB worker RSS, or after three samples below 10% CPU idle. Re-enable only when idle. |

Wirehound opens one passive socket and drops root. It accounts for original lengths and normally keeps up to 96 bytes for immediate decoding. Selected DNS, HTTP, TLS, and QUIC packets can use up to 1,536 bytes. Active Suricata can use 16 KiB frames. Switched and offloaded traffic may be invisible. Applications and Athar work offline. ARM64 also supports optional nDPI and Suricata. All start disabled.

For [mounted history and private HTTPS webhooks](glinet/README.md#history-and-alerts), set `wirehound.main.volume` and `wirehound.main.webhook` respectively and restart. Enable delivery separately.

## Encrypted history

Revision 9 adds an optional **Encrypted LUKS** location. In a Linux VM the Wirehound workload took 6% longer with AES acceleration and 29% longer without it. Guest CPU time rose 12% and 75% respectively. See [measurements and recovery](../../docs/heavy-reference.md#optional-encrypted-storage).

Unlock a LUKS1 or LUKS2 volume with the operating system and mount the mapped device directly at `/mnt/<name>`. Use a private root-owned writable ext4 or F2FS mount with at least 768 MiB free. Grant the service account directory traversal and keep the mount root free of group and public write permissions. The kernel must expose the LUKS device-mapper UUID in sysfs. The LuCI wizard and **Services → Wirehound → History location** list eligible drives. The setting `wirehound.main.volume='luks:history'` requires encrypted storage at `/mnt/history`. A bare drive name is for ordinary storage.

Changing the location does not move history. Configure the operating system to unlock the drive and mount it before startup, or start Wirehound manually after unlocking. If a drive is missing or replaced by an ordinary disk, monitoring stays stopped. Restore the verified mount and run `/etc/init.d/wirehound restart`. Older packages cannot use the new selection. Plan for monitoring downtime when rolling back.

## Stop, restore or remove

```sh
uci set wirehound.main.enabled=0
uci commit wirehound
/etc/init.d/wirehound stop
opkg remove luci-app-wirehound
opkg remove wirehound
```

Skip the companion removal if absent. opkg may retain modified UCI configuration and the service account. A reboot clears the temporary data. For rollback, install the previously trusted package pair and restore its UCI settings before starting. Check access and forwarding separately.

For a live upgrade, keep a verified previous installer and settings backup. Close dashboard tabs first. If the service reports that the address is in use, check for an existing listener and let old connections on the local dashboard port drain before restarting Wirehound. Keep enough RAM available for the passive engine to start. Temporary installers on the router use RAM too. After either an upgrade or a rollback, verify every previously enabled plugin, active rule count and capture counters in addition to checking that the dashboard opens.

## Reproduce the checks

```sh
CGO_ENABLED=0 go test -tags wirehound_openwrt ./...
node packaging/openwrt/test-ui.js
sh packaging/openwrt/test-netns.sh
sh packaging/openwrt/test-rootfs.sh /path/to/openwrt-24.10.2-x86-64-rootfs.tar.gz
```

Linux tests require user and network namespaces, iproute2, and unprivileged namespace support. The [pinned rootfs](https://downloads.openwrt.org/releases/24.10.2/targets/x86/64/) test uses real opkg with simulated network and procd in an offline chroot. Missing ubus and retained-configuration warnings are expected. Verify startup, privileges, LuCI, upgrades, rollback, and capture on hardware separately.

### Hardware acceleration

Every 15 seconds, Wirehound checks readable `/proc/net/nf_conntrack` counters for continuing LAN connections marked `HW_OFFLOAD` or `OFFLOAD`. **Settings → Monitoring → Traffic visibility** shows direction changes, including NAT. Addresses aren’t saved. Totals reset at restart. Never add those readings to packet totals.

A first reading, disappearing connection, reset, missing counter or unreadable table cannot recover earlier bytes. Firmware may report delayed counters or bypass this interface entirely. The driver must expose counts in `/proc/net/nf_conntrack`. Vendor-only acceleration, including firmware-specific Qualcomm counters, needs on-device verification. No kernel module, accounting setting or accelerator is enabled by Wirehound.
