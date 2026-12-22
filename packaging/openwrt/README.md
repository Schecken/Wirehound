# Wirehound for OpenWrt and GL.iNet

**Experimental · isolated lab only.** The standard packages target Linux routers with opkg, netifd, procd and an Ethernet LAN bridge. It has not been qualified on travel-router hardware. Do not install it on your internet gateway.

| Package | Purpose |
| --- | --- |
| `wirehound` | Go executable, embedded dashboard, Lite settings, service account, UCI and procd startup |
| `luci-app-wirehound` | Optional **Services → Wirehound** page, status, dashboard link, port, access and enablement |

[GL.iNet Plug-ins](https://docs.gl-inet.com/router/en/4/interface_guide/plugins/) manages OpenWrt packages. Choose the [single GL.iNet Admin Panel package](glinet/README.md) for the experimental native page without LuCI. The instructions below cover the standalone OpenWrt build with optional LuCI. Vendor catalogue distribution, signed feeds and APK packaging remain pending. No router firmware modification is required by the package.

## Build on a workstation

Check the router with `ubus call system board`, `opkg print-architecture`, `df -h /overlay /tmp` and `free`. Match the exact package architecture. If the firmware uses apk, stop here. Never force a package architecture or install packages from a different firmware feed.

With Go 1.27.5 or newer, Python 3 and the Go modules cached, run from the repository root

```sh
python3 packaging/openwrt/build.py aarch64_cortex-a53
python3 packaging/openwrt/build.py x86_64
```

Each output directory under `dist/openwrt` contains a pair of IPKs and SHA256SUMS. The ARM64 build is about 9.8 MB compressed and 24.4 MB unpacked. Allow additional headroom for installation, database journals and rollback. The application does not need Python, Node, libpcap or an internet connection at runtime.

## Try on a spare lab device

Keep a recovery route to the router. Back up any existing settings and retain the prior packages. Copy the matching IPKs and checksum file from a trusted build to an empty directory on the device. Checksums detect corruption. They do not authenticate an unknown publisher.

```sh
sha256sum -c SHA256SUMS
opkg install ./wirehound_*.ipk
# Optional when the firmware already has compatible LuCI
opkg install ./luci-app-wirehound_*.ipk
```

In LuCI choose **Services → Wirehound**, select the network and port, check **Monitor now and at boot**, then **Save & Apply**. The service starts disabled. No firewall, routing, DNS, acceleration or IDS settings are changed. The existing LAN must use an RFC1918 IPv4 address with a /24 through /30 prefix. The package follows netifd's active device. The guest network allows router-only access.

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

**Trusted main LAN** adds unencrypted HTTP on the router's private address. Anyone on that subnet can access the dashboard without a code. Use this only on a trusted network. Never forward its port to the WAN.

## Small passive ruleset

For the optional ARM64 Suricata plugin, generate the selection on a development computer with Python 3.11 or later. Use the matching offline Wirehound plugin archive. The tool verifies its digest and reads the bundled signatures locally.

```sh
python3 packaging/openwrt/starter_rules.py /path/to/suricata.whp > starter.rules
```

In **Settings → Plugin manager**, install and enable Suricata. In **Intrusion detection**, save a copy of your current rules before replacing them with the contents of `starter.rules`. Confirm that 13 rules are active. A scheduled signature update can replace this selection. Leave network updates off to keep it unchanged.

The selection covers malformed DNS messages and names, ambiguous HTTP headers and request framing, and suspicious TLS heartbeats and server names. A match is a reason to investigate. Encrypted payloads, incomplete packets, newer threats and traffic hidden by acceleration can escape these checks. On OPNsense with an existing IDS, use the alert receiver instead of running a second engine.

## Resource and visibility limits

- The OpenWrt reader can collect up to 16 frames per system call with a single-frame fallback. It reserves four 64 KiB blocks. Before dropping privileges it requests a larger receive buffer for this socket only (up to 8 MiB with at least 224 MiB available at startup, otherwise up to 2 MiB including Linux bookkeeping). Restricted devices retain the regular kernel limit. No global network settings change.
- The router IDS requires 224 MiB of available memory to start and at most 1 MiB of rules. It pauses if available memory falls below 160 MiB, engine RSS exceeds 144 MiB, or three consecutive CPU samples have less than 10% idle time. Check resources before disabling and enabling the plugin again.


- The service opens a passive Linux packet socket on one device, drops root privileges, and reads up to 1,536 bytes per frame into reusable buffers (16 KiB while Suricata is active to include coalesced frames). By default, only recognised DNS and opening HTTP, TLS or QUIC packets can keep more than 96 bytes for immediate decoding. Excess bytes outside the selected capture allowance are cleared before the block reaches the decoder. The IP accounting path uses the original length. It never blocks traffic. Switched or offloaded flows may bypass capture. Label coverage varies with visible headers. Applications and Athar are available offline. ARM64 has optional nDPI and Suricata packages. All start disabled.
- One Go CPU, low scheduling priority, a 48 MiB soft Go memory limit, 512 queued records and a 32 MiB metadata budget with five-minute summaries and earlier cleanup under pressure. These settings do not guarantee peak RAM usage. A busy network can exhaust the database budget before retention expiry. Check service health and free RAM.
- A one-hour detail target, one day of summaries and alerts, recording disabled. UCI options persist. Traffic, device names, layout and application state are in RAM under `/tmp/wirehound` and disappear on reboot. No automatic package downloads.

The defaults above apply in RAM mode. For persistent storage, set UCI `wirehound.main.volume` to the mounted drive name under `/mnt` and restart Wirehound. An optional `wirehound.main.webhook` specifies a private HTTPS endpoint. Enable delivery separately in Settings. See [router options and limitations](glinet/README.md#optional-features-on-slate-7).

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

The Linux tests require user and network namespaces, iproute2 and a host with unprivileged namespace support. The rootfs test uses the [official x86-64 archive](https://downloads.openwrt.org/releases/24.10.2/targets/x86/64/) and pins its checksum. It runs real opkg inside an offline chroot. Expect missing ubus messages from startup hooks and the modified configuration warning during reinstall. It supplies test network settings and intercepts the procd request. Full service startup, privilege drop, LuCI in a real browser, signed upgrades, real-device rollback, offload accuracy, traffic loss and resource measurements remain hardware gates.

### Hardware acceleration

Wirehound leaves routing and offload settings unchanged. When available, it opens the read-only kernel connection table before dropping privileges. Every 15 seconds it looks for LAN connections flagged `HW_OFFLOAD` or `OFFLOAD`. **Settings → Capabilities → Traffic visibility** shows separate upload and download increases for continuing accelerated connections, including outbound and inbound NAT. No addresses from this table are saved. The totals restart with the monitor.

A first reading, disappearing connection, reset, missing counter or unreadable table cannot recover earlier bytes. Firmware may report delayed counters or bypass this interface entirely. The driver must expose counts in `/proc/net/nf_conntrack`. Vendor-only acceleration, including firmware-specific Qualcomm counters, needs on-device verification. No kernel module, accounting setting or accelerator is enabled by Wirehound.
