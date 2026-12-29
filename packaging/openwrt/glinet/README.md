# Wirehound for the GL.iNet Admin Panel

**[Download Wirehound Setup](https://github.com/Schecken/Wirehound/releases/latest/download/Wirehound-Setup)** · [Manual IPKs](../../../packaging/openwrt/START-HERE.md#manual-installation)

Use [one GL.iNet plug-in](../START-HERE.md) on SDK4 firmware in Router mode. It includes the monitor, dashboard, Vue 2 settings page, and OUI RPC module. No LuCI required.

SSH installation and capture passed on Slate 7 (GL-BE3600, 4.10.3) and Slate AX (GL-AXT1800, 4.8.5). Slate AX also passed password HTTPS and Wi-Fi uplink checks. The authenticated vendor UI and GUI installation still need testing. No vendor catalogue listing is available.

![Wirehound settings under synthetic GL panel conditions](panel-1040.png)

[Phone preview](panel-360.png) · Both previews use a simulated service.

## Optional features on Slate 7

In **Settings → Plugins**, choose **Install**, then **Enable**. For nDPI or Suricata, select the matching pinned ARM64 `.whp` file. FreeBSD files won’t work. Disable a module before removing it.

| Option | What changes |
| --- | --- |
| Applications | Adds a local site-to-app catalog. Basic DNS, HTTP, TLS and QUIC clues work without it. |
| nDPI | Checks small samples of otherwise unidentified traffic every five seconds. The private reader and libraries use about 8 MiB of storage. |
| Athar | Checks readable local HTTP replies for ten software fingerprints. No page decryption or active queries. |
| Suricata | Optional single-worker inspection. The ARM64 module uses about 33 MiB unpacked. Incomplete frames and frames larger than 16 KiB cannot be inspected. Use **Manage rules** to change signatures. The starter rules cover protocol events and offer limited threat coverage. |

Check [memory and CPU limits](../README.md#resource-and-visibility-limits). The two-second watchdog cannot guarantee uninterrupted routing. Avoid a second IDS. Acceleration can bypass inspection.

### History and alerts

1. Under **Applications → Wirehound → Options**, choose RAM or a trusted ext4 or F2FS drive at `/mnt/<name>` with 768 MiB free. Require root ownership and no group or public writes. For [LUKS](../README.md#encrypted-history), mount the unlocked drive first and select **Encrypted LUKS**. **Save options** restarts monitoring. Databases and plugins stay in their original location.
2. USB targets six hours of detail and 30 days of summaries within 128 MiB. Enable reports in **Settings → Storage & history**. Stop monitoring before removal. If missing at startup, restore the mount and restart. There’s no automatic flash fallback.
3. For alerts, configure a private HTTPS webhook without credentials. Its trusted certificate must match the IP. Choose **Enable notifications** in Settings. Minute checks send counts, severity, mode, and a receipt ID. Retries may combine alerts. Delivery stops on restart. The inbox works independently.

### Rebuilding private ARM64 modules

Use the exact ARM64 Debian packages listed in `packaging/openwrt/{ndpi,suricata}.deb.sha256` from signed Debian trixie repositories and trixie-backports for Suricata. Keep the named files locally. The build uses Python, dpkg-deb and readelf. It never installs Debian packages into OpenWrt. Compare the generated manifest before using the result.

```sh
mkdir -p dist
for engine in ndpi suricata; do
  python3 packaging/openwrt/build_engine.py "$DEBS" dist/router-modules "$engine" > "dist/$engine.manifest"
done
diff internal/plugins/router_ndpi.sha256 dist/ndpi.manifest
diff internal/plugins/router_ids.sha256 dist/suricata.manifest
```

Use these files privately. Keep licensing notices and review source distribution obligations before redistributing. The authenticated vendor panel, live downgrade, USB reboot recovery and sustained high-load performance remain unverified.

## Optional password

Open the GL.iNet Admin Panel over HTTPS, then choose **Applications → Wirehound → Dashboard access → Password · HTTPS**. Enter a unique password twice (at least 12 characters, at most 128 bytes), apply and use **Open dashboard**. Compare the certificate SHA-256 fingerprint in the browser with the one shown in the router panel before entering the password. Wirehound creates a new local certificate on each service start. A restart signs everyone out.

Leave both fields empty to keep the current password. Set a new one through the same panel if forgotten. Choosing Trusted LAN HTTP removes the password requirement and lets anyone on the main LAN manage the dashboard. The GL.iNet administrator password is separate.

## Private distribution

Use the [signed private build and file import guide](INSTALL.md) for the personal feed. The standalone build commands below produce unsigned development packages without an update key.

## Installation path

1. Check firmware in **System → Upgrade** and installation options in [Applications → Plug-ins](https://docs.gl-inet.com/router/en/4/interface_guide/plugins/). Without a trusted catalogue or local IPK upload, use [Setup or SSH](../START-HERE.md). Never force a match, add unrelated feeds, or upload an IPK as firmware. For filenames containing `~`, rename to `wirehound.ipk` and recheck the hash.
2. Install **wirehound-gl** alone. Refresh **Applications → Wirehound**. Fresh installs start disabled on loopback. Select **Monitor the main LAN**, a free port (1024–65535), and **Password · HTTPS** or **Router only** for SSH. Select **Apply**.
3. **Refresh** status after a failed response. A failed restart attempts to restore settings. If restored, stop monitoring, wait, and re-enable. Check [traffic visibility](../README.md#hardware-acceleration).
4. Back up settings and retain a trusted package. Stop monitoring before removal through Plug-ins. UCI settings can remain. RAM history clears on reboot.

## Model coverage

Run `opkg print-architecture`. [Earlier firmware](https://forum.gl-inet.com/t/iptables-mod-nfqueue-package-is-missing-in-slate-ax/47004) can use a different label on the same model.

| Target | Current evidence |
| --- | --- |
| arm_cortex-a7 | Slate AX candidate. ARMv7 binary executed under emulation, including fixture import and capture, signature and accounting tests |
| aarch64_cortex-a53 | Combined ARM64 package executed under emulation. No hardware qualification |
| aarch64_cortex-a53_neon-vfpv4 | Slate AX 4.8.5 tested with this exact ARM64 label. Slate 7 (GL-BE3600) QSDK package label checked against the 4.10.3 core and package indexes. Private SSH install and updates verified on device. GUI source trust is still unverified. |
| x86_64 | Stock OpenWrt 24.10.2 rootfs package lifecycle with simulated GL dependencies |

Before qualifying another model, check the SDK4 authenticated helper, Go and SQLite target, offload, repeater and VPN routing, loss, RAM, and flash space. Never allow anonymous RPC. APK firmware requires separate integration.

## Build and validate

From a checkout with Go modules cached, use one command per architecture

```sh
python3 packaging/openwrt/build.py --glinet arm_cortex-a7
python3 packaging/openwrt/build.py --glinet aarch64_cortex-a53
python3 packaging/openwrt/build.py --glinet aarch64_cortex-a53_neon-vfpv4
python3 packaging/openwrt/build.py --glinet x86_64
```

Outputs are under `dist/glinet/<architecture>/` with SHA256SUMS. The checksums verify file integrity only. A public distribution still needs trusted package signing and a supported installation channel.

```sh
lua5.1 packaging/openwrt/glinet/test-rpc.lua
python3 packaging/openwrt/glinet/test-view.py /path/to/vue.runtime.min.js
sh packaging/openwrt/glinet/test-package.sh /path/to/openwrt-24.10.2-x86-64-rootfs.tar.gz
```

Playwright, Chromium, and Vue 2.7 exercise a mock panel. The [offline Linux test](../README.md#reproduce-the-checks) uses real opkg and UCI with a simulated SDK, network, and service. Verify menu discovery and rejection of anonymous and non-admin requests on hardware.

## Slate AX bench test

Keep enough flash free for upgrades. On this unit, 21 MiB free was insufficient for an in-place update.

1. Keep wired management, back up settings, and record firmware, package label, free space, and acceleration. Keep an existing Wi-Fi uplink or connect a separate upstream subnet to the WAN port. Leave upstream settings unchanged.
2. Use one main LAN client in Router mode without VPN. Install as above. Check **Settings → Monitoring → Traffic visibility**.
3. Download an uncached file from an upstream server for at least 60 seconds. Use a hostname. Private destinations may appear under local flows.
4. Compare time, bytes, dropped packets, counters, and responsiveness. Headers and retransmissions affect totals. Never add offload counters to packet totals.
5. Optionally repeat with acceleration off and on, then restore the original setting. Missing counters mean visibility is unknown. Disable monitoring if latency or loss rises. Remove the test package through Plug-ins.
