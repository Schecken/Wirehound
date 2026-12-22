# Wirehound for the GL.iNet Admin Panel

**Hardware preview · Slate 7 (GL-BE3600), firmware 4.10.3.** One package installs the monitor, embedded dashboard, GL SDK4 menu, Vue 2 page and OUI RPC module. LuCI is not required. This is a third-party prototype. The private package was installed over SSH on Slate 7. Live capture and LAN dashboard access passed. The signed-in menu, installation through the GUI and Slate AX remain unverified. No vendor catalogue submission.

On this firmware, opkg rejected the original filename containing `~`. After verification, stage the same bytes as `wirehound.ipk` and recheck the checksum. If Apply reports restored, refresh the status. To retry, switch monitoring off, wait for it to stop and then enable it again.

![Wirehound settings under synthetic GL panel conditions](panel-1040.png)

[Phone preview](panel-360.png) · Both previews use a simulated service.

## Optional features on Slate 7

Revision 8 adds four local controls to **Wirehound → Settings → Plugin manager**. Use **Install** then **Enable** for Applications or Athar. For nDPI or Suricata choose the matching ARM64 `.whp` from your computer. The installer checks the archive against hashes embedded in Wirehound. Files for FreeBSD cannot be used. Turn off a module before removing it.

| Option | What changes |
| --- | --- |
| Applications | Adds a local site-to-app catalog. Basic DNS, HTTP, TLS and QUIC clues work without it. |
| nDPI | Checks small samples of otherwise unidentified traffic every five seconds. The private reader and libraries use about 8 MiB of storage. |
| Athar | Checks readable local HTTP replies for ten software fingerprints. No page decryption or active queries. |
| Suricata | Optional single-worker inspection. The ARM64 module uses about 33 MiB unpacked. Incomplete frames and frames larger than 1,536 bytes cannot be inspected. Use **Manage rules** to change signatures. The starter rules cover protocol events and offer limited threat coverage. |

Suricata needs at least 224 MiB available to start or replace rules. Rule files are limited to 1 MiB. The watchdog checks every two seconds. It stops the worker below 160 MiB available, above 144 MiB worker RSS or after three consecutive intervals with less than 10% system CPU idle. This is best effort. It cannot guarantee uninterrupted routing. Disable and re-enable when idle. Avoid running two IDS engines. Acceleration can bypass inspection.

### History and alerts

1. In **Applications → Wirehound → Options**, choose RAM or a trusted USB drive mounted at `/mnt/<name>` with ext4 or f2fs. Use a root-owned mount without group or public write access. Leave 768 MiB free. **Save options** restarts monitoring. The new location has its own database and plugins. Files are unencrypted. No automatic migration occurs.
2. USB mode targets six hours of detail and 30 days of summaries within 128 MiB. Under **Settings → Storage & history** enable daily reports separately. Stop monitoring before removing the drive. If it is missing at startup, attach it and restart Wirehound or select RAM. Wirehound will not silently use internal flash.
3. For notifications, enter a private HTTPS webhook such as `https://10.0.0.2/alerts` with a trusted certificate matching the IP. Do not include credentials. In Wirehound Settings choose **Enable notifications**. Once a minute the router checks for new or repeated alert records. It sends the number of affected records, severity, mode and a receipt ID. A retry can combine activity. Delivery is best effort and stops at restart. The inbox remains available without a webhook.

### Rebuilding private ARM64 modules

Use the exact ARM64 Debian packages listed in `packaging/openwrt/{ndpi,suricata}.deb.sha256` from signed Debian trixie repositories and trixie-backports for Suricata. Keep the named files locally. The build uses Python, dpkg-deb and readelf. It never installs Debian packages into OpenWrt. Compare the generated manifest before using the result.

```sh
for engine in ndpi suricata; do
  python3 packaging/openwrt/build_engine.py "$DEBS" dist/router-modules "$engine" > "dist/$engine.manifest"
done
diff internal/plugins/router_ndpi.sha256 dist/ndpi.manifest
diff internal/plugins/router_ids.sha256 dist/suricata.manifest
```

Use these files privately. Keep licensing notices and review source distribution obligations before redistributing. Signed revision 8 ran on Slate 7 for an hour after upgrading from revision 7. The authenticated vendor panel, live downgrade, USB reboot recovery and sustained high-load performance remain unverified.

## Optional password

Open the GL.iNet Admin Panel over HTTPS, then choose **Applications → Wirehound → Dashboard access → Password · HTTPS**. Enter a unique password twice (at least 12 characters, at most 128 bytes), apply and use **Open dashboard**. Compare the certificate SHA-256 fingerprint in the browser with the one shown in the router panel before entering the password. Wirehound creates a new local certificate on each service start. A restart signs everyone out.

Leave both fields empty to keep the current password. Set a new one through the same panel if forgotten. Choosing Trusted LAN HTTP removes the password requirement and lets anyone on the main LAN manage the dashboard. The GL.iNet administrator password is separate.

## Private distribution

Use the [signed private build and file import guide](INSTALL.md) for the personal feed. The standalone build commands below produce unsigned development packages without an update key.

## Installation path

1. Check **System → Upgrade** for the exact model and firmware build. Check **Applications → Plug-ins** for supported installation methods. The [vendor guide](https://docs.gl-inet.com/router/en/4/interface_guide/plugins/) describes package management. Local file upload is firmware-dependent and unverified.
2. A matching **wirehound-gl** package must be available from a trusted configured catalogue, or the panel must accept local IPKs. No catalogue publication is included here. If neither path exists, a first install entirely inside the stock GUI is blocked. Never upload an IPK as firmware, force a platform match or change system package feeds to work around this.
3. On a compatible lab device, install just **wirehound-gl**. It conflicts with the standalone OpenWrt package. Reload the Admin Panel in router mode. The intended location is **Applications → Wirehound**.
4. Select **Monitor the main LAN**. Choose **Trusted LAN · HTTP** for one-click dashboard access, then **Apply**. The dashboard is unencrypted and accessible without a code to devices on the main LAN subnet. Choose only on a trusted LAN. **Router only** keeps the dashboard on loopback and requires a tunnel for access. These options do not change the GL admin login.
5. Click **Refresh** to check the current state or **Open dashboard** to view traffic. To stop, turn monitoring off and apply. Remove **wirehound-gl** via Plug-ins. Keep a known-good package and configuration backup before testing upgrades.

Fresh installs start disabled on loopback. Settings control enablement, port 1024–65535 and access mode. Signed builds also provide private update import. The server reads the LAN address from netifd. Changes restart only Wirehound. A failed restart attempts to restore the old values. An unavailable panel response requires a status refresh. This is not firmware rollback. Modified UCI configuration may survive uninstall. The [OpenWrt limits](../README.md#resource-and-visibility-limits) apply, including temporary RAM history and possible misses with hardware acceleration.

## Model coverage

The package architecture must match the actual firmware. A processor's advertised capabilities do not determine the installed userspace. An [AXT1800 firmware feed example](https://forum.gl-inet.com/t/iptables-mod-nfqueue-package-is-missing-in-slate-ax/47004) uses arm_cortex-a7. Do not assume every release uses the same feed.

| Target | Current evidence |
| --- | --- |
| arm_cortex-a7 | Slate AX candidate. ARMv7 binary executed under emulation, including fixture import and capture, signature and accounting tests |
| aarch64_cortex-a53 | Combined ARM64 package executed under emulation. No hardware qualification |
| aarch64_cortex-a53_neon-vfpv4 | Slate 7 (GL-BE3600) QSDK package label checked against the 4.10.3 core and package indexes. Private SSH install and updates verified on device. GUI source trust is still unverified. |
| x86_64 | Stock OpenWrt 24.10.2 rootfs package lifecycle with simulated GL dependencies |

For the same SDK4 family the service and panel are shared. A new package architecture needs a Go toolchain and SQLite target plus an exact package label. A different panel transport, installer or APK-based firmware needs its own integration. Each hardware family needs checks for offload, repeater mode, VPN routing, loss, memory pressure and flash space. This preview registers only in router mode, follows the main LAN, and expects GL SDK4's authenticated RPC helper. Never expose an anonymous RPC fallback.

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

The browser harness uses Playwright, Chromium and a local Vue 2.7 runtime. It intercepts all requests and mocks the authenticated transport. The rootfs test uses the same [isolated Linux test environment](../README.md#reproduce-the-checks) as the core package. It supplies an SDK dependency marker, network response and mock service in a temporary root. It exercises real opkg and UCI. Neither test proves the actual vendor UI will discover the package or grant the expected administrator-only access. Confirm anonymous and non-admin requests are refused on firmware before release.

## First Slate AX bench test

1. Save a router settings backup and keep a wired management device available. Use Router mode. Connect an upstream LAN port to the Slate WAN port. Leave the upstream gateway, DNS and DHCP settings alone. Keep the Slate on a different LAN subnet, for example 192.0.2.0/24 when the upstream LAN uses 192.0.2.0/24. Use a separate, password-protected main Wi-Fi network for one test device. Leave guest Wi-Fi, VPN clients and repeaters out of the first run.
2. Record the firmware version, supported package architecture, free storage and original acceleration mode. Follow the private installation guide above. Stop if the panel has neither a local package installer nor a trusted private source. Never feed an IPK to the firmware upgrader.
3. Open **Applications → Wirehound**. Enable the main LAN monitor. On an isolated trusted test LAN, select **Trusted LAN · HTTP**, leave port 8787 and apply. Anyone with access to that LAN can manage the dashboard. Open the dashboard from the test LAN, for example at [192.0.2.1 on port 8787](http://192.0.2.1:8787/). Check **Settings → Capabilities → Traffic visibility**.
4. Keep acceleration at its original setting. From the test device, fetch a known large file from an upstream test server. Use a new connection, avoid cached downloads and aim for a transfer lasting at least 60 seconds. Keep the transfer running while checking visibility. A short transfer may end between counter samples. For offline tests use a server on the WAN side of the Slate, not another client on its Wi-Fi. A private destination may appear under local flows rather than Internet usage.
5. Compare transfer time, flow bytes, capture drops, offload indicators, reported counter increases and dashboard responsiveness. Include at least one hostname-based request to check the identification method. IP-only downloads may have no hostname. Do not add the two byte readings. IP totals include headers and retransmissions.
6. If available, change **Network → Network Acceleration** on the test router only. Repeat on a fresh connection with acceleration off and on. Restore the original setting. Missing hardware counters mean visibility is unknown. They do not prove offload is disabled. Disable monitoring and apply if latency, drops or router responsiveness worsen. Uninstall the test package through Plug-ins when finished.
