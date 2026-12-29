# Optional inspection engines

Wirehound works without either engine. The plugins run locally, start disabled, and never install a separate update service.

| Plugin | What it adds | Limits |
| --- | --- | --- |
| nDPI | Identifies more apps and protocols by sampling traffic. | Samples can miss short connections. Encrypted message contents stay hidden. |
| Suricata | Raises alerts when traffic matches a rule. | Uses more memory and CPU. Starter rules have limited coverage. It does not block traffic. |

## Download a signed plugin

| System | App identification | Rule alerts |
| --- | --- | --- |
| OPNsense and FreeBSD amd64 | [nDPI](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-ndpi-freebsd-amd64.whp) | [Suricata](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-suricata-freebsd-amd64.whp) |
| GL.iNet and OpenWrt ARM64 | [nDPI](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-ndpi-openwrt-arm64.whp) | [Suricata](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-suricata-openwrt-arm64.whp) |

[Verify your download](https://github.com/Schecken/Wirehound/releases/latest) · [Engine notices](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-engine-notices.tar.gz) · [Matching source and build recipes](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-engine-source.tar)

On the test Slate AX, nDPI started. Suricata detected the test packet in isolation, but Wirehound declined to start it with low memory. If Setup reports insufficient RAM, leave Suricata off.

## New GL.iNet or OpenWrt installation

On a compatible ARM64 opkg router, put the signed **openwrt-arm64.whp** files beside Wirehound Setup on your computer. Keep the original filenames. Choose **Check router**, select either or both plugins, then **Review selection → Back up and install**. Missing or invalid files cannot be selected.

![Both optional plugins selected before reviewing the storage and memory checks](showcase/setup-plugins.png)

The wizard checks storage and temporary space. It reserves 32 MiB extra available RAM for nDPI and 192 MiB for Suricata, on top of the 80 MiB base. Suricata needs 224 MiB available when you enable it. Allow 272 MiB free for Suricata alone or 304 MiB with nDPI. Peak use varies. After a RAM reset, the wizard's saved packages return disabled. Uninstall removes unchanged wizard-owned copies.

## Existing installation or OPNsense

Use a Wirehound build that supports signed imports. Open **Settings → Plugins**, choose the engine, select **Choose .whp**, and confirm installation. Use **freebsd-amd64** files on OPNsense or FreeBSD amd64, and **openwrt-arm64** files on supported ARM64 routers. The router wizard does not install OPNsense.

Start with **Enable** on nDPI. Check device and routing performance before enabling Suricata. Avoid running a second IDS. Choose **Disable** to stop an engine, then **Remove** to delete its installation. Rules and earlier findings remain.

Only use files offered with the matching release. If no signed plugin is available, leave it off. Wirehound checks the release signature and exact build digest. A renamed file or an older unsigned upload cannot substitute for a signed package.

## Licences and source

[Wirehound's MIT licence](../LICENSE) covers Wirehound contributions. nDPI, Suricata, their libraries, and their rules retain their own licences. Obtain the matching notices and source archive alongside the plugins. See the [engine build guide](../packaging/heavy/README.md) for verification and rebuilding.
