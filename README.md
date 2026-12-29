<h1 align="center"><img src="web/hound.svg" width="44" alt=""> Wirehound</h1>
<p align="center"><strong>Your network, illuminated.</strong></p>

[![A pixel hound watches a moonlit valley. A glowing line connects the homes below.](docs/showcase/night.png)](https://schecken.github.io/Wirehound/)

<p align="center"><strong>See which services your devices contact, how much they send, and what changes.</strong><br>Wirehound runs on your own hardware. No cloud account, subscription, or internet connection is required for monitoring.</p>

<p align="center"><code>Self-hosted</code> <code>Works offline</code> <code>Passive&nbsp;discovery</code> <code>Optional&nbsp;encrypted&nbsp;storage</code></p>

<p align="center"><a href="https://schecken.github.io/Wirehound/"><strong>Try the interactive tour</strong></a> · <a href="#install-wirehound">Get started</a> · <a href="https://schecken.github.io/Wirehound/guides/">Guides</a> · <a href="https://schecken.github.io/Wirehound/security.html">Security assessment</a></p>

## Private by design

- **Local processing and storage.** Wirehound analyses traffic and saves device history and reports on your own hardware. The dashboard works offline.
- **Protection you control.** Use HTTPS and a password for dashboard access. On supported systems, you can require an encrypted volume for history and backups. Encryption is off by default to increase performance.
- **Passive discovery.** Devices appear as Wirehound sees their traffic. No network scan or app on each device is required. Packet recording is off by default.
- **Optional connections.** Updates, name lookups, and alert delivery can contact other services. [See what gets stored and what can leave your network](docs/privacy.md).

## Explore a live network

Start a movie on your TV. Select it on the diagram to see its connections, name it, or choose an icon. Other configured subnets appear as groups when their devices become active. Select a group heading to rename it.

![Sample network diagram with devices organised into groups](docs/showcase/wires.png)

### What can you learn?

| Question | Where to look |
| --- | --- |
| Where did a device connect? | Select a country on the **map** to filter **Flows** by country. |
| Which apps used the most data? | Compare uploads and downloads in **Usage**, then inspect the evidence for an app or service. |
| Did my TV contact advertising or analytics services? | Open **Daily report → Privacy** for providers, bytes sent, and suggested checks. |
| What changed since yesterday? | Compare hourly traffic and device activity in **Daily report → Changes**. |
| Is an unusual upload worth investigating? | Open **Alerts** to review behaviour changes and threat matches. Investigate a transfer or hide familiar repeats. They remain in **History**. |

**What was sent?** Wirehound can show traffic volumes and, with optional checks, types of information visible in readable ad requests. A connection alone can’t tell you which personal details were shared. Probable providers are shown separately from observed hostnames.

**What about VPNs?** See when a recognised tunnel was active and how much data travelled each way. Sites inside the encrypted tunnel stay hidden. Traffic observed after forwarding may identify the VPN server without identifying the client.

[Dashboard guide](docs/dashboard.md) · [Ads and privacy](docs/ad-privacy.md) · [Daily reports](docs/daily-report.md)

## Install Wirehound

[Latest release and verification instructions](https://github.com/Schecken/Wirehound/releases/latest) · [Illustrated guides](https://schecken.github.io/Wirehound/guides/)

[Linux x86-64](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-1.0.0-linux-amd64.tar.gz) · [Linux ARM64](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-1.0.0-linux-arm64.tar.gz) · [macOS Apple silicon](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-1.0.0-darwin-arm64.tar.gz) · [FreeBSD x86-64](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-1.0.0-freebsd-amd64.tar.gz) · [Checksums](https://github.com/Schecken/Wirehound/releases/latest/download/SHA256SUMS)

- **Computer** — [Run the sample](docs/quickstart.md#first-run) or [build from source](docs/dashboard.md#install-wirehound).
- **OPNsense** — [Download the amd64 plugin](https://github.com/Schecken/Wirehound/releases/latest/download/os-wirehound-1.0.0_19.pkg). Follow the [installation and recovery guide](packaging/opnsense/README.md), then open **Services → Wirehound**.
- **GL.iNet and OpenWrt** — [Download Wirehound Setup](https://github.com/Schecken/Wirehound/releases/latest/download/Wirehound-Setup) and follow the [illustrated guide](packaging/openwrt/START-HERE.md). The wizard checks compatibility and backs up settings. Your existing firmware stays in place. [Manual packages](packaging/openwrt/START-HERE.md#manual-installation) are also available.

[FreeBSD Heavy](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-heavy-1.0.0-freebsd-amd64.tar.gz) · OpenWrt 25.12 signed APK repositories for [x86-64](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-openwrt-25.12-1.0.0-r15-x86_64.tar.gz) and [ARM64 generic](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-openwrt-25.12-1.0.0-r15-aarch64_generic.tar.gz)

On routers using RAM storage, restarting the router clears history. [Check your storage and backup options](docs/privacy.md).

[Operator guide](docs/11-operator.md) · [Compare profiles](docs/dashboard.md#compare-profiles)

## Optional plugins

Install either, both, or neither. **nDPI** helps identify apps. **Suricata** alerts on rule matches and can slow down routing. Both run locally and start disabled.

| System | App identification | Rule alerts |
| --- | --- | --- |
| OPNsense and FreeBSD amd64 | [nDPI](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-ndpi-freebsd-amd64.whp) | [Suricata](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-suricata-freebsd-amd64.whp) |
| GL.iNet and OpenWrt ARM64 | [nDPI](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-ndpi-openwrt-arm64.whp) | [Suricata](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-suricata-openwrt-arm64.whp) |

[Setup and memory requirements](docs/optional-engines.md) · [Engine notices](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-engine-notices.tar.gz) · [Matching source and build recipes](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-engine-source.tar)

## Licence

Wirehound is [MIT licensed](LICENSE). You can use, modify, and distribute it for free, including commercially. Keep the copyright and licence notice with copies. [Third-party components](THIRD_PARTY_NOTICES.txt) and [optional inspection engines](docs/optional-engines.md) retain their own licences.
