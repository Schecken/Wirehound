# Using Wirehound

[Install](#install-wirehound) · [Dashboard](#explore-a-live-network) · [Networks](#networks-and-groups) · [Advertising and analytics](#advertising-and-analytics) · [Alerts](#follow-the-evidence) · [Privacy and access](#privacy-and-access) · [Profiles](#compare-profiles)

## Automatic device discovery

Open **Overview** and start a movie on your TV. Wirehound adds devices as it sees their traffic. No scan or app is required. Select a device to see its apps and destinations.

A name can come from DHCP or a service announced over mDNS. [Edit a device](#arrange-it-your-way) to find or change its name. Quiet devices may be missing. Another router can hide several devices behind one address.

![A home network with a studio, media devices, a home lab and separate guest Wi-Fi](showcase/wires.png)

## Privacy and access

History stays on the monitor and can include names, addresses, times, usage, and alerts. Protect backups and exports too. Packet recording and [encrypted storage](11-operator.md#optional-encrypted-storage) start off.

Use HTTPS with a password for LAN access. Shared modes let everyone on the permitted network change settings. HTTP exposes the session in transit.

### When can information leave the device?

Updates contact publishers, name lookups can reach DNS services, and configured alerts can reach other systems. Review [what each option shares](privacy.md) before enabling it.

## Explore a live network

| I want to… | Start here |
| --- | --- |
| Find an active device | **Overview** → select its icon. |
| Explain a spike | **Usage** → choose a period and compare devices, apps, destinations, and transfer directions. |
| Trace a connection | **Flows** → filter by network or search for a site. Check both addresses, time, protocol, and size. |
| Identify an address | **Investigate** → compare nearby names and network ownership. Several services can share an IP. |
| Check a warning | **Alerts** → **Investigate**. Set country watches, exceptions, and upload limits in **Settings**. |

In **Usage → Protocols**, ⓘ marks a port-based guess. TCP or UDP alone means the app protocol was unclear. Older intervals may show only totals. Choosing a longer period shows what the monitor retained.

![Internet activity and destinations in the demo](showcase/overview.png)

### Find a setting

Use **Search settings** to find a control. Try “backups” for disk space or “time zone” for the time display. On a phone, use **‹ Settings** to return to the category list.

- **Monitoring** shows traffic visibility. A missed packet means Wirehound missed a copy. The router may still have delivered it.
- **Storage & history → Monitor health → Run 8 s check** measures dashboard response, CPU, and missed frames, not internet speed.
- **Transfer settings** copies diagram or endpoint preferences. Back up history and credentials separately.

![Desktop Settings with Privacy and ads selected and controls for providers, watched services, and request checks](showcase/guide/privacy-controls.png)

*Select Privacy & ads to manage watched services. This demo has readable request checks enabled.*

### A day at a glance

Open [Daily report](daily-report.md) at the top of the dashboard. Under **Changes**, choose a day for hourly traffic. Today’s upload and download comparison uses the same completed hours on both days. The headline includes the current hour. A dash means a reading is unavailable.

Use **Apps → How we know** to check identification coverage. Set daily or monthly limits under **Settings → Storage & history → Traffic budgets**.

### Follow the evidence

1. Check the time, device, and destination. For an unusual upload, look for a backup, sync, or file you shared.
2. Choose **Investigate → Pin to Investigate**, then **Open flows**. Nearby activity is a clue. **Export page** saves the visible rows as private JSON.
3. Choose **Acknowledge** for this occurrence or **Don’t show again** for eligible repeats. Hiding a country watch affects every device. High-priority alerts stay visible.
4. Revisit records in **History**. Use **Hidden alerts → Restore** to show a rule again. [How matching works](heavy-reference.md#alert-management)

Expand earlier events under the latest match. The **↔** row links rules involving the same two addresses within ten minutes.

### Advertising and analytics

Start with **Overview → Ads & analytics** to see how much traffic had a checkable hostname. Then open **Daily report → Privacy → Device activity**, choose a device, and expand a provider. Compare hosts, times, and bytes with **Provider history**.

A service match cannot reveal encrypted contents. Possible providers are estimates. A VPN tunnel can hide the final destination. [See how matches and readable request checks work](ad-privacy.md).

### Make an unfamiliar address easier to recognise

When you recognise an app suggested in **Alerts**, tap **Confirm** beside its name. Wirehound remembers the service for that IP on this monitor and shows your label in Flows. If two services share an address, check the observed name. You can remove the label in the alert or in Settings. Confirming a service leaves all alerts on and does not change the evidence.

Choose **Identify endpoint** in Investigate. Save a website name to recognise the address in Flows, watch an exact address or website for future contact, or mute a country warning. Each choice is separate. A label is your note about the address. Several sites may share it.

**Firewall rules** shows commands you can copy to a Linux or Windows computer to block outbound connections to that IP and undo the block. Wirehound never runs them. Blocking a shared address can interrupt unrelated services.

### Where did the traffic go?

Select a country on the map to open **Flows** with that country and period selected. Clear the country with **×** to keep the period. Amber means watched traffic, even after review.

### What set off a country alert?

A match is an observation involving an IP mapped to that country. Replies count too. The location alone tells you little about the operator or risk.

- **View → Category** combines similar activity. Expand a destination for sent and received counts. A repeat in another five-minute interval can be part of one connection.
- **View → Time** lists open and reviewed records. Check the latest time. An alert can outlast the traffic.
- **Time sync** groups likely clock checks on UDP 123. Check your device’s time servers. Leave sync enabled if you recognise them.
- **Mark expected** remembers familiar activity in this browser for 30 days. **Exclude expected** filters this view. Changes can bring a match back.
- **Mute IP** affects every service sharing that address across devices. Prefer a domain exception if you only recognise one service.

Use **Investigate → Check nearby apps** for context. High confidence comes from the alert’s own hostname, medium from related activity, and low from indirect clues. None identifies the process that opened a connection.

### Arrange it your way

Right-click or hold a device, or choose **Edit device**. Press **Find name** once. Wirehound checks the observed name first, then can try local DNS and ask the device via mDNS. A manufacturer suggestion can fit several devices. Enter your preferred name, pick an icon, and **Save device**. Review labels after address changes.

#### Networks and groups

The main network starts with loose devices. Each additional configured subnet gets a group when a device appears. A [guest network](../packaging/opnsense/README.md#guest-network) is optional.

| To… | Action |
| --- | --- |
| Rename a subnet | Select its header. Clear and save to restore the default. |
| Organise manually | Right-click empty space → **Add group**. |
| Regroup loose devices | **Group by subnet** keeps pinned devices and named groups in place. **Restore loose devices** disables automatic grouping for non-guest networks in this browser. |
| Place new devices | **Choose default space** and draw a box. Drag to resize, right-click to delete, or use **Undo**. |

Names follow the shared diagram when enabled. Layout changes leave routing and traffic filters alone. Longer views may omit local connections. Check **Flows** for retained records.

### See the rhythm of a connection

In the [interactive tour](https://schecken.github.io/Wirehound/), switch from **TV** to **Laptop**. The film downloads in bursts as the player fills its buffer. The backup sends a steady stream in the other direction.

On your own network, open **Flows** and select a bar to see the transfers behind it. The pattern gives you a clue. Check the destination to see whether it fits.

![Synthetic one-minute traffic profiles showing streaming, storage, browsing and calls](showcase/flows.png)

### Look back further

Use **Inspector** for 24 hours, 7 days, or 30 days of available history. On direct monitors with minute summaries, go to **Settings → Storage & history → Daily summaries** for longer retention.

- Choose up to 3,650 days. One year uses at most 45.7 MiB plus filesystem overhead. Saving pauses when space runs low.
- **Browse saved days** shows hourly UTC totals and leading devices, apps, and destinations. Up to 30 earlier days can be filled from retained summaries.
- Saving starts off. Turning it off preserves reports. Shortening retention removes older ones. Back up the `days-*` folder separately.

## Identifying apps and services

Wirehound reads visible website lookups and names shared when a secure connection starts. It cannot read encrypted pages. **Wirehound Learn** uses local examples to suggest activities when a name is missing. A suggestion or a familiar port alone cannot confirm which app was running.

| Optional plugin | What you get |
| --- | --- |
| Applications | Matches visible website names to familiar apps. |
| nDPI | Checks small samples for recognisable apps and protocols. |
| Athar | Identifies server software in readable web replies. Requires full capture and offers little help with encrypted websites. |
| Suricata | Checks traffic against attack signatures. You can also [receive alerts from an existing installation](quickstart.md#receive-from-a-local-ids) and avoid running a second copy. |

On supported Heavy and router installations, **Settings → Plugins → Plugin manager** shows what’s available. Install adds the files. Enable starts the plugin. Manage rules in Settings. A warning is a reason to investigate. Wirehound never blocks traffic.

## Install Wirehound

Use the source instructions below. Verify any separately supplied binaries before installation.

**Downloaded an archive?** Unpack it and follow [First run](quickstart.md#first-run). No build tools are required.

**Building from source?** Use Go 1.27.5 or newer. Run these commands from the repository root in a fresh checkout.

```sh
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o bin/wirehound ./cmd/wirehound
./bin/wirehound doctor --profile lite --data-dir ./data
./bin/wirehound import --data-dir ./data --dataset demo --local-cidr 192.168.1.0/24 contracts/flow.ndjson
./bin/wirehound serve --data-dir ./data
```

Open the printed address on the same computer and enter the one-time code. Expect 5,500 bytes. Stop with Ctrl+C. See [first run and live capture](quickstart.md).

- **OPNsense** · [Configure Services → Wirehound](../packaging/opnsense/README.md). Start with Applications only. Check [gateway load](11-operator.md#what-can-affect-the-gateway) before full inspection.
- **GL.iNet and OpenWrt** · [Download Wirehound Setup](https://github.com/Schecken/Wirehound/releases/latest/download/Wirehound-Setup) and follow the [illustrated guide](../packaging/openwrt/START-HERE.md). Choose one edition for your existing firmware. RAM history disappears on reboot. [Manual IPKs](../packaging/openwrt/START-HERE.md#manual-installation)

## Compare profiles

Select `--profile lite` for short history, `medium` for optional recording and TShark, or `heavy` for supported plugins. These are standalone defaults.

| Default | Lite | Medium | Heavy |
| --- | ---: | ---: | ---: |
| Detail target | 6 hours | 3 days | 7 days |
| Summary target | 7 days | 90 days | 180 days |
| Finest rollup | 1 hour | 5 minutes | 1 minute |
| Alert retention | 7 days | 30 days | 90 days |
| Metadata budget | 128 MiB | 1 GiB | 4 GiB |
| Optional recording capacity | None | 2 GiB | 20 GiB |
| TShark jobs | 0 | 1 | 1 |

Recording starts off. TShark requires a local installation. Storage pressure can shorten history. The quick network charts keep their own minute totals for up to 31 days within the summary target. The OPNsense package uses Heavy with a 2 GiB metadata budget and no recording ring.

[Getting started](quickstart.md) · [Operator guide](11-operator.md)
