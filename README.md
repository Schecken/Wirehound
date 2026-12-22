<h1 align="center"><img src="web/hound.svg" width="44" alt=""> Wirehound</h1>
<p align="center"><strong>Your network, illuminated.</strong></p>

<p align="center"><a href="https://schecken.github.io/Wirehound/">Rendered overview</a> · <a href="https://schecken.github.io/Wirehound/security.html">Security assessment</a></p>

[![A pixel hound watches a moonlit valley. A glowing line connects the homes below.](docs/showcase/night.png)](https://schecken.github.io/Wirehound/)

<p align="center">See which devices are online, where they connect and how much data they use.<br>Wirehound runs on your own hardware and works without a cloud account.</p>

<p align="center"><a href="https://schecken.github.io/Wirehound/"><strong>Take the interactive tour</strong></a> &nbsp; · &nbsp; <a href="#install-wirehound">Get started</a> &nbsp; · &nbsp; <a href="#explore-a-live-network">Explore the dashboard</a></p>
<p align="center"><small>Save the tour as an HTML file and open it in your browser. Every example works offline.</small></p>

## What kept the house up last night?

The TV was streaming a film. The laptop was backing up photos. And the phone on the nightstand checked in with an ad service.

Start with **Overview**. Pick a device on the map to see its busiest apps and sites. Change the time range to find out when the activity started.

![A home network with a studio, media devices, a home lab and separate guest Wi-Fi](docs/showcase/wires.png)

## Your traffic stays close to home.

**Local by default.** Wirehound watches traffic it can already see. It doesn’t scan your devices, block connections or send usage reports to us. The dashboard, icons, maps and built-in app names work without an internet connection. Your browser remembers a pinned event reference for the tab and a database size reading for storage estimates.

**What gets saved?** Device names, addresses, connection times, data usage, observed websites and alerts can reveal a lot about your household. Wirehound keeps these records on the monitoring device. Optional packet recordings can contain much more, including readable messages.

**Is it encrypted?** Wirehound restricts access to its files. It does **not** encrypt the SQLite database, daily reports or exports. Use an encrypted drive and protect backup copies. HTTPS protects the connection to the dashboard. In trusted LAN mode, anyone with access can change settings, and HTTP sends that information in plain text.

### When can information leave the device?

| When you choose… | What happens |
| --- | --- |
| Internet updates | Wirehound downloads app names from GitHub, risk lists from Spamhaus or files from a publisher you configure. The publisher sees your public IP and request. Updates never upload traffic history. Schedules start off. You can import files offline instead. |
| Look up a name | A lookup can send the address you’re investigating to a name service. Even a local resolver can forward requests outside your network. |
| Connect Pi-hole | Wirehound can use your local DNS records to help identify sites. Pi-hole is optional. |
| Deliver alerts or export data | A configured recipient gets selected alert details. Exported files go wherever you save or share them. |

[Review access, updates and data handling](docs/11-operator.md)

## Explore a live network

| I want to… | Start here |
| --- | --- |
| See who’s online | **Overview** shows recently active devices. Select one for its apps, destinations and usage. A quiet device may have disconnected. |
| Find a bandwidth spike | **Usage** ranks devices, apps and destinations for your chosen period. Compare downloads and uploads. |
| Follow a connection | **Flows** shows both ends, timing, protocols and volume. Filter by network or search for a site. |
| Understand an unfamiliar address | **Investigate** brings together nearby website names, network ownership and saved activity. A shared IP can serve many sites. |
| Review something unusual | **Alerts** lets you investigate, acknowledge or revisit warnings. Set country watches, exceptions and upload limits in **Settings**. |

**Amber country tiles** show watched destinations with traffic, even after you review an alert. Tap a tile to see just that country’s flows.

**Usage → Protocols** shows what Wirehound observed. An ⓘ marks a guess based on the port. TCP or UDP means the underlying transport was visible but the app protocol wasn’t clear. Older records may retain only a byte total.

Wirehound saves small local protocol totals so you can switch between an hour, a day and a week. The first look at older activity can take longer while it fills gaps. Filters and partial intervals use the original records. Choosing a week shows the history available on that router.

![Internet activity and destinations in the demo](docs/showcase/overview.png)

### A day at a glance

Open **Overview → Daily report**. See the busiest hours, pick a device and follow its apps, contacts with ad services and two-way VPN activity. **Changes** compares it with yesterday when there’s enough evidence that it’s the same device. Reports follow UTC days and start collecting after the update.

Under **Apps → How we know**, see how much traffic came with a site name and how much is still a mystery. A **Possible match** means the same device used that address for a known app yesterday. Wirehound keeps those bytes separate because several apps can share an address.

**Settings → Traffic budgets** lets you choose a device or group and set a daily or monthly limit. Wirehound alerts you once per period. Everyone stays online.

**Looking further back?** In the Inspector, choose **24h**, **7d** or **30d**. The chart shows recorded network minutes first. Apps and peers can take a few seconds longer. On a small router, older app totals can include a whole five-minute block at the edge of history. Check the app detail line and available minutes before comparing periods.

### Follow the evidence

In **Alerts**, repeated events from the same source and rule fold under the latest one on the page. High-priority alerts stay visible. Expand the earlier events to review each one separately. When several rules match the same two addresses within ten minutes, open the **↔** row to see the other rule names. A shared address alone cannot prove the same app caused every alert.

In **Alerts**, investigate an event and choose **Pin to Investigate**. Check what triggered it, then look at the seconds or minutes around it. Filter by how Wirehound recognised the traffic. Choose **Open flows** for the detail and **Export page** to keep the visible rows as a private JSON file.

In **Settings**, use **Monitor health** to check capture, memory and storage. Choose **Run 8 s check** to compare dashboard response time, local reads, CPU use and missed frames. It only contacts your Wirehound dashboard. It measures how quickly the dashboard answers, not your internet speed. A guarded upgrade also shows its latest status here until the router restarts.

**Transfer settings** saves a copy of the diagram or endpoint preferences, without passwords or traffic history. [Report limits, confidence and private notifications](docs/daily-report.md).

### Which devices talk to ad services?

Open **Overview → Ads & analytics** to see which ad services appeared on your network. Select a device and expand the same section in its history to compare downloads and uploads.

A connection tells you that the phone reached an ad service. It cannot tell you whether the phone shared your location. Edit the list under **Settings → Privacy rules**. [Explore the list and optional privacy checks](docs/ad-privacy.md).

In **Daily report → Privacy**, pick a device to see how often it contacted each provider. The device comparison shows how many different listed providers it reached. **Above usual** means at least twice the typical count and at least three additional providers. Wirehound uses the middle value from three to seven previous days with enough observations. Short retention may leave too little history for a comparison. It never assumes a quiet day when names are unavailable.

Six or more active five-minute periods in a day earn a “recurring” label. This alone sends no alert. To check the list without contacting an ad service, choose **Browse & edit list → Test detection** in Privacy rules.

For a quieter warning, try **Settings → Privacy rules → Repeated ad or analytics traffic**. Start with **5 active minutes in 10**. A hundred contacts in one minute count once. This is off by default.

### Make an unfamiliar address easier to recognise

When you recognise an app suggested in **Alerts**, tap **Confirm** beside its name. Wirehound remembers the service for that IP on this monitor and shows your label in Flows. If two services share an address, check the observed name. You can remove the label in the alert or in Settings. Confirming a service leaves all alerts on and does not change the evidence.

Choose **Identify endpoint** in Investigate. Save a website name to recognise the address in Flows, watch an exact address or website for future contact, or mute a country warning. Each choice is separate. A label is your note about the address. Several sites may share it.

**Firewall rules** shows commands you can copy to a Linux or Windows computer to block outbound connections to that IP and undo the block. Wirehound never runs them. Blocking a shared address can interrupt unrelated services.

### Where did the traffic go?

On the Global map, select a country to see its connections in **Flows** for the same time period. Amber means you chose to watch that country. Check **Alerts** to see whether anything needs review.

### What set off a country alert?

**Alerts** shows the likely app or service for the latest country match and explains the evidence. Open **View occurrences** for a separate estimate on each record. A country can contain many unrelated connections.

| Confidence | What Wirehound saw |
|---|---|
| High | The alert’s own website name matches a known service. |
| Medium | The same device used a matching site at that IP during the same minute. Related sites can also help distinguish an app from a shared service. |
| Low | Several sites point to one app on that device in the same minute. The destination itself is unconfirmed. |

These ratings describe clues. Wirehound cannot see which process opened a connection. A browser, widget or background app could contact the same site. When evidence is missing or conflicting, the app can remain unidentified. Estimates never change alert rules or mute traffic.

For a second look, choose **Investigate → Check nearby apps**. This shows names from up to 50 retained flows within 30 seconds either side of the last match. Both checks run locally.

When an unnamed connection shares an IP with a muted domain, Wirehound suggests reviewing the address. **Mute IP** silences future country alerts for every service at that address across your devices. Keep the domain exception alone if you recognise only one of the sites. You can undo either choice in Settings.

### Arrange it your way

Longer diagram views can use saved Internet summaries. They may omit connections between local devices. Open **Flows** for the individual records still available.

Right-click or hold a device to give it a name and an icon. Names follow the IP address. If your router reassigns the address, check the name again.

**Find hostname** checks existing observations and local DNS. If that fails, **Ask device via mDNS** sends one name request directly to the selected LAN address. The device may be asleep or may ignore it. Review the suggestion before saving. A PlayStation hint comes from recent traffic and can also appear on devices using PlayStation services.

Drag a main-network device onto **Guest** to place it there visually. **Main · pinned** tells you it still uses the main network. Drag it out to undo the placement. Guest clients appear automatically. Network filters always use the observed address.

Right-click empty space on the diagram. **Add group** keeps related devices together. **Group by subnet** gathers loose devices that share a configured network. Pinned devices and named groups stay in place. Choose **Restore loose devices** to return. This view preference stays in your browser.

Select **Choose default space** and draw a box where new devices should appear. The dashed area grows downwards as it fills. Drag the corner to resize it or right-click to delete it. **Undo** restores the previous layout. [Guest Wi-Fi](packaging/opnsense/README.md#guest-network) has its own section. Moving a device on screen never changes where its traffic goes.

### See the rhythm of a connection

In the [interactive tour](https://schecken.github.io/Wirehound/), switch from **TV** to **Laptop**. The film downloads in bursts as the player fills its buffer. The backup sends a steady stream in the other direction.

On your own network, open **Flows** and select a bar to see the transfers behind it. The pattern gives you a clue. Check the destination to see whether it fits.

![Synthetic one-minute traffic profiles showing streaming, storage, browsing and calls](docs/showcase/flows.png)

Dismiss a visibility notice with **×**. It stays hidden in this tab until the warning changes. **Settings → Traffic visibility** keeps the counters. A missed copy means Wirehound did not record that packet. It does not tell you whether the router delivered it.

All screenshots use simulated traffic. Wirehound can only show what reaches its monitor. Hardware acceleration can bypass observation. Several devices behind another router may appear as one.

### Look back further

On direct monitors with one-minute summaries, go to **Settings → Storage & history → Long-term history**. Choose how many days to keep, up to 3,650. Wirehound checks available space and shows a budget before you save. Files grow as needed. A year of reports uses at most 45.7 MiB plus filesystem overhead. Saving pauses if space runs low.

Open **Settings → Storage & history → Browse saved days** for hourly totals and each day’s busiest devices, apps and destinations across all networks. Reports use UTC and can fill in up to 30 previous days from available summaries. Missing details can’t be reconstructed. Reports exclude packet contents and individual connections.

This option starts off. Turning it off preserves saved days. Shortening the period removes older reports. Copy the `days-*` folder separately when backing up Wirehound.

## How it recognises activity

Wirehound reads visible website lookups and names shared when a secure connection starts. It cannot read encrypted pages. **Wirehound Learn** uses local examples to suggest activities when a name is missing. A suggestion or a familiar port alone cannot confirm which app was running.

| Optional plugin | What you get |
| --- | --- |
| Applications | Matches visible website names to familiar apps. |
| nDPI | Checks small samples for recognisable apps and protocols. |
| Athar | Identifies server software in readable web replies. Requires full capture and offers little help with encrypted websites. |
| Suricata | Checks traffic against attack signatures. You can also [receive alerts from an existing installation](docs/11-operator.md) and avoid running a second copy. |

On supported Heavy and router installations, **Settings → Plugin manager** shows what’s available. Install adds the files. Enable starts the plugin. Manage rules in Settings. A warning is a reason to investigate. Wirehound never blocks traffic.

## Install Wirehound

[Download Wirehound 1.0.0](https://github.com/Schecken/Wirehound/releases/tag/v1.0.0) and follow the verification steps in the release notes. Use the standalone archive for your computer or the matching installer for your router.

**Standalone.** Unpack the binary for your platform or build it with Go 1.27.5 or newer. To try the included sample from a checkout, run the commands below.

```sh
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o bin/wirehound ./cmd/wirehound
./bin/wirehound doctor --profile lite --data-dir ./data
./bin/wirehound import --data-dir ./data --dataset demo --local-cidr 192.168.1.0/24 contracts/flow.ndjson
./bin/wirehound serve --data-dir ./data
```

Open the address printed in the terminal on the same computer and enter the one-time code. The sample shows 5,500 bytes. Stop with Ctrl+C. For live traffic, [receive summaries from your router](docs/quickstart.md#same-host-opnsense-trial--freebsd-amd64) or [monitor a network directly](docs/quickstart.md#independent-heavy-monitor--freebsd-amd64).

**OPNsense.** Follow the [installation and recovery guide](packaging/opnsense/README.md). Open **Services → Wirehound**, choose your network, port and plugin access, then enable monitoring. Start with Applications or Applications + nDPI. Review [gateway resource limits](docs/11-operator.md#what-can-affect-the-gateway) before enabling full capture.

**Optional password.** OPNsense offers **Services → Wirehound → HTTPS · dashboard password**. Standalone installs can use a private verifier file. See [password setup](docs/quickstart.md#optional-dashboard-password). Shared LAN access keeps working as configured until you choose password mode.

**GL.iNet and OpenWrt.** Follow the [Slate 7 guide](packaging/openwrt/glinet/README.md) for the private package and first installation over SSH. Use **Applications → Wirehound** to manage the service and choose **Password · HTTPS**. [Standard OpenWrt](packaging/openwrt/README.md) has optional LuCI controls.

**Slate 7.** Start small. The dashboard includes local alerts and website naming. In **Settings → Plugin manager**, add Applications or Athar offline. Import the matching ARM64 package for sampled nDPI identification or optional Suricata alerts. All four start disabled. Suricata uses the most resources. For a lighter start, [choose 13 checks for unusual DNS, web and encrypted connection messages](packaging/openwrt/README.md#small-passive-ruleset). These checks flag suspicious patterns without blocking connections. They cannot detect every threat.

Under **Applications → Wirehound → Options**, choose a private USB drive for persistent history or set a private alert destination. With RAM storage, restarting the router clears history, plugin installations and their settings. The Wirehound service itself can still start at boot. Notifications require a second opt-in in Wirehound and stop at restart. [Setup, safeguards and limits](packaging/openwrt/glinet/README.md#optional-features-on-slate-7).

## One program. Three profiles.

**Lite** keeps a short history. **Medium** adds optional packet recording and can use TShark to read saved traffic. **Heavy** adds plugin management on supported hardware. Choose with `--profile`.

| Profile | Peak RAM | CPU · one core | Dashboard response time (95% of requests) |
| --- | ---: | ---: | ---: |
| **Lite** | 36.0 MiB | 2.4% | 101 ms |
| **Medium** | 35.9 MiB | 2.3% | 105 ms |
| **Heavy** | 34.0 MiB | 2.4% | 116 ms |

In a one-minute Linux test, each profile counted all 3,000 simulated traffic records from 25 devices. The dashboard refreshed every five seconds. Each database used 1.88 MiB excluding temporary files. These earlier measurements used an Intel Core i7-9750H without packet inspection. Small differences vary between runs.

The current standalone executable is about **25.1 MiB on Linux** and **24.9 MiB on FreeBSD** for 64-bit PCs. The ARM64 OpenWrt build is **24.1 MiB**. These sizes exclude optional plugins. Actual memory and CPU use depend on traffic and enabled features.

<details>
<summary>Storage and recording defaults</summary>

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

</details>

[Getting started](docs/quickstart.md) · [Operator guide](docs/11-operator.md) · [Verification and limitations](CHANGELOG.md)

The included sample devices and addresses are synthetic. Loopback addresses, vendor factory defaults, public service references and test fixtures are retained for correct operation. No production traffic or deployment configuration is included.
