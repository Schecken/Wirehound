# Which devices contact ad services?

Start in **Overview → Ads & analytics** under Internet trend. The network panel uses the selected period. Detailed summaries check up to 512 site and service combinations. When only the leading domains are available, the panel marks the sample as partial. Matching traffic is already included in Usage.

**Settings → Privacy rules → Browse & edit list** shows the built-in list and lets you add up to 256 domain names. Each includes subdomains. Choose **Watch** to draft a finding rule or **Add 8 privacy checks** for a starting set. Review with **Dry run** before applying. A statistic alone does not create an alert.

**Check V2Fly** asks permission to contact GitHub once. It suggests literal domains marked for ads in individual service lists. You decide which ones to add. Local entries stay in the Wirehound data folder and follow its retention across restarts. Refresh the report after editing.

Select a device in **Overview**. Choose **1h**, **24h**, **7d** or **30d**. Expand **Ads & analytics** to see matching names and how much data moved in each direction. The eight largest destinations appear first. The panel appears only when detailed history contains a match.

A big download might be a video ad. A small upload might be a routine check. Neither size tells you what personal information was shared. Try closing the app, comparing a quiet period and repeating the same activity with one app open. Background apps can still account for some contacts.

## What counts

The [offline list](../internal/policy/ad-services.tsv) groups 134 domain patterns under 44 service names. Each row gives a name, a type and a provider. Matching includes subdomains at label boundaries. For example, a Unity Ads host can match while an unrelated game using Unity does not.

| Type | What the service typically does |
| --- | --- |
| Ads | Requests, delivers or auctions advertising |
| Ad measurement | Links ad views or clicks to activity such as an install |
| Analytics | Measures feature use or performance. This can be unrelated to advertising |

The count is for distinct observed hostnames. A single service can use several names. The same hostname under multiple app labels counts once. The bytes are part of the existing device total. No extra data is collected or stored. The first 512 retained name and service pairs are considered before the normal top-ten cutoff. Missing names, encrypted lookups, relays, incomplete captures and expired detail can hide contacts. An absent panel gives no assurance that a device is tracker-free.

## Choose how much you want to hear about

**Occasional check.** Open **Settings → Privacy rules → Advanced · JSON**. Save a copy of your current text first. Paste [the eight-rule check](../contracts/ad-privacy.json) and select **Dry run**. On a shared LAN dashboard this checks the latest 1,000 events. **Apply locally** saves matches under **Alerts → Privacy findings**. Repeat runs recognise previous results. Matching events for the same device, scope, rule and peer group together for an hour. This is an on-demand check. To keep other rules in the editor, merge the entries inside the Rules arrays, keeping IDs unique and within the 16-rule LAN limit. Increment Revision when changing a saved definition.

**Continuous alerts.** The [optional Suricata signatures](../contracts/ad-privacy.rules) require a full Suricata engine. The first eight watch exact visible TLS names for Unity, AppLovin, Chartboost, Adjust, AppsFlyer and Google. A client can request a name without completing a connection. Each signature alerts at most once per source IP per hour.

**Quieter option.** Use only the last four signatures, SIDs 9911121–9911124. They watch plain HTTP requests to those same eight hosts for latitude and longitude together or a nonzero advertising identifier in UUID format. They check common query parameters and JSON fields, including quoted coordinates. These are field patterns. Values can be placeholders, estimates or map points. They cannot prove GPS access, identify the app or establish a sale of personal data. They cannot inspect encrypted bodies, including the HTTPS example from the research. No certificate installation or decryption is needed.

**Keep your current protections.** Back up the active rules first. For Wirehound’s own Suricata, use **Settings → Suricata packet rules → Edit current rules**. Append the desired lines, check for duplicate SIDs and save the combined set. Importing a file replaces the active list. Restore the original text to undo. Check again after feed replacements. If an external IDS sends Wirehound alerts, manage signatures on that IDS. The built-in lightweight matcher cannot run this pack. A separate IDS may log request details under its own logging settings.

## Sources and verification

- [Tim Sh’s investigation](https://timsh.org/tracking-myself-down-through-in-app-ads/) and [follow-up](https://timsh.org/everyone-knows-your-location-part-2-try-it-yourself/) motivated the distinction between a visible ad destination and readable fields. The [sample domain graph](https://github.com/tim-sha256/analyse-ad-traffic/blob/main/sample_ad_domains.html) helped identify endpoints.
- The [Gravy app sheet](https://docs.google.com/spreadsheets/d/1Ukgd0gIWd9gpV6bOx2pcSHsVO6yIUqbjnlM4ewjO6Cs/edit?gid=1257088277) and [community worksheet](https://docs.google.com/spreadsheets/d/1fJbNT-kmfuWUlIpYr9sduvjZS1ggrmhydCzoDlqaMaA/) contain app or package information. Wirehound never assigns a connection to an app based on membership of either sheet.
- Service roles were checked against [AppsFlyer](https://support.appsflyer.com/hc/en-us/articles/210084473-Measure-view-through-engagements), [Adjust](https://help.adjust.com/en/article/advertiser-creates-an-adjust-link) and [V2Fly’s tagged data](https://github.com/v2fly/domain-list-community/tree/091604b5a3d20aa5793bbb8fc92033f9c9f59208/data). See [notices](../THIRD_PARTY_NOTICES.txt).
- 128 of 134 entries matched literal names in the [StevenBlack hosts snapshot](https://github.com/StevenBlack/hosts) checked during development. [Pi-hole’s installer](https://github.com/pi-hole/pi-hole/blob/master/automated%20install/basic-install.sh) offers this list. A mixed blocklist includes many other purposes, so it is unsuitable as a blanket advertising label. The catalogue ships locally and is independent of Pi-hole and online updates.

For offline validation, run the Go tests and pass a Suricata 8 command with the Wirehound EVE stdout configuration to `python3 tools/check_ad_privacy.py`. The development script uses Scapy to build a temporary synthetic capture. It never transmits test traffic.

## When repeated contacts matter

**Settings → Privacy rules → Repeated ad or analytics traffic** is off by default. Choose 3, 5 or 8 minutes. Within each fixed ten-minute period Wirehound counts distinct minutes when one device sent traffic to a listed provider. A busy page load in a single minute contributes one minute. An outgoing acknowledgement can count. This detects repeated contact and cannot verify tracking or the content of a request.

The first threshold crossing creates an inbox alert for that device and provider. Counters stay in memory, reset on restart and are limited to 512 active combinations. Full counters may miss new combinations. The overview shows observed downloads and uploads to matching names even when alerts are off. Partial samples may miss contacts.

**Watch endpoint** uses the exact observed domain or IP, once per device and target per clock hour. When both match on one transfer, the domain takes priority. Manual display labels do not affect matches, evidence or country exceptions. The label and watch list holds 128 entries combined. Keep a copy of choices on routers with temporary storage.
