# Which devices contact ad services?

Open **Daily report → Privacy**, choose a device, and select **Most sent** to see the largest uploads first. Expand a provider for hostnames, times, and bytes in each direction. Check the evidence before changing settings. A service contact alone cannot establish tracking.

## Privacy incidents

Choose the selected UTC day or **7 days**. Each card combines one address and category. Twenty ID5 hostnames can appear together. Check who used that address at the time, especially on a shared gateway.

| Category | What to check |
| --- | --- |
| Advertising | Review sponsored browser placements and site ad settings. Ad infrastructure alone cannot identify an impression or click. |
| Ad identity | [ID5](https://wiki.id5.io/docs/initiate-cookie-sync-to-id5) supports cookie matching. Compare visits with third-party cookies blocked. Hostnames cannot prove that IDs were exchanged. |
| Session replay | [Clarity](https://learn.microsoft.com/en-us/clarity/faq), Hotjar, and FullStory support interaction analysis. Check the website or in-app browser. A script download does not confirm recording. |
| Usage analytics | Check optional analytics and compare another day. |
| Audience measurement | Review consent for audience research and profiling. |
| Ad verification | These endpoints can measure visibility or detect invalid traffic. |
| Consent management | A check may implement a privacy choice. Blocking it can interfere with that choice. |
| App diagnostics | Check application logging, crash reports, and optional diagnostics. [Datadog log intake](https://docs.datadoghq.com/api/latest/logs/send-logs/) differs from browser monitoring. [Firebase installations](https://firebase.google.com/docs/projects/manage-installations) can support configuration and registration. |
| Finance app telemetry | Review optional analytics in the app. Collection endpoints do not establish that trades or balances were sent. |
| Camera cloud storage | Check cloud recording. [Lollipop Private Connection](https://support.lollipop.camera/hc/en-us/articles/26030968610585-What-is-Private-Connection) limits remote viewing and event videos. Storage traffic cannot establish the contents of a clip. |

Incidents use retained hostnames, including DNS associations. They exclude unnamed provider estimates and do not change firewall rules or alerts. The same bytes appear in other reports. Count them once.

The monitor can scan seven UTC dates, 500,000 detail rows, 512 address/category/provider/day combinations, and 32 hosts each. Results may be cached for a minute. An unseen provider simply lacked a prior match at that address in the six-day sample. Expired detail, missing names, or gaps can hide earlier visits.

## Service evidence and privacy alerts

Search **Services contacted** for an exact destination. **Observed host** comes from HTTP or a visible handshake. **Probable host** uses DNS. **Reported host** comes from other records. A hostname can indicate a service’s usual role without identifying the app or action.

These prompts appear when you open the report. They do not send notifications.

| Prompt | Evidence | Next step |
| --- | --- | --- |
| Sensitive fields | A coordinate pair, advertising ID, vendor ID, or Analytics client ID in readable HTTP | Check location and tracking permissions. |
| Recurring on a low-traffic device | Six distinct five-minute provider windows, at most 1 MB of device traffic, and device activity spanning an hour | Check background refresh. The device may have been in use. |
| Recurring across devices | Two or more device identities with six windows each | Look for shared apps or sites. |
| Unusual upload volume | At least triple the median and 100,000 bytes above it, using at least three comparable earlier days with uploads to that provider | Compare app use and analytics settings. |

Recurrence prompts and unusual uploads require a directly observed destination with outbound traffic. The **Recurring** filter simply counts provider windows on one device during the day. Multiple names in one window count once.

## Coverage

**Overview → Ads & analytics** uses the selected period and current local list. Daily reports use names available at the time. List edits, retained detail, and sample limits can produce different results. An empty list cannot rule out tracking.

### Why can the percentage be low?

Coverage measures bytes, so one large unnamed transfer can dominate. Suppose 7.7 MB of 100 MB have names. If a [WireGuard](https://www.wireguard.com/) tunnel accounts for 90 MB, including 0.1 MB with a peer name, then 7.6 of the remaining 10 MB have names. That’s **76% outside the tunnel**.

- **Visibility by device** shows where most unnamed bytes came from.
- **Name sources & gaps** shows how names were obtained. Large volumes on UDP 443 can reflect encrypted web traffic. A port cannot identify a service.
- Compare similar activity with similar coverage. Missed handshakes, encrypted DNS, and hidden names leave gaps. Even 100% coverage applies only to recorded traffic.

### What does a probable provider mean?

**Probable providers** estimates who received some unnamed traffic. Estimates stay separate from hostname totals, alerts, field evidence, and behaviour comparisons.

![Probable providers with moderate and low confidence shown separately](showcase/guide/provider-estimates.png)

A direct monitor looks for HTTP Host, TLS, or [QUIC](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.2) names for the same device, network, hardware address, VLAN, server IP, protocol, and remote port in one fixed five-minute UTC window. It checks TCP ports 80, 443, 8080, and 8443, plus UDP 443, excluding recognised WireGuard traffic.

- **Low** means one minute of directly named activity.
- **Moderate** means at least two distinct minutes. A single connection can span several minutes.

A conflicting provider, unknown name, or ambiguous connection at the address can invalidate the estimate, even from another device. DNS, IP ownership, and manual labels alone never qualify. Only [selected providers](../internal/policy/provider.go) and [built-in services](../internal/policy/ad-services.tsv) qualify.

### Who is using the VPN?

**Daily report → VPN** infers likely client and server roles from [WireGuard handshakes](https://www.wireguard.com/protocol/). Either peer can renew a session. Mixed directions or missed exchanges can leave roles uncertain.

Check the likely server for onward connections. If it rewrites source addresses, its own and forwarded traffic can look alike. You cannot attribute a site to an individual VPN client. Adding tunnel and onward traffic can count the same transfer twice.

### Which names are checked?

Wirehound checks valid hostnames before displaying leading domains. **Leading domains only** means only a ranking was available. The overview can retain 512 matched hostname groups. Detailed history can keep 512 site/service pairs and 512 additional names. Some named traffic may remain unchecked.

Direct observations take priority. A recent DNS answer must match the client’s query. Conflicting names can leave the link unresolved. Wirehound can reuse evidence for the same active connection, but a DNS match stays probable. No extra lookup is needed.

## What did the device send?

In **Most sent**, check the device, hostname, and UTC interval. Byte counts include headers, acknowledgements, and retries. A missing directional split means insufficient evidence. A provider can have several destinations and the same service can be used by several apps.

![A readable Google request with a publisher ID field and a probable AdSense or Google Publisher Tag match](showcase/guide/service-evidence.png)

*Wirehound saw a publisher ID field. The value was discarded, and the request alone cannot confirm that an ad appeared.*

For example, a Unity Ads configuration host suggests a settings request. A readable **Coordinate pair** at `o.isx.unity3d.com` is stronger evidence. Check app location permissions, change one setting, then repeat the same activity. A map point or estimate can resemble a GPS reading.

### Optional checks on a direct monitor

A signed-in administrator can enable **Settings → Privacy & ads → Check readable ad requests**. This is off by default, unavailable on the shared HTTP dashboard, and excluded from settings transfers. Turning it off stops new checks. Existing results expire with the report. Only viewers with inspection access can see field types.

**Fields seen** combines types observed during the day. Several types can come from separate requests. The check discards values, URLs, headers, and bodies. Protect reports and screenshots. Packet recording and external intrusion detection have separate settings.

| Visible type | What matched | What remains unknown |
| --- | --- | --- |
| Coordinate pair | Latitude and longitude in range in the same object or parameter set, excluding a zero pair | Whether they were GPS readings, estimates, placeholders or a map point |
| Advertising ID | A named field such as `idfa` or `gaid` with a nonzero UUID-shaped value | Whether the identifier was valid, reused or linked to a person |
| App bundle | An app bundle field containing a package-shaped value | Which app was actually running |
| Device model | A model-like value in an explicit device model field | Whether it described the sending hardware |
| OS version | A version string in a named OS field | The installed software |
| Screen size | A width and height pair | Whether these were the physical display dimensions |
| Language | A short language or locale code | The user's identity or location |
| Vendor ID | A vendor-scoped identifier field with a nonzero UUID shape | Its value, the owner or any link to an advertising ID |
| IP address | An explicit client or device address field in the request data | Whether the address belonged to this device or network |
| Network operator, Connection type | An operator name or code, or a connection label | The subscriber or actual network used |
| Country code, Time zone | A two-letter country field or time zone pattern | Where the user was |
| Battery status, Screen brightness, Wired headset, Audio volume | A named status, fraction or switch in request data | The actual device state or reason it was requested |
| CPU count, Boot time, Free memory, Total memory, Free storage | A characteristic with the expected numeric form | The device identity, units or whether those details were retained downstream |
| Event timestamp | A named timestamp field with a plausible numeric length | The event itself or its accuracy |
| Domain field | A domain-shaped value inside a supported request | The site a person visited |
| Analytics client ID | A two-part numeric client identifier | An account or a person's identity |
| Measurement ID | A Google Analytics data stream label | A visitor ID |
| Event name | An event parameter with a supported name format | The precise action or its outcome |
| Publisher ID | A publisher code on an AdSense script request | An ad view, click or payment |

Checks require a complete outbound HTTP/1 GET or POST to a built-in listed host in one captured TCP packet. Limits are 4,096 request bytes, 2,048 body bytes, 32 headers, 32 fields, and four JSON object levels. Encoded, split, compressed, incomplete, or ambiguous requests can be missed. Header-only capture usually misses them. Encrypted traffic, DNS, and NetFlow cannot supply these fields.

- **Google Analytics** checks literal `cid`, `tid`, and `en` on `/g/collect` at `www.google-analytics.com` or `region1.google-analytics.com`.
- **AdSense** checks `client=ca-pub-` followed by 16 digits on `pagead2.googlesyndication.com/pagead/js/adsbygoogle.js`. Normal HTTPS hides these parameters.
- **Unity** short keys such as `cip` and `ifv` need corroborating fields at `o.isx.unity3d.com`. A packet address alone cannot qualify.

Each device can retain 16 destination entries per day. Field evidence can displace ordinary entries. Older reports may retain only totals. See [daily retention limits](daily-report.md).

## Compare one device over time

Choose **Device activity → Provider history** and a 7- or 30-day range. It includes the selected day. Comparisons need matching dataset, network, address, and device identity. Missing days never count as zero.

![Seven days of provider history with AppsFlyer first seen in the sample](showcase/guide/provider-history.png)

*Check recent app installs or site visits. Better hostname visibility can also make an existing provider appear new.*

- **Seen before** includes positive matches on partial days. **First seen in this sample** needs three comparable earlier days. A comparable day needs network activity spanning 20 hours and 12 active hours on the device.
- **Additional visible types** compares readable evidence on both sides. A change in visibility can explain a new type.
- **Alerts → Privacy findings** can flag a provider count at least double the usual count and at least three higher. The baseline uses the upper middle count from three to seven comparable days. This prompt adds no badge or notification.

## What counts

The [offline list](../internal/policy/ad-services.tsv) covers 135 domain patterns across 44 providers, including subdomains. Ads covers delivery and auctions. Ad measurement covers attribution. Analytics can include unrelated performance monitoring.

To add up to 256 names, open **Settings → Privacy & ads → Ads & analytics providers → Manage**. Refresh after editing. **Check V2Fly** asks to contact GitHub once. You choose which suggestions to add.

## Choose how much you want to hear about

**Occasional review.** Under **Privacy & ads → Custom privacy rules → Manage**, back up existing rules. Choose **Add 8 privacy checks** or merge [the eight rules](../contracts/ad-privacy.json) in **Advanced · JSON**. Keep IDs unique, increment Revision on edits, and stay within 16 rules on LAN. **Dry run** previews the latest 1,000 events on shared LAN. **Apply locally** saves matches to **Alerts → Privacy findings**.

**Continuous checks.** The [Suricata pack](../contracts/ad-privacy.rules) needs the full engine. The first eight signatures watch visible TLS names, each limited to one alert per source IP per hour. For fewer alerts use only SIDs 9911121–9911124. These check readable HTTP for coordinate or advertising ID patterns. They cannot inspect HTTPS.

Back up active rules first. In **Settings → Updates → Detection data → Suricata packet rules → Edit current rules**, append chosen lines, check for duplicate SIDs, and save. Import replaces the list. Restore the original text to undo. Recheck after feed replacements. Manage external rules and logging on the external engine.

## When repeated contacts matter

**Settings → Privacy & ads → Repeated ad contact** defaults to off. Choose 3, 5, or 8 distinct outgoing minutes in each fixed ten-minute window. Acknowledgements can count. The first threshold crossing creates one inbox alert per device and provider per window. Restart clears counters. The monitor tracks 512 active combinations.

**Watched services → Manage → Watch endpoint** checks an exact observed domain or public IP once per device and target per clock hour. A domain wins if both match. Labels and watches share 128 slots. Save your choices before rebooting a RAM-only router.

## Sources and verification

- Research and identifiers — [Tim Sh’s follow-up](https://timsh.org/everyone-knows-your-location-part-2-try-it-yourself/) · [Sample domain graph](https://github.com/tim-sha256/analyse-ad-traffic/blob/main/sample_ad_domains.html) · [Tim Sh examples](https://timsh.org/tracking-myself-down-through-in-app-ads/) · [Unity’s explanation of possible data collection](https://unity.com/legal/game-player-and-app-user-privacy-faq) · [AppsFlyer’s identifier guide](https://support.appsflyer.com/marketers/docs/about-device-identifiers).
- Service roles — [AdSense code](https://support.google.com/adsense/answer/12003870?hl=en) · [Google Publisher Tag](https://developers.google.com/publisher-tag/guides/general-best-practices) · [Google Tag Manager](https://developers.google.com/tag-platform/security/guides/csp) · [Google tag](https://developers.google.com/tag-platform/gtagjs) · [Google Ads](https://developers.google.com/app-conversion-tracking/api/request-response-specs) · [AdMob](https://support.google.com/admob/answer/7671795?hl=en) · [TikTok Ads](https://ads.tiktok.com/resources/help/article/tiktok-rudderstack-eapi-implementation-guide?lang=en) · [AppsFlyer links](https://support.appsflyer.com/partners/docs/attribution-link-specification-for-ad-networks) · [Adjust links](https://help.adjust.com/en/article/advertiser-creates-an-adjust-link) · [Adjust events](https://dev.adjust.com/en/api/s2s-api/events/) · [Amplitude events](https://amplitude.com/docs/apis/analytics/http-v2) · [Google Analytics measurement](https://developers.google.com/analytics/devguides/collection/protocol/ga4/sending-events) · [Google Ad Manager](https://support.google.com/admanager/answer/16909369?hl=en) · [AppLovin MAX](https://support.applovin.com/en/max/demand-partners/auction-dynamics).
- Catalogue checks — [Gravy app sheet](https://docs.google.com/spreadsheets/d/1Ukgd0gIWd9gpV6bOx2pcSHsVO6yIUqbjnlM4ewjO6Cs/edit?gid=1257088277) · [community worksheet](https://docs.google.com/spreadsheets/d/1fJbNT-kmfuWUlIpYr9sduvjZS1ggrmhydCzoDlqaMaA/) · [AppsFlyer](https://support.appsflyer.com/hc/en-us/articles/210084473-Measure-view-through-engagements) · [Adjust](https://help.adjust.com/en/article/advertiser-creates-an-adjust-link) · [V2Fly’s tagged data](https://github.com/v2fly/domain-list-community/tree/091604b5a3d20aa5793bbb8fc92033f9c9f59208/data) · [notices](../THIRD_PARTY_NOTICES.txt) · [StevenBlack hosts snapshot](https://github.com/StevenBlack/hosts) · [Pi-hole’s installer](https://github.com/pi-hole/pi-hole/blob/master/automated%20install/basic-install.sh). App lists and mixed blocklists alone cannot establish which app contacted an advertising service.

For offline validation, run the Go tests and pass a Suricata 8 command with the Wirehound EVE stdout configuration to `python3 tools/check_ad_privacy.py`. The development script uses Scapy to build a temporary synthetic capture. It never transmits test traffic.
