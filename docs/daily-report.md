# Daily report

Open **Daily report** in the dashboard header. Choose **Today** or **Yesterday** and a device. Times use UTC. **Refresh** takes a new snapshot. Live dashboard updates leave the report unchanged.

| Tab | What to look for |
| --- | --- |
| **Devices** | Who used the most internet traffic in both directions? Select an hour or use the arrow keys. Empty hours can mean no traffic or missed readings. |
| **Apps** | Which services account for the traffic? Expand a service to check example domains. Several names can share an address. |
| **Privacy** | Which advertising or analytics providers did each device contact? Check name coverage before comparing totals. |
| **Changes** | How do daily and hourly totals compare? Select a day to see its breakdown and the previous day’s upload and download totals. |
| **VPN** | Which peers exchanged WireGuard traffic? A gap over two minutes starts another period. Activity alone cannot confirm a login or identify a person. |

## Compare traffic

In **Changes**, select one of the last seven days. Teal shows Video, indigo shows Social, and ice shows Other, including unclassified traffic. Categories are estimates. A YouTube connection can count as Video even if you only browsed.

![Lagoon chart with a selected Tuesday bar, hourly traffic, and separate download and upload rows](showcase/guide/lagoon.png)

*By noon, downloads reached 157.5 MB compared with 127.5 MB yesterday. Uploads rose from 42.5 MB to 52.5 MB.*

- **Today** includes the current hour in the headline. The table compares only completed hours on both days. Earlier dates compare whole UTC days.
- **Grey** shows totals. Older days may lack hourly categories. A dash means no comparable reading. The dashed average needs six complete earlier reports.
- **Device comparisons** require matching network, address, and hardware evidence. The separate change cards need a prior day spanning 20 hours with that device active in at least 12 hours.

Older network reports can recover upload and download splits from saved minute records only when all hourly totals and both daily directions agree. This cannot recover individual device splits.

### Check how many bytes have names

**Privacy → Visibility by device** ranks gaps by volume. Choose a device and open **Name sources & gaps** for direct observations, DNS associations, and unnamed traffic by transport.

**Outside WireGuard** excludes identified tunnel traffic, including one-way observations. **VPN** lists only two-way activity. A gateway may forward traffic under its own address. [Check what VPN activity means](ad-privacy.md#who-is-using-the-vpn) before attributing it to someone.

The TCP 443, UDP 443, and upload percentages each use their own totals. They overlap. Older reports may include the VPN peer, and upgrade days may have partial coverage. [See a worked example](ad-privacy.md#why-can-the-percentage-be-low).

### Explore bytes without a hostname

**Privacy → Probable providers** estimates where some unnamed web traffic went. Expand a provider for devices and directions. [Check confidence](ad-privacy.md#what-does-a-probable-provider-mean) before acting. Conflicting evidence can remove a match on refresh.

Only a direct monitor collects these estimates. The Inspector samples complete five-minute windows in the selected period. Narrow filters, shared addresses, and missing records can leave gaps.

### Follow an ad or analytics contact

[See the privacy guide](ad-privacy.md) for examples. In **Apps**, select **View ad and analytics providers** to keep the same device and day. Expand a provider to see hosts, times, and traffic in each direction. **Recurring** means at least six distinct five-minute windows on one device that day.

[Fields seen](ad-privacy.md#what-did-the-device-send) shows eligible readable request types when available to you. Encrypted contents remain unknown.

### Provider history and saved days

- **Privacy → Device activity** compares [7 or 30 days](ad-privacy.md#compare-one-device-over-time), including the selected day. Changed identity, missing names, or incomplete records can leave gaps.
- **Settings → Storage & history → Browse saved days** opens longer summaries. These can include six leading providers per device, times, and directional totals. They omit fields and individual connections. An omitted provider may still have received traffic.
- Country counts sample the latest 1,024 retained alert records with a final observation that UTC day, including reviewed matches. Keep them separate from traffic totals.

## NetFlow receivers

The receiver saves live summaries by flow end time for the arrival day and the previous UTC day. Late records can update yesterday. Other dates stay in normal accounting.

Addresses alone cannot establish hardware, apps, or tracking. Labels and later imports do not rewrite daily observations. Monitor-only endpoint watches, repeated ad alerts, and traffic budgets stay inactive.

## What creates an alert?

**Possible SSH connection** means a device sent at least 4,096 bytes to one public address on TCP port 22 after a comparable day without traffic on that port. Counting starts at midnight UTC or the latest restart, whichever came later. The alert shows only the preceding five minutes. Check scheduled backups and remote access before acting.

Choose **Pin to Investigate**. **Exact** means the observation was retained. **Possible** means the time and endpoints fit. **Unavailable** means no retained match. Check the device at that time, since addresses can change hands. **Open flows** keeps the time and address filters. **Export page** saves metadata that can include private names and addresses.

A new country or regular small messages alone do not trigger this rule. Explicit country watches still apply. **Alerts → View → Category** uses at least three comparable days for earlier sightings at that address.

## Monitor settings

- **Traffic budgets** count both directions in decimal MB, including retained traffic earlier in the day or month. Crossing the limit alerts once per period. Traffic keeps flowing. Recreate budgets after changing group membership or address assignments.
- **Monitor health** shows capture, CPU, memory, and database activity. Storage forecasts need two browser readings at least an hour apart and exclude temporary files.
- **Transfer settings** replaces one section. Export the destination section first. Match dataset and network scope for names, groups, and budgets. Repeated ad preferences transfer. Readable request consent stays local. Keep a separate full backup.
- **Local notifications** on supported routers send counts, severity, and a receipt ID to a private HTTPS webhook or self-hosted ntfy topic. Configure the destination on the router before enabling delivery. Delivery stops at restart. [See alert setup](11-operator.md#send-alerts-to-ntfy-telegram-or-discord).

## Resource limits

Device reports retain today and up to seven earlier days, subject to history settings. Each UTC day fits in 128 KiB compressed. Smaller address totals can cover 31 earlier days. Longer saved summaries contain less detail.

A batch includes up to 4,096 live internet observations. Limits include 64 devices and, per device, 32 entries per main category, 24 address associations, 12 VPN endpoints, 16 provider destinations, and 16 estimates. Detail can disappear before totals.

See the [operator guide](11-operator.md) before increasing retention. Checkpoints normally run every minute and can take up to three minutes on busy monitors. Unexpected shutdowns can lose the last interval. RAM-only history disappears on reboot.
