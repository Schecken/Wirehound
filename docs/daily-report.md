# Daily report

**Overview → Daily report** opens a snapshot. Switch between today and yesterday, then pick a device or return to all devices. Refresh reads a new snapshot. Ordinary dashboard updates leave the report alone.

- **Devices** ranks monitored Internet traffic by download plus upload. The chart highlights the busiest hour since midnight UTC. Tap a bar or use the left and right arrows to check a different hour. The percentage beside the total shows how much traffic was linked to apps. An empty hour means there were no recorded transfers. Capture gaps and acceleration can hide traffic.
- **Apps** groups recognised services and shows examples of their domains. Select a device to see names recorded at an address. Observed names come from visible connection details. Probable names come from DNS. Several names can share one address. These associations never mute an alert or relabel an unrelated connection.
- **Privacy** shows bytes exchanged with listed services, including downloads. Choose all devices and Today for a seven-day view. Select a day for its recorded amount. A dash means there is no saved report for that day. Domain matches cannot establish what a device shared.
- **Changes** uses the same address, network and observed hardware on both days. It requires a prior day spanning at least 20 hours, with the device active in at least 12 separate hours. Incomplete comparisons show Learning. Today's cumulative volume can be lower simply because today is still in progress.
- **VPN** shows observed two-way WireGuard activity. A pause of over two minutes separates activity windows. Roaming can create multiple entries. This view cannot prove an authenticated login or identify a person.

## What creates an alert?

After the comparison checks pass, an upload can trigger a finding for a previously unseen TCP port 22 with at least 4,096 bytes of traffic, or a new country with at least 1 MB exchanged. Both compare with yesterday. Small uploads to one peer under 2,048 bytes at a regular interval of 30 seconds to 10 minutes can also qualify after 30 intervals. Keepalives are a common explanation. Each rule records at most one finding per device per UTC day. These are prompts to investigate.

Open the alert and choose **Pin to Investigate**. Exact means the saved observation was retained. Possible means the time and endpoint clues fit. Unavailable means there is no retained match. Check the recorded name when available. Current address labels can belong to later occupants. Nearby activity shows one page and up to eight nearby alerts on either side, sorted in time order. Alerts are sampled from the nearest 128 records in each direction. A previous-day comparison requires an exact retained identity, matching hardware and enough recorded hours. Use a preset or enter 1–30 minutes on each side. **Open flows** keeps the scoped address and time range. **Export page** downloads visible metadata as JSON. The browser keeps the pinned event ID, dataset and time for this tab. Reloading Investigate requests the original event and checks its timestamp. Unpin clears that reference. Keep exports private, since they include addresses and may include website names. No packet payloads are reconstructed.

## Monitor settings

**Traffic budgets** count both directions in decimal MB. Membership is a snapshot of the selected addresses, so review limits after regrouping devices or changing leases. Change a budget by removing and adding it. A threshold crossing creates a single inbox entry per day or calendar month. Budget readings only cover stored observations, including earlier traffic recorded in that period before you added the budget.

**Monitor health** shows capture status, process CPU between readings, Go heap, database pages and protocol cache size. The storage estimate uses two browser samples at least an hour apart and excludes temporary files. Cleanup, rotation and changes in traffic can change it.

**Transfer settings** exports one section at a time. Save the target section first as a rollback copy. Choose the same section on the destination and review the replacement before applying. Address keys include the dataset and network scope. Use matching configurations for names, groups and budgets. The endpoint file also carries repeated ad contact preferences. The full installation backup remains separate.

**Local notifications** are optional. On supported routers, configure a private HTTPS destination first. Choose a webhook or a self-hosted ntfy topic, then enable delivery. Turning it off lets you change formats. The destination stays outside the dashboard. The router sends a short count and severity summary with a receipt identifier. Delivery stops at restart. The standalone policy adapter also accepts the ntfy channel alongside webhook and Matrix. Public ntfy.sh is outside this local delivery model.

## Resource limits

Only committed live Internet transfers feed the counters. Each batch contributes up to 4,096 observations. A report tracks 64 device identities, 32 entries per main category, 24 address associations and 12 VPN endpoints per device. A summary can omit detail at those limits. Saved device reports use up to 128 KiB compressed per UTC day and retain at most the current day plus seven earlier days. Smaller address totals keep at most 31 earlier days, subject to history settings. A normal checkpoint runs once a minute. Busy monitors can defer it to three minutes, and an unexpected shutdown can lose the latest interval. RAM-only installations lose this history at reboot.

The monitor validates incremental protocol totals against both directions of the existing ledger. It uses retained traffic when the counts disagree. Large or slow commits defer background history work. The report does not initiate DNS requests, install plugins, change forwarding or upload data.
