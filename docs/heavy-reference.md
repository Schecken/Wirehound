# Heavy technical reference

[Back to the short operator guide](11-operator.md)

- **Set up** · [Service and recovery](#setup-and-recovery) · [Dashboard settings](#dashboard-settings) · [Plugins](#offline-plugin-manager) · [Offline imports](#publisher-trust-and-offline-imports)
- **Protect history** · [Space and backups](#capacity-and-confirmed-recovery-copies) · [Test a compressed backup](#test-a-restore-from-a-compressed-cold-backup) · [Encryption](#optional-encrypted-storage)
- **Troubleshoot** · [Gateway load](#what-can-affect-the-gateway) · [Visibility](#visibility-and-identification) · [Inspector](#inspector-history) · [Alerts](#alert-management) · [Endpoint actions](#endpoint-actions)

## What runs

Wirehound collects traffic, stores metadata in SQLite, and serves the dashboard locally. Enabling [packet inspection](10-packet-rules.md) can start a private Suricata process. Capture on the LAN side. Same-switch traffic can bypass the monitor. A mapped IP gives a network location only.

Use synthetic traffic and a disposable VM for guest tests. Verify the build on your target before relying on it.

## Setup and recovery

![Example OPNsense configuration with HTTPS, a dashboard password, and sampled inspection](showcase/guide/setup-opnsense.png)

This example assumes a prepared GELI volume. Choose the history location for your system. Leave the local alert receiver off unless you have configured a sender.

1. Use a separately trusted copy of Wirehound to verify the detached package signature. Compare the public key fingerprint with one obtained independently. A public key bundled with an untrusted download provides no assurance by itself. The local signature covers the file, and does not enroll a FreeBSD package repository.
2. Install the verified package in the lab. Use [Services → Wirehound](../packaging/opnsense/README.md) for the monitored LAN, loopback port, inspection and startup. For manual setup run `wirehound setup /usr/local/etc/wirehound.lan` as the local administrator. Enter the LAN interface, the network prefix and confirm. Setup refuses to overwrite any file. It does not enable monitoring or change networking. The packaged profile listens on loopback, with recording and notification delivery disabled.
3. Start the service through OPNsense or `/usr/local/etc/rc.d/wirehound start`. Forward the selected port (default 8787) over a trusted local SSH connection, then open the loopback URL and enter the one-time code from the root-only /var/run/wirehound/access.txt. Keep the HTTP listener local. For LAN clients use the [separate HTTPS listener](../packaging/opnsense/README.md#optional-lan-https). After verifying operation, creating /usr/local/etc/wirehound.enabled opts into start at boot. Remove that marker to disable boot startup. A manual stop alone does not disable startup.
4. Use Settings to inspect source statistics, capture drops, stream limits and retention. The direct monitor compacts old detail in bounded transactions. At 80% occupied SQLite pages it aims for the last 15 minutes of detail. At 90% it aims for the last minute, expires older history in steps and shortens alert retention. SQLite can reuse free pages without shrinking the file. The metadata guard can still stop collection. The Go memory limit is soft. Measure resident memory, disk writes and packet loss under the intended workload.
5. Before changing packages stop the service, preserve the original directory, LAN file and enable marker, and back up as the service account using the appliance profile. Use `wirehound backup --config /usr/local/etc/wirehound-heavy.toml --data-dir /var/db/wirehound NEW_BACKUP`. Verify a restore to an unused directory with `wirehound restore --config /usr/local/etc/wirehound-heavy.toml --data-dir NEW_DIRECTORY NEW_BACKUP`. Preserve ownership and private permissions. Backups include saved rules, DROP data, publisher trust settings and signed directory state when present. Private signing keys and recording files stay outside the backup. Treat backups as sensitive and verify their origin independently. Delivery stays paused on restore.
6. After upgrade, check the version, service account, loopback listener, known byte totals, alerts and restart. If a check fails, stop the new service, restore the previous verified package with its preserved data and original configuration and repeat the checks. Removal retains data and the service account.

## Dashboard settings

Choose **Settings** to open a window over the current view. On a phone, choose a category from the list and use **‹ Settings** to return. **Esc** closes the frontmost editor first. Close the window with **×** or use the browser’s Back button. The previous dashboard view and its filters stay in place. A link such as `#alert-options`, `#rules` or `#history-settings` opens the matching category directly.

Switching categories keeps unsaved form inputs on this page. Closing the window does not submit a form. A reload, a time zone change or a plugin change can reload the page and discard drafts. Use the control’s save or apply action first. **General** stores the appearance of the settings window, the display time zone and analytics panel choices in this browser.

| Category | Where to look |
| --- | --- |
| Monitoring | Capture readings, VPN client ranges and Wirehound Learn |
| Alerts | Device activity, country watches, exceptions and alert sources |
| Privacy & ads | Readable requests, repeated contact, providers, watches and privacy rules |
| Storage & history | Daily summaries, space use, saved days, health, budgets and settings transfers |
| Plugins | Plugin guide, installations and application rules |
| Notifications | Delivery history and supported local notification options |
| Updates | Opt-in schedules, offline imports and detection data |
| Advanced | Intrusion detection setup and host capabilities |
| About | Profile, version and data source |

The controls depend on the profile, available data and session permissions. Shared LAN users cannot read or change the private readable-request switch. On eligible monitors the signed-in administrator can change it. **Run check** previews the current privacy rules, including edits in **Custom privacy rules → Manage**. Review the result before using **Apply locally**. The preview does not save findings.

### Capacity and confirmed recovery copies

![Sample Storage and backups panel showing disk free, space to keep available, and the last inventory date](showcase/guide/heavy-storage.png)

In this example, **3.9 GB** is free but only **1.2 GB** is above the reserve. A 1.5 GB backup would already exceed that allowance, even before a test restore.

Search **Settings** for **backups** and choose **Refresh storage**. The monitor reports free space on the history volume. **Keep available** covers the live metadata budget, another 512 MiB and 132 KiB for each daily slot still to fill. A cold backup and separate restore need extra working space. Estimate from recent full snapshots, allow for growth, package staging and preserved settings, and measure again before installation and confirmation. If there is too little space, keep the current package and all recovery data.

The backup count is a dated maintenance inventory. It includes the database bytes of the supplied snapshots only. It does not certify recovery, include live history, configuration or report files, or survive loss of the disk. If the runtime inventory is missing, such as after a reboot, it stays unavailable until the operator publishes it again.

For confirmed **private Wirehound upgrades on OPNsense** the repository includes [compact-backup.sh](../packaging/opnsense/compact-backup.sh). This is an operator tool outside the installed package. Run a trusted copy as root on the appliance with PHP CLI and zstd. Use the private upgrade stage directories that hold `state` and `recovery.path`. Take the older database SHA-256 and byte count from trusted recovery records. Preserve a newer verified uncompressed backup. Run one command at a time and stop on an error.

```sh
sh compact-backup.sh dry-run "$older" "$newer" "$sha256" "$bytes"
sh compact-backup.sh prepare "$older" "$newer" "$sha256" "$bytes"
sh compact-backup.sh finish "$older" "$newer" "$sha256" "$bytes"
sh compact-backup.sh verify "$older" "$newer" "$sha256" "$bytes"
```

**Prepare** compares the complete decompressed stream with the original. It retains both files. If interrupted, retry with identical inputs while the original exists. **Finish** rechecks the newer backup, the original and the compressed copy before releasing only the redundant older database file. **Verify** decodes to a checksum without making another full copy. Preserve all manifests, companion files, settings, reports and recovery notes. Keep the trusted pins separately.

Use `sh compact-backup.sh inventory "$older" "$newer"` to inspect metadata. List **all** the stages intended for the count. Replace `inventory` with `publish` to atomically write the aggregate under the root-owned runtime directory. The web service has no backup mutation operation. Compressed savings remain unknown where older notes omitted the exact original size.

To rehearse recovery, follow the snapshot's `RESTORE.txt`. Check the compressed checksum, copy `saved/` into a fresh private location, decompress into that copy and check the original size and digest against the trusted record and manifest. Set service ownership, directory mode 0700 and file mode 0600. Use step 5 above to restore to **another unused directory**. Compare the restored database byte for byte. Keep the live directory intact. Restoring the separate settings and daily files is a distinct recovery decision. Local copies cannot recover a failed disk.

#### Test a restore from a compressed cold backup

Use this option only for a **new cold snapshot** staged as a single `wirehound.db.gz` with its original `manifest.json`, settings and companion files. The older zstd archives above use their own recovery instructions. Keep the live database, its journal and existing recovery points intact.

1. Record the original byte count and SHA-256 in a trusted location. Compare the digest with the manifest. Keep the source until the entire gzip stream has been decoded and compared byte for byte, and the archive, recovery instructions and parent directories have been synced to disk. Stop if any check fails.
2. Use a private input directory (0700). The gzip file must be a regular file with one link, owned by the restoring account, mode 0600, no larger than the original. Both restore modes reject a directory holding both formats. If interrupted with two copies, keep both and stage the selected format separately.
3. As the service account, supply the exact **uncompressed** byte count from step 1. Allow space for the entire restored database in a fresh directory and retain the filesystem reserve.

```sh
wirehound restore --config /usr/local/etc/wirehound-heavy.toml \
  --gzip-database-bytes "$original_bytes" --data-dir "$unused_directory" "$saved"
```

Restore checks the profile limit, exact length, gzip trailer, absence of extra members, manifest hashes, saved settings, storage policy and SQLite integrity. Compare the result against the trusted digest and the entire decompressed stream. Verify that delivery is paused. Keep a verified raw recovery, its manifest and separate settings and daily files. The usual raw restore command in step 5 still works for that recovery.

## Optional encrypted storage

**Off by default.** Use this option if losing the disk would expose sensitive traffic history. Wirehound requires a directly mounted encrypted volume and checks the underlying device before opening the data directory. The operating system owns the encryption and unlock key. Wirehound never formats a drive, requests an encryption passphrase or moves an existing database.

### Performance before you enable it

These are paired medians from the Proxmox storage tests. The write percentile covers one batch of traffic and alerts.

| Guest and volume | Workload time | Guest CPU time | 95th percentile write time |
| --- | ---: | ---: | ---: |
| Linux, LUKS2 with AES acceleration | +6% | +12% | +5% |
| Linux, LUKS2 with software AES | +29% | +75% | +38% |
| OPNsense, GELI with acceleration | +6% | +5% | +11% |

An accelerated appliance with room to spare is a good candidate. On a busy router without acceleration, check capture drops, skipped inspections and dashboard latency under peak load before relying on this setting. The VM measurements do not predict a particular router's forwarding speed.

### Enable and verify

1. Prepare a dedicated volume with your operating system, test the recovery key and store it separately from the device. Arrange for unlock and mount before Wirehound starts. Keep a verified backup before switching. Stop monitoring before removing a volume.
2. On [OpenWrt](../packaging/openwrt/README.md#encrypted-history), select **Encrypted LUKS** in **History location**. On [OPNsense](../packaging/opnsense/README.md#encrypted-history), choose **Encrypted GELI volume**. Each location has its own history and plugins. The previous files remain accessible at the old location with their original protection.
3. For a standalone installation, set the following in the TOML supplied to every command, or pass `--require-encrypted-storage`. Use the same option for backups. The example assumes a writable private subdirectory on a mounted encrypted filesystem.

```toml
[storage]
require_encryption = true
```

```sh
wirehound doctor --config ./wirehound.toml --data-dir /mnt/history/wirehound
wirehound serve --config ./wirehound.toml --data-dir /mnt/history/wirehound
```

4. Check **Settings → Storage & history** for the startup verification. If a protected start fails, unlock the drive, check the mount and permissions, then restart. Unverified, locked and unsupported devices block startup. A failed settings change can restore the previous service configuration. Check which location is active before resuming collection.
5. Create backups on a verified encrypted destination. A backup made in required mode carries that requirement into restore, including when the restore command omits the flag. To move history, stop all writers, back up to a new directory on an encrypted volume, restore to a fresh directory on encrypted storage and verify the totals before retiring the original. Keep the original and separately saved plugin files until verification succeeds. Switching back selects the history already present there.

The protection covers data stored on the mounted filesystem, including the SQLite database, journal, daily reports and local recordings there. Exports copied elsewhere, browser downloads, operating system logs, swap and the live dashboard need their own protection. Keep access controls and HTTPS enabled. A mounted volume is accessible to the running system. Losing the only unlock key can make the history unrecoverable.

## Offline plugin manager

Choose **Services → Wirehound → Wirehound plugin access** on OPNsense. **Off** suspends plugins and preserves choices. **Applications only** keeps the normal 96-byte prefix with up to 2 KiB for selected naming messages and candidate QUIC handshakes. It excludes Athar and Suricata even if previously enabled. **All plugins** permits up to 16 KiB per frame and restores enabled plugins. Applying changes restarts monitoring. Plain HTTP permits shared diagram edits. Administrative actions remain disabled. Use an authenticated administrator session to manage plugins.

For the standalone FreeBSD amd64 Heavy monitor, add `--apps-only --plugin-dir /absolute/path/to/catalog` for lightweight operation. Only `apps.whp` is needed in that catalog. Omit both flags to suspend plugins. Using just `--plugin-dir` allows all plugins.

Open **Settings → Plugins → Plugin manager** and choose **Install** from the local catalog or **Choose .whp** for an offline file up to 20 MiB. Only the exact archives pinned in this build are accepted. Confirm **Enable** separately. Suricata runs a private passive process. Athar uses ten in-process starter rules and signed directory fingerprints on visible HTTP responses. It does not probe devices or decrypt TLS. All plugins operate offline.

**Applications + nDPI** on FreeBSD amd64 permits the application catalog and the sampled reader without enabling Athar or Suricata. Open Settings → Plugins → Plugin manager → nDPI for cumulative counters since worker startup. One reader drains up to 384 samples every five seconds, each capped at 2 KiB. The queue holds at most 768 KiB of packet data, separate from the current batch, process memory and metadata. No packet archive is created.

The sampler ignores already named traffic except for TCP lifetime handling. It checks cached labels before filtering empty TCP packets. In a five-second window, a connection can supply six samples. At half occupancy the limit drops to three. At three quarters only the first sample from each flow can enter. The six-sample ceiling, cache hits and ineligible packets are outside the pressure counts.

- **Skipped** adds three limits. Queue means the batch was full, flow limit means all 384 tracking slots were occupied, and pending limit means 1,536 flows were awaiting classification or expiry.
- **Repeats limited** counts additional samples deferred by the occupancy thresholds. **Empty TCP packets filtered** counts header-only TCP packets filtered before admission.
- **Classifications** counts reader results, which may arrive too late for short connections. Check capture counters separately. Compare similar traffic windows and use identified bytes to measure actual coverage.

**Applications** matches the longest whole domain suffix in its offline list against visible DNS associations, HTTP Host, TLS server names and supported QUIC v1 and v2 client Initial packets on UDP port 443. Labels flow into the existing device breakdown and traffic filters. A category describes the service, not the file type or activity. Signed directory service labels take precedence. Disabling the plugin drops its QUIC cache. Existing history is unchanged.

QUIC matching uses up to 128 candidate observations per second and 2,048 client and peer bindings with a two-minute idle expiry. Wirehound can join contiguous captured TLS and QUIC prefixes starting at offset zero, up to 4 KiB each for 128 connections over three seconds. Truncated captures, missing or reordered fragments, encrypted names, tunnels and DNS exchanged elsewhere can leave traffic unidentified. The [optional Pi-hole helper](../packaging/pihole/README.md) can supply encrypted LAN answers where DNS traffic bypasses the collector. No cloud service or resolver connection is required.

**Application Intelligence** is available in Settings when Applications is enabled. It lists the active domain digest, provider count, size and last receipt from the optional DNS companion. Test a domain without making a DNS request. Save up to 256 local suffix rules with an optional icon. The most specific local rule wins within Applications. A change applies to new observations. History retains six actions and Roll back swaps the current and previous versions. Export JSON includes private local rules. Keep it secure.

The embedded community snapshot provides 1,395 labels and 22,075 literal suffixes. A service can describe a company with multiple products. Each label gets a local pixel mark, category symbol or monogram. The 606-network provider subset gives context for some unresolved IPs. Direct hostname, DNS association, provider ownership and possible activity have different meanings. No label establishes what someone watched or which URL they visited. Coverage counts named service bytes once across the selected Internet traffic. The top ten gaps use a bounded set of 2,048 destinations. A partial ranking is marked and does not shrink the denominator.

The optional GitHub button asks before fetching the V2Fly archive over HTTPS. The request reveals the public IP to GitHub and sends no observed names or flows. The separate weekly schedule starts off. Community labels are validated data from an unsigned upstream list. Provider ranges and icons update with the binary. For offline installations use a trusted JSON export. Build inputs and license information are recorded in THIRD_PARTY_NOTICES.txt.


Disable before removal. Removal deletes the installed copy and retains history, custom rules and the local catalog. Removing a rules list pauses inspection separately. A failed startup leaves collection available. Check status and skipped frames before relying on alerts. After restoring a Wirehound backup, reinstall and enable the plugins you need. Backups omit executable files and activation markers.

## Publisher trust and offline imports

Generate an offline signing key in a **new** private directory on a trusted workstation. Keep private keys off the appliance. Use different keys for release artifacts and intelligence. The included data is fictitious.

```sh
wirehound keygen local-publisher
wirehound sign-directory local-publisher/private contracts/directory-example.json directory.signed.json
wirehound sign local-publisher/private directory.signed.json directory.sig
wirehound verify local-publisher/public directory.signed.json directory.sig
```

Transfer only the trusted updates.json to the monitor data directory with owner wirehound and mode 0600. Restart and choose **Settings → Updates → Detection data → Import signed file**. Select the signed JSON envelope. The directory contains inert data, no scripts or queries. The envelope carries base64 Payload and Signature, with Ed25519 over the exact payload bytes. Maximum envelope size is 4 MiB. Increase Version for each update and set Published to a UTC timestamp. The catalog accepts up to 32,768 entries including up to 128 title strings. It warns after 30 days, records 12 changes and keeps one prior snapshot for local rollback. Rollback does not lower the highest accepted version. New observations use the current directory. Previous records retain the evidence known at the time.

The trust file normally contains only PublicKey, a 64-character hex value. An optional URL field enables the internet review button for that exact HTTPS file. Credentials, query strings, fragments and redirects are rejected. Confirm each request separately. DNS may disclose the hostname and the publisher will see the source IP. Wirehound sends no observed traffic. Closing the dialog cancels access. No timers check the publisher. The separate Spamhaus IPv4 importer has its own consent flow. It does not supply a signature or a full IPv6 feed. Use signed Networks entries for IPv6 reputation. Verify the provenance and redistribution terms of any operator-supplied material.

## Reading evidence

DHCP names are self-reported and keyed by MAC and VLAN for an hour. Configured device names take precedence. Vendor labels require a matching globally administered prefix. DNS requires a matching recent question, client, resolver, port, VLAN and transaction. Direct A and AAAA answers expire at their TTL or one hour, whichever comes first. Conflicting names stay unresolved. DNS encryption, aliases and missing replies can leave gaps. A title label uses a lowercase substring in an observed plaintext HTTP response from a local service. For additional passive labels, use the signed Athar subset below. Wirehound does not actively query hosts or decrypt traffic.

Choose a connection endpoint to inspect transfers, a country pin to filter geography or an alert source to review related traffic. Map anchors cover a subset of countries. All supplied locations remain in the ranked list. Rates use settled Internet bytes by end time in five-second bins. Missing observations appear as gaps. Trend can show the last day, play active hourly totals and open an hour with all current filters. Widget choices persist in the browser without recording addresses.

## Passive Athar rules

The publisher can append up to 32 passive HTTP rules to a directory before signing. Increment Version before updating existing installations. Use the trusted workstation, preserve author attribution, and check redistribution rights. The example uses synthetic data.

```sh
wirehound sign-directory local-publisher/private contracts/directory-example.json display.signed.json contracts/passive-example.yaml
```

Each file holds one [Athar YAML document](https://github.com/Athar-HQ/Athar/blob/main/spec/athar-spec.md) up to 16 KiB. The JSON directory stores the raw text in an Athar array. The verifier checks UUID, author, confidence, active status, protocol and selection logic. It runs any supplied response fixtures before installation. Unsupported conditions, probes, extraction, aliases, duplicate IDs or failed examples reject the entire update. No command, request or external process is invoked by a rule.

For plaintext HTTP/1 responses observed from a local device, the evaluator supports status, individual headers, raw headers, title, UTF-8 body and body SHA-256. It supports literal, wildcard, case-sensitive, positional, list, numeric, existence and Go regex tests. Named selections can combine with and, or, not, parentheses, 1 of and all of. Matches record product or family, author, confidence and rule ID. Ambiguous matches are withheld. Body conditions require a complete uncompressed body in a captured response, framed by Content-Length or up to 128 simple HTTP chunks with a final terminator. Ambiguous lengths, chunk extensions and trailers suppress body matches. Multi-packet responses, other transfer codings, TLS, favicon retrieval and other protocols remain outside this subset. Evidence is opportunistic. Do not infer the absence of a service from missing evidence.

## Network history

Use **Usage → Compare previous period** for adjacent windows of up to seven days. Wirehound excludes the live minute and shows a difference only if both windows have full observation coverage. Silence, expiry, and capture gaps can look alike. A recorded minute cannot prove every packet arrived.

Hidden tabs stop polling. Idle or slow sessions refresh less often. Historical Usage and Flows stay fixed until refreshed.

### Device activity

Check **Settings → Alerts → Device activity** for readiness. Direct monitoring rebuilds its rolling 24-hour baseline after restart. Each check waits two minutes after a five-minute block closes. It needs all five observed minutes, 80% coverage of the previous day, and 12 active blocks for the device.

| Reason | Upload test against the device’s average active block |
| --- | --- |
| Spike | At least 50 MB and 5× the average |
| After six quiet hours | Continuous network observations, at least 50 MB, 3× the average, and more sent than received |
| New destination or app | Same 50 MB, 3×, and outbound majority test. The domain, fallback IP, or identified app was absent in the last 24 hours. |

Older alerts may describe a previous 10 MB combined threshold. Only the latest block creates alerts. Limits are one per type per device per UTC day and 16 per block across the network. Investigate can show a representative peer. Check address reassignment, changing app labels, and missed samples before drawing conclusions.

The in-memory limits are 128 devices, 4,096 destination keys, 1,024 app keys and 1,024 combined entries per block. Overflow can suppress alerts. No additional packet inspection, external requests or history tables are required. Only resulting alerts use the existing inbox storage.

### Choosing an interval

In **Usage**, choose **1h**, **24h**, or **7d**. The selected ranking loads automatically. Choose **Retry rankings** only after a failure. Tap a bar to narrow the range and tap again to reset. **View flows** opens that range.

Unfiltered totals use minute summaries. Rankings load one tab at a time. Older data can lose categories or protocols. Unknown covers missing labels and Other includes entries beyond 1,024 labels. Filters and partial intervals may need original records. Expired detail cannot be reconstructed.

## Inspector history

Direct monitoring with one-minute rollups builds derived breakdowns for the last 30 days under a shared cap of 1/64 of the metadata budget, up to 64 MiB. Observations older than 48 hours can fold into 15-minute records and those older than seven days into hourly records. The service checks both traffic directions against the minute ledger before replacing records in one transaction. Busy or incomplete intervals can remain finer. Late observations invalidate affected buckets. Repairs require available source records and space. Recent minutes can displace older cache entries.

The start of a long ranking can advance to a complete bucket boundary. Check the effective time and resolution in the Inspector. Additional filters use underlying retained records. Network observations, device activity bars and cached time describe different coverage. Settings estimates capacity from the current mix, including partial buckets. The estimate is not a retention guarantee. Check pressure before increasing the database budget.

Select a device in **Overview → Diagram**, or clear it for network totals. **1m** is live. Longer periods load Internet traffic, apps, and peers together. The selected snapshot stays fixed as the diagram updates. Tap the period again to refresh. The server may reuse a result for one minute. Changing devices returns to live data.

| Period | One bar |
| --- | --- |
| 1h | 1 minute |
| 24h | 30 minutes |
| 7d | 4 hours |
| 30d | 12 hours |

In the Inspector, mint means download and violet means upload. Tap for the local start time. Transfers count by end time. The newest bar may be partial. Reassigned addresses can combine devices within the same network. [Daily report](daily-report.md) uses separate category colours.

The reader combines retained detail and rollups once. It writes no additional traffic records. Older summaries use their stored bucket times and may be coarser than the bars. The coverage note counts network minutes with Internet observations. Idle minutes, missing samples and retention limits can leave gaps. Even a populated minute cannot prove continuous capture. The display lists up to ten site groups plus unattributed or remaining bytes, and eight peers. Above 512 distinct site groups or peers the corresponding ranking is limited to the first 512 encountered. Totals still include every matching observation.

The server keeps at most four recent scans or results in memory. A pending request returns HTTP 202. The dashboard waits 250 ms between requests and stops requesting older slices when you leave. Each slice releases the SQLite reader. A large first read can take longer on busy gateways. The selected snapshot stays fixed through live refreshes. Use the calendar control for a custom range.

## Dashboard time and flow windows

**Settings → General → Time zone** saves a preference for this browser. **System** follows the viewing device. A named region follows its daylight saving rules. The traffic chart, Inspector, transfer times and date inputs use that zone. Timestamps in the API and exports stay in UTC. A local time in a skipped daylight saving hour is invalid.

In **Flows**, choose 5 minutes, 15 minutes, one hour, six hours or a day. Arrows step by one interval. Longer windows stay fixed while the rest of the monitor continues collecting. **Live · 1m** returns to recent traffic. The chosen range scopes raw observations, connections and profiles. Raw pages show the newest 50 first. Busy intervals can have the same first page. Fixed windows rank up to 1,024 pairs and show 60 bars across the entire range. Search this page and the quick controls narrow the displayed page. Use the DNS field to search across pages.

## Local network board

Start in [Overview → Diagram](dashboard.md#arrange-it-your-way). Lines represent observed traffic, not physical cabling. Select a host to narrow flows, then a peer to isolate one pair. Device discovery is passive. **Find name** may request local DNS or mDNS. Suggested names and icons are clues. A VPN port alone cannot confirm a tunnel.

- **Devices** shows Internet volume and up to four leading domain and service groups per device. Choose **Show services** to filter by address and network.
- **Services** counts each upload and download once per observed domain and service pair. Mint squares move toward the device on download and away on upload.
- **Flows** shows time, endpoints, protocol, bytes, packets, and available names. Inspect original packets only when a retained capture and permission are available.

Pause before paging through changing results. Pages hold up to 64 hosts, 64 pairs, or 50 flows. Check the time filter and capture coverage before assuming an absent device disconnected.

## What can affect the gateway

The forwarding path remains LAN ↔ OPNsense firewall and routing ↔ WAN. A read-only, locked BPF device supplies copies to Wirehound. After setup the collector drops to the service account. Suricata receives copied frames through a pipe. Neither its alerts nor Athar service labels are sent to the firewall as actions. The private web interface listens on loopback. Use an SSH tunnel for dashboard access. OPNsense management has its own listener.

- **Monitoring stops.** Traffic forwarding has no dependency on the collector. New observations stop. If the analysis queues fill, coverage can be incomplete. Check the loss counters.
- **The appliance runs short of resources.** Heavy shares CPU, memory, filesystem and disk writes with the firewall. The 192 MiB Go target is soft and excludes the child. The 2 GiB metadata budget excludes the catalog, installed assets, backups and other system files. Check free space for the full allocation plus operating system headroom. The application's 16 MiB emergency reserve alone is inadequate for operating system maintenance.
- **Package changes.** Privileged hooks restart configd and refresh plugin configuration. Administrative actions can briefly be unavailable. The first-install watchdog checks the Wirehound page and service locally and rolls back an unconfirmed trial after about five minutes. It cannot detect every LAN failure, restore an unresponsive operating system or recover a failed disk. Historical data and the service account can remain after removal.
- **Lower-risk first use.** Once the checks below pass, start without boot persistence or enabled plugins. Confirm gateway access from another device. For the smallest capture window, clear **Allow Wirehound plugins** after the trial. Enable passive Athar and then Suricata separately while observing performance. If physical recovery is unavailable, prefer a separate collector with a mirrored traffic feed or use offline imports.

## Organise the workspace

In Diagram, right-click blank space or choose **＋ Group**. Pick an icon and members, then choose whether to draw connections through the header. Choose an observed device in **Group gateway** to place it above its guests. Selecting a gateway also selects it as a member. Moving that device out of the group clears its parent role. Right-click or hold a guest to choose the virtual machine icon. Once a group exists, drag a device onto its header or inside the outline. Drop onto the workspace outside all groups to ungroup. Drag a header to position the whole group. Resize from the right, bottom or corner. Occupied slots move aside and the group keeps enough room for its members. On opening, the diagram fits the visible nodes. Scroll the page over the diagram. Drag the background to pan. Hold Shift while scrolling to zoom. Tap the zoom percentage to fit again. Right-click a device, choose an icon and name, then select **Save device**. Choose **Align** to arrange groups side by side where space permits and snap visible devices into free grid cells by IP. Group sizes and gateways stay in place within the hierarchy. Lines share a rail and turn through gaps between cards. Align saves the shared layout. Use Undo to reverse the last edit. Drop a device onto a sibling to reorder its grid. On touchscreens hold ⠿ for half a second before moving. Hold the rest of a device to edit it. Drag empty space to pan. Shift-scroll, pinch or use the zoom buttons to resize the diagram. Collapse the Inspector to a narrow rail and use its arrow to reopen it. Escape or dropping outside the workspace cancels the move. Click or long-press the group name to edit the group or remove the outline. On phones, selecting a device opens the Inspector below the diagram and keeps your page position. Live groups follow the device key and are stored by Wirehound. Anyone with LAN dashboard access can edit them. Offline imports use browser storage. A device can belong to one group. Removing a group leaves devices untouched. These lines represent display preferences and make no changes to packet forwarding. Click the background or the selected device to clear the focus.

The Inspector shows six connections at a time within a block of up to 64 device and peer pairs. Additional blocks have a range indicator. The optional Connections panel summarises recent transfers with direction and volume. Select an endpoint to see matching flows. Set the live update cadence beside Pause. The overview summary refreshes at most once per ten seconds.

**Traffic profile** groups Internet bytes by observation end time. Activity and Protocols are parallel views of the same totals. A question mark indicates a port hint. Services and live Flows use up to 60 complete seconds. Fixed flow windows divide the range into 60 bars. Older summaries cannot reproduce the original timing. The chart labels these ranges and avoids inferring burst counts from them.

Each burst is a run of bars at or above 10% of that row’s peak. The count beside the shape is the number of such bars over the window. At least 75% qualifies as sustained. Windows under five seconds are labelled short. Empty bins mean no recorded bytes. A pause in collection, delayed flow export or aggregation can affect the shape. Profiles need recent detail and at most 50,000 matching observations. Older minute summaries cannot reproduce timing. Use the DNS or device filters to compare across all matching pages. Flow table search, port, transport and direction filters narrow the plot to the visible page. Web ports can carry streaming, sync, browsing or other encrypted traffic. A spike cannot establish a playback stall.

**Last hour · apps** reads the top service and domain groups on demand for the preceding 60 minutes, ending at the selected end time if present. Remaining groups are combined as Other. Hour playback stays available below. The ranked bars rescale within the displayed rows for each direction. Exact byte counts remain in tooltips. Flows accepts an exact DNS name, `*.com`, `*.com*` or `.cn*`. Only an asterisk expands as a wildcard. The latter two patterns can match longer labels. DNS filters apply before pagination.

The map lists observed countries, including those outside the top ten. Amber highlights countries selected in the watch list. Select the map shape or country button to open Flows for that period. The colour stays after you review or clear an alert. It indicates a watch preference. Check the inbox for open alerts and History for reviewed ones. Country estimates describe the direct peer and cannot identify a person or a location behind a relay. The map shows up to four unlocated destinations with provider context. An AS registration country identifies a network owner and is never used to assign a physical location. When no provider matches, Wirehound shows available peer labels. The observed peer count and directional totals are unchanged.

### Shared diagram and refresh

Drag blank space to pan. Drag devices or groups to a grid cell. Resize a group with the corner handle or its arrow keys. On touch, hold the grip until the outline appears. Use Hide inspector, Inspector and Expand to change the split. The shared diagram loads directly from Wirehound. Browser-only layouts stay private. Reload after a concurrent edit. Unassigned devices sort by IP. Idle devices dim after ten minutes and leave the in-memory roster after 24 hours or a restart.

**WireGuard active** appears on the live diagram when the same local address and outside UDP address and port have sent and received traffic within one minute, with at least one WireGuard classification. Remote hosts sit above Internet. Amber lines trace the logical route through the gateway to the local endpoint on the diagram, including grouped servers. Expand the list to see up to 32 recent connections, including different ports on one address. Select a row to inspect the address pair across ports. A shared name belongs to the local host. The count measures connections and can include outbound tunnels. Changing networks may create a second entry until the first expires. A silent tunnel may disappear. No client keys, configuration IDs or authentication status are collected.

**Settings → Monitoring → VPN clients** accepts up to 16 private IPv4 prefixes from /16 to /32. Enter separate tunnel networks outside the monitored LAN. The board uses recent incoming traffic on the visible peer page. A client card shows the observed address. A port hint at the gateway is marked possible. Hidden or translated tunnel addresses and idle sessions cannot be recovered from traffic.

The default Heavy dashboard cadence is ten seconds unless a saved preference overrides it. Full summaries run at most once every 30 seconds during regular diagram polling. Investigate uses the dashboard’s investigation panel to request only recent transfers and attribution evidence. Its selected time and search stay in the tab link. The live view refreshes once per minute. Fixed flow windows use on-demand summary scans. Country outlines show approximate IP country when available. Network owner registration does not establish the endpoint location.

### Alert management

**Alerts → Needs review** puts high-priority alerts first and keeps them separate. Repeated upload spikes and port 22 alerts fold by sender and rule on each page. Expand earlier alerts to investigate each one. Different example destinations can appear under the same sender. The badge counts review cards and privacy findings on the first page. **Watched locations** and **Earlier activity** stay available below the list without adding to the badge. An ellipsis means older pages may still need review. Each list loads up to 100 records independently of the one-minute chart. Explicit historical ranges still apply.

- **Acknowledge** moves this occurrence to **History**. Another match can return to the inbox.
- **Don’t show again** moves matching alerts to **History** and keeps future repeats there. You can also choose it on eligible previously acknowledged alerts. It applies to everyone using this dataset and excludes matches from the OpenWrt alert digest. The rule still runs. Separate policy delivery is unchanged.
- For a device alert, the preference follows the network and address pair, including the example peer, rule, revision, priority, and transport details. App and destination rules also distinguish the service in the alert. Check preferences after address reassignment. High-priority alerts cannot be hidden. For a country card the choice covers **all devices for that country**.
- **History → Hidden alerts → Restore** brings back still-open matches and future alerts. Up to 128 preferences per dataset survive record expiry and restarts with persistent storage. Normal history retention still applies. **Clear** moves just the selected alert to History.

**Unfriendly country watch** starts empty. Select countries in **Settings → Alerts**. Each match is an observed transfer involving an IP located in a watched country. Replies count too. Wirehound excludes unknown locations and LAN-only transfers. One directional record may contain many matches in one five-minute clock window. Look at the latest time before interpreting the count. Open records remain until review or expiry. Acknowledging a country card reviews the current records. Fresh matches can bring the country back. The map stays amber while the country is watched.

**View → Category** starts with the newest 1,024 retained records for this country across Inbox and History. It shows only the selected review state, independently of the traffic chart range. A partial sample can be smaller than the country card. Records without enough endpoint detail stay in the total. See **Time** for those records. Search and filters narrow the category totals below the controls.

**Time sync** shows UDP port 123 across servers and devices. That port suggests Network Time Protocol (NTP). Check the device’s configured time servers. If they match, leave automatic time enabled. For an unfamiliar server, select the destination, then **Investigate → Check nearby apps**. This shows other names around the same time. It cannot identify the originating process. Review other categories before acknowledging the country. There is no need to mute a shared IP to review a time check.

**Repeats** are counted separately for each local network, device address, remote IP, hostname, transport and service port. A missing hostname stays separate from any name at that IP. Two sent matches and one reply in the first five-minute interval, followed by eleven matches in the next, give three initial matches and eleven repeats. A single exchange can cross an interval boundary. A different server has its own first interval even in the same category.

**Behaviour in View → Category** helps triage each destination. Read the reason with the label.

- **New** means the country was absent on at least three comparable prior days for that device. It does not prove first contact.
- **Changed** can indicate a different occupant at the address, a related destination or service that changed, or a new traffic direction. A received record may simply be a reply. The comparison considers the latest two observed intervals before treating a missing direction as a change.
- **Needs review** covers repetitions without a mark, insufficient history or unclear identity. Investigate a record before deciding whether a service is familiar.
- **Mark expected** records a preference in this browser for up to 30 days. Where identity is uncertain it covers only the exact records. The browser retains at most 128 marks using scoped digests. **Exclude expected** filters this view. **Remove mark** restores ordinary review. Marks never affect collection, notifications, country exceptions, acknowledgment or access to records by time.

**Also seen in History** means this combination appeared in an earlier reviewed interval in the sample. Those matches may also recur in the inbox. A missing label cannot establish first contact. **Ads & analytics** uses the current local list and the recorded hostname. The display uses the time-sync port first, then the listed provider, known service or another traffic hint. Open the destination for the available evidence.

**Device history** compares the country across services for the device at that address. Filter on prior days to separate earlier sightings, no sightings on comparable days and unavailable history. Counts refer to the exact combinations used for repeats. A device may appear more than once.

- **HK seen on 2 of 5 prior days** includes any located traffic with Hong Kong for that device, even at other sites or before the watch was enabled. The same country can include many services.
- **HK unseen on 5 prior days** means Wirehound found no match on those five days. Check the domain, remote address and direction. An unfamiliar location alone does not establish a threat. An earlier sighting does not establish safety.
- **Unavailable** means the evidence cannot support the comparison. Addresses can change hands. Wirehound looks for one observed hardware identity on the same network and IP at the latest match, then compares up to seven earlier UTC days. It needs at least three days when the report spans 20 hours and that device has activity in 12 separate hours and some located traffic. Missing, limited or ambiguous days are excluded. Even qualifying days can contain unlocated traffic. Expand the destination for the UTC reference date when available.

The daily summary supplies context for the address. It cannot identify the device behind each individual alert. This comparison leaves alert thresholds, delivery, review and exceptions unchanged.

Expand a destination to see its sent and received counts and investigate individual records. **View → Time** pages through both open and reviewed records, newest first, including older entries. Check the site name before acting. A port alone gives a hint, the country card’s app estimate covers only the latest record, and current device labels can outlive the original address assignment. Muting an IP covers all services at that address across devices for the chosen country. An exact hostname exception is narrower.

**Investigate** opens a selectable flow table. Imported alerts may have only approximate time and endpoint matches. The traffic view cannot reconstruct expired packets or decrypt traffic. The Flows protocol picker includes observed labels and port hints for the current page.

**Internet trend** updates both Internet traffic and the map. On a direct monitor with one-minute summaries, long unfiltered views reuse retained device, service and peer totals. The map can infer countries again from the offline address database. Older summaries omit transport, packet and timing details. Missing or bounded details are labelled.

On the shared LAN dashboard, open **Settings → Privacy & ads → Custom privacy rules → Manage**. When the server role permits policy management, anyone on the allowed subnet can preview or apply up to 16 rules to the latest 1,000 retained events. Each run evaluates the current selection of rules on demand. The checks cover the live dataset regardless of dashboard filters. Applying saves local revisions and findings. External delivery is unavailable here. The authenticated console retains its separate full dataset evaluation. With packet matching enabled, open Suricata rules to inspect, edit, validate and replace the current rules. Applications only leaves packet matching disabled. In shared HTTP and HTTPS modes, every allowed dashboard user can configure available plugins, packet rules and online updates. Keep the dashboard on a trusted network. Packet recordings and raw exports stay restricted.

**Settings → Updates → Internet updates** starts with all sources off on a new installation. Offline imports and one-time approvals never turn schedules on. Use Application Intelligence to import a Wirehound JSON export, Detection data to load an original DROP IPv4 file, and Suricata packet rules to import compatible rules when inspection is running.

Enabling an app or reputation schedule wakes the hourly worker. It checks V2Fly via codeload.github.com every seven days with Applications enabled, and Spamhaus DROP IPv4 via www.spamhaus.org daily. A DROP copy saved within the last day defers that check. These are elapsed intervals, independent of local time zones. Each automatic attempt is recorded before contact, including failures, and survives a restart. Reopen Settings to see the most recent result. Turning off a schedule leaves local data in place. An in-flight request may finish. Requests use fixed HTTPS sources without redirects and send no observed traffic. A failed validation keeps the last working copy. The community catalog preserves custom rules. DROP affects reputation matching only. Signed packet updates have an independent opt-in. Signed directories require a configured publisher.

#### Optional scheduled packet rules

This affects only the Wirehound packet matcher or its private Suricata engine. It never changes the separate OPNsense IDS. Applications only does not enable packet rules.

1. Choose a maintained rules publisher you trust. Verify the signing key independently. In Wirehound’s data directory create a regular file named `rule-source.json` with the following structure. The example URL is deliberately unusable.

   ```json
   {"URL":"https://publisher.invalid/active.rules","PublicKey":"REPLACE_WITH_64_HEX_DIGITS"}
   ```

2. The publisher must provide a complete supported ruleset beginning with `# Wirehound rules v1 1` on its own line. Increment the final positive integer for each revision. Sign the complete file with `wirehound sign PRIVATE active.rules active.rules.sig` on the publisher's workstation. Serve both files over HTTPS. The private key must never be placed on the collector.
3. In **Settings → Updates → Internet updates**, review the publisher address and enable daily signed updates. Only the fixed URL and its adjacent `.sig` file are requested. The publisher sees the public IP address. Redirects, credentials, query strings, invalid signatures and replayed revisions are rejected. Changing the URL or key requires fresh consent.
4. The scheduler checks hourly and attempts a download when 24 hours have elapsed since the previous attempt. The engine validates a full replacement before activation. Disable the schedule before editing or removing rules manually. To restore a known-good ruleset, disable the schedule and import the saved copy. A standard unsigned upstream URL cannot be used directly.

The dashboard’s **Refresh now** button requests a single update even while paused. On a phone, tap the clock to choose the interval. Investigate uses the dashboard’s investigation panel to request only recent transfers and attribution evidence. Its selected time and search stay in the tab link. The live view refreshes once per minute and keeps the current tab and draft search.

## Wirehound Learn

Wirehound Learn is built into the dashboard. Training and prediction require a live interface. Applications adds domain rules and category labels for training. Under **Settings → Monitoring → Wirehound Learn**, train once or import a trusted [activity model](../contracts/activity-model.schema.json). Training builds on previous checks. Import replaces the model and clears local training history. Export the previous model first if you want to switch back. **Clear learning** deletes the local model and its evidence. Anyone with dashboard configuration access can do this. Import validates structure and counts but cannot authenticate the author's measurements.

**Learn every 30 min** enables offline retraining without an open browser. It starts off on a fresh installation. **Pause learning** preserves the model. **Clear learning** also stops the schedule. Importing leaves the schedule unchanged, so pause first to keep a fixed model. The model and schedule survive restarts. The first automatic check occurs on the next half-hour tick measured from service startup. A busy configuration update skips that tick. A failed check keeps the current model.

Training reads at most the latest 50,000 retained detail records per run with a five-second read deadline. Manual runs are limited to one per minute. Wirehound saves up to 50,000 distinct votes in a private file alongside the model. Each vote records a ten-second time bucket, a traffic shape and a category. The file is capped at 448 KiB. It contains no packet content, device identity, addresses or hostnames. Export includes only the model. Repeated observations in the same bucket count once for each shape and category, even across restarts.

Each training run drops votes older than 30 days and keeps the newest votes if the limit is reached. Pausing freezes the saved state until training resumes. A pattern that goes quiet can remain active for up to 30 days from its last qualifying evidence. Older or imported models without timestamps get a grace period starting at the first training run. A pattern is suppressed if fewer than 90% of its latest 20 votes agree, once at least three are available. If the export count limit is reached, the oldest validated patterns retire first. A separate check over the latest day lets a newly seen activity qualify without waiting for the longer window to advance.

Wirehound accepts supported categories from HTTP Host, TLS or QUIC SNI, EVE hostname and manual rules. Assign a domain and category before collecting more observations. A local override may use DNS. Uncorrected DNS guesses, past estimates and summary bins do not train the model. The model contains only shape numbers, activity categories and counts.

The decision tree groups direction, TCP or UDP, web port family, packet count and mean packet size per observation. It skips records with fewer than five packets or under 100 bytes per packet on average. Each shape and category gets one vote per ten seconds. Training needs at least two minutes of examples and two categories with at least six votes each. The most recent quarter of time is reserved for checking, with one bucket skipped at the boundary. Each retained pattern requires six training votes, three check votes and 90% agreement in each set. Checks measure agreement with existing labels. A long transfer can span both sets. Importing a model does not repeat the checks.

Only unmatched web detail in Flows can show an estimate. It does not change accounting, confirmed service names, activity alerts or stored observations. To measure prediction quality independently, compare with a separate session whose activity you know. For workstation training, run `go run ./tools/train < examples.txt > candidate.json` from the repository. Use at most 50,000 pipe-separated lines of seconds on a common timeline, protocol, direction, service port, bytes, packets, category and a trusted-label flag. For example, `120|TCP|download|443|1500000|1000|Streaming|1`. Only mark a label trusted when independently known. Share neither household examples nor private models in source control.

The hourly device Inspector compares the latest complete minute with the 90th percentile of at least 20 earlier observed minutes when network coverage is complete. A hint requires at least 10 MB and more than four times that baseline. This is a visual cue only.


### Reusing completed minutes

With one-minute rollups, the unfiltered network hour can reuse completed minutes in RAM. Each of 60 slots stores up to 512 combinations of direction, domain, service and peer (32 KiB of key text per minute) with exact byte counts. Crowded minutes fall back to the database. New traffic invalidates affected slots. Compaction into the same whole minutes preserves cached totals. Expiry, wider rollups and imported evidence can invalidate the full ring. Restarting drops the cache. First reads, filtered windows and individual device queries still read the underlying data.

Applications can carry a DNS association forward on an active UDP/443 tuple. It starts with an observed outbound long header and expires after 30 seconds of inactivity at most. A conflicting DNS answer, ambiguity or direct QUIC server name replaces or invalidates the hint. DNS association is inferred evidence. Additional TCP ports cover DNS over TLS, encrypted mail and MQTT over TLS. No extra lookups are sent.

### Investigating an endpoint

The report is read on demand. Direct flow evidence, matching activity within 30 seconds either side and older activity are separate. Nearby activity uses the same observed device and network when available. Saved history includes all devices on that network for the preceding day, ending before the selected minute. Folded intervals overlapping either boundary are omitted. The report reads at most 1,440 saved blocks and 8,192 matching groups, lists up to eight associations per section and up to 64 device addresses. Without minute breakdowns it can sample the latest 4,096 retained transfers. Counts describe records, not visits. A repeated name is a suggestion only. The operator and local blocklist are network context. No match does not establish safety.

Investigate returns up to 100 recent transfers. A full IP matches either endpoint exactly. Day searches work back through shorter windows, skipping empty time gaps. The investigation fragment uses an exclusive X-Wirehound-Before response header and accepts X-Wirehound-Span for smaller retries in minutes. An explicit time range is preserved. No new per-packet writes or external database are required.

Reverse DNS is optional and may contact an upstream resolver. The dashboard requires confirmation and an observed public address. No reverse lookup is made on opening a report. Review any proposed country exception, especially when several sites share a host. IDS rules are unchanged.

### Exact IP searches

Direct monitors with one-minute rollups keep a rolling day of address filters in memory. Each completed minute has a 512-byte Bloom filter for both address columns, across all directions and scopes. The ring has 1,441 slots including the boundary minute, about 0.75 MiB with bookkeeping. It adds no permanent index or packet writes. Restarting discards it.

A background reader works backwards in groups of up to six minutes, yields between reads and shrinks the group under load. It stops backfilling after the most recent 24 hours. Newly closed minutes are handled as they arrive. Invalidated, missing, unfinished and overloaded minutes use normal time-indexed SQL. A positive filter result always goes through the original exact match and scope filters. A late commit invalidates its minute. Text searches and accounting are unchanged.

Run `go test -tags qualification ./internal/store -run TestExactIPDayQualification -v` to compare all 48 half-hour pages against the original query on synthetic traffic.

## Visibility and identification

For privacy reporting, see [hostname coverage and tunnels](ad-privacy.md#why-can-the-percentage-be-low). On a direct monitor the normal short snapshot can maintain scoped names without retaining a longer packet. Connection tracking can carry a probable DNS link on an active TCP connection or supported UDP/443 exchange. The bounds are 4,096 TCP entries with a four-minute idle window and 1,024 UDP entries with a 30-second idle window. Only a complete opening datagram can seed the UDP association. An ordinary non-443 UDP stream has no such extension. A separate clipped-header path never supplies a request, DNS response, or signature payload. Check the name sources separately from service classification and visible request fields.

On OpenWrt, accelerated byte increases are an independent cross-check, never a second flow source. The monitor retains up to 2,048 TCP or UDP tuples between snapshots, scanning at most 8,192 rows or 2 MiB in a separate worker. Oversized or ambiguous snapshots invalidate the baseline. No new traffic history or per-flow writes are needed. A warning appears when accelerated flows are visible. Two successive intervals exceeding all captured IP bytes by over 25% plus 1 MiB trigger a stronger discrepancy warning. Smaller losses can go unnoticed. On FreeBSD the dashboard reports capture and queue losses since startup. Linux connection counters do not apply there.

OpenWrt retains a longer prefix only for selected opening packets and DNS. The nDPI reader on supported hosts gives delayed opening packets a second chance while protecting the last eighth of its queue for new flows. Its sample and queue limits stay unchanged. No network request is needed to identify a flow. In Flows, Observed refers to a visible HTTP Host, TLS SNI or QUIC SNI. Probable labels use DNS. Classified indicates nDPI. Assigned indicates a local rule. Reported indicates Suricata. Unverified means the original method was unavailable. Activity estimates never raise identity confidence.

## Alert cards and optional phone notifications

Open **Alerts → Needs review**. An alert from Suricata uses the same card and review actions as a device alert. Select **Investigate** for matching retained flows. An alert from another IDS may have only approximate matches. A rule match alone cannot confirm a compromise. Country alerts group multiple occurrences. Separate privacy checks appear in **Privacy findings**.

### Send alerts to ntfy, Telegram, or Discord

**On OPNsense**, the plugin has no direct sender for the full alert inbox. The following setup applies to the OpenWrt build with live monitoring.

1. On the [Slate](../packaging/openwrt/glinet/README.md), open **Applications → Wirehound → Options → Private webhook**. On standard OpenWrt use `wirehound.main.webhook` in UCI. Enter a private HTTPS address with a certificate trusted by the router and valid for that IP. Keep credentials out of the URL. Saving router options restarts monitoring.
2. For a private ntfy server, use its topic URL and choose **Settings → Notifications → Private ntfy topic** in Wirehound. The endpoint must allow the router to publish without a token. Restrict access to trusted hosts. Subscribe to that server and topic in the ntfy app.
3. For hosted services use a local webhook receiver, such as a workflow on a LAN server. Enter its private URL, for example `https://10.0.0.2/alerts`, and choose **Webhook · JSON**. Restrict the receiver to the router. Enable delivery in Wirehound and re-enable it after each service restart.

The router checks once a minute. The webhook receives `Key`, `Mode`, `Count`, and `Severity`. Count covers new or updated signature records, excluding hidden repeats. It can differ from the badge. There are no device names, visited sites, alert titles, or payloads. A retry can combine activity. For a quiet setup, deduplicate by Key, forward only digests where Severity equals 1, and send “Wirehound · High-priority activity. Open Alerts to review.” A digest may include lower-priority records too.

Configure one or more outbound requests on the receiver. Keep secrets there. Test with a synthetic digest before enabling the workflow.

- **[ntfy.sh](https://docs.ntfy.sh/publish/)** — reserve and restrict a topic, subscribe in the app, and POST the message as plain text to `https://ntfy.sh/<topic>` using a bearer token with publish permission.
- **[Telegram](https://core.telegram.org/bots/tutorial)** — use `/newbot` with @BotFather, start a private conversation with the bot, and obtain the chat ID from [getUpdates](https://core.telegram.org/bots/api#getupdates) if the bot has no webhook. POST `chat_id` and `text` as JSON to [sendMessage](https://core.telegram.org/bots/api#sendmessage).
- **[Discord](https://docs.discord.com/developers/resources/webhook#execute-webhook)** — create an incoming webhook for a private channel. POST JSON with the message in `content` to its secret URL. A separate bot is unnecessary.

The general policy sender supports private webhooks and Matrix routes for configured policy events. It accepts IP literals on the private network over HTTPS, or loopback. It does not forward the entire OPNsense alert inbox to a public URL.

## Endpoint actions

Labels affect presentation. They do not rewrite DNS records or influence detection. An exact watch and a country exception can coexist. The exception affects only that country watch. Repeated ad contacts and exact watches appear in the security inbox, separately from manually evaluated privacy findings.

Firewall examples apply to outbound traffic from the computer running them. Check the address, existing rules and all sites sharing the address first. Wirehound generates text only. Linux uses [iptables or ip6tables](https://manpages.debian.org/bookworm/iptables/iptables.8.en.html). Windows uses [New-NetFirewallRule](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule) and [Remove-NetFirewallRule](https://learn.microsoft.com/en-us/powershell/module/netsecurity/remove-netfirewallrule). Copy the undo command before making a change.
