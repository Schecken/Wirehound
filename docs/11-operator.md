# Heavy operator guide

## What runs

Wirehound handles passive collection, accounting, local evidence, SQLite and the embedded dashboard. With [Heavy inspection](10-packet-rules.md) enabled, it also supervises a private Suricata child. The OPNsense package manages installation and the service. No separately installed Suricata, NetFlow exporter, Athar service, remote database or internet account is required. Use a single LAN interface. Switched traffic between peers that bypasses the appliance is outside its view. An observed IP location describes the supplied network label, never a device's physical location.

The candidate is for a disconnected lab until the [qualification checks](../CHANGELOG.md) pass. Use only synthetic data on a disposable machine for the provided guest tests. Never run guest-test.sh on a household firewall.

## Setup and recovery

1. Use a separately trusted copy of Wirehound to verify the detached package signature. Compare the public key fingerprint with one obtained independently. A public key bundled with an untrusted download provides no assurance by itself. The local signature covers the file, and does not enroll a FreeBSD package repository.
2. Install the verified package in the lab. Use [Services → Wirehound](../packaging/opnsense/README.md) for the monitored LAN, loopback port, inspection and startup. For manual setup run `wirehound setup /usr/local/etc/wirehound.lan` as the local administrator. Enter the LAN interface, the network prefix and confirm. Setup refuses to overwrite any file. It does not enable monitoring or change networking. The packaged profile listens on loopback, with recording and notification delivery disabled.
3. Start the service through OPNsense or `/usr/local/etc/rc.d/wirehound start`. Forward the selected port (default 8787) over a trusted local SSH connection, then open the loopback URL and enter the one-time code from the root-only /var/run/wirehound/access.txt. Keep the HTTP listener local. For LAN clients use the [separate HTTPS listener](../packaging/opnsense/README.md#optional-lan-https). After verifying operation, creating /usr/local/etc/wirehound.enabled opts into start at boot. Remove that marker to disable boot startup. A manual stop alone does not disable startup.
4. Use Settings to inspect source statistics, capture drops, stream limits and retention. The direct monitor compacts old detail in bounded transactions. At 80% occupied SQLite pages it aims for the last 15 minutes of detail. At 90% it aims for the last minute, expires older history in steps and shortens alert retention. SQLite can reuse free pages without shrinking the file. The metadata guard can still stop collection. The Go memory limit is soft. Measure resident memory, disk writes and packet loss under the intended workload.
5. Before changing packages stop the service, preserve the original directory, LAN file and enable marker, and back up as the service account using the appliance profile. Use `wirehound backup --config /usr/local/etc/wirehound-heavy.toml --data-dir /var/db/wirehound NEW_BACKUP`. Verify a restore to an unused directory with `wirehound restore --config /usr/local/etc/wirehound-heavy.toml --data-dir NEW_DIRECTORY NEW_BACKUP`. Preserve ownership and private permissions. Backups include saved rules, DROP data, publisher trust settings and signed directory state when present. Private signing keys and recording files stay outside the backup. Treat backups as sensitive and verify their origin independently. Delivery stays paused on restore.
6. After upgrade, check the version, service account, loopback listener, known byte totals, alerts and restart. If a check fails, stop the new service, restore the previous verified package with its preserved data and original configuration and repeat the checks. Removal retains data and the service account.

## Offline plugin manager

Choose **Services → Wirehound → Wirehound plugin access** on OPNsense. **Off** suspends plugins and preserves choices. **Applications only** keeps the normal 96-byte prefix with up to 2 KiB for selected naming messages and candidate QUIC handshakes. It excludes Athar and Suricata even if previously enabled. **All plugins** permits up to 16 KiB per frame and restores enabled plugins. Applying changes restarts monitoring. Plain HTTP permits shared diagram edits. Administrative actions remain disabled. Use an authenticated administrator session to manage plugins.

For the standalone FreeBSD amd64 Heavy monitor, add `--apps-only --plugin-dir /absolute/path/to/catalog` for lightweight operation. Only `apps.whp` is needed in that catalog. Omit both flags to suspend plugins. Using just `--plugin-dir` allows all plugins.

Open **Settings → Plugin manager** and choose **Install** from the local catalog or **Choose .whp** for an offline file up to 20 MiB. Only the exact archives pinned in this build are accepted. Confirm **Enable** separately. Suricata runs a private passive process. Athar uses ten in-process starter rules and signed directory fingerprints on visible HTTP responses. It does not probe devices or decrypt TLS. All plugins operate offline.

**Applications + nDPI** on FreeBSD amd64 permits the application catalog and the sampled reader without enabling Athar or Suricata. Open Settings → Plugin manager → nDPI for cumulative counters since worker startup. One reader drains up to 384 samples every five seconds, each capped at 2 KiB. The queue holds at most 768 KiB of packet data, separate from the current batch, process memory and metadata. No packet archive is created.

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

Transfer only the trusted updates.json to the monitor data directory with owner wirehound and mode 0600. Restart and choose **Settings → Detection data → Import signed file**. Select the signed JSON envelope. The directory contains inert data, no scripts or queries. The envelope carries base64 Payload and Signature, with Ed25519 over the exact payload bytes. Maximum envelope size is 4 MiB. Increase Version for each update and set Published to a UTC timestamp. The catalog accepts up to 32,768 entries including up to 128 title strings. It warns after 30 days, records 12 changes and keeps one prior snapshot for local rollback. Rollback does not lower the highest accepted version. New observations use the current directory. Previous records retain the evidence known at the time.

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

## First-install recovery drill

Only test in a disposable guest. Verify the release signature independently before invoking the trial helper. It requires a fresh system without a Wirehound service account, existing installation, data directory or configuration. The administrator supplies a private LAN file, the signed package and its independently authenticated digest. The detached supervisor installs locally, starts the service without enabling boot and tests the loopback login page. After startup it performs 60 health checks separated by five seconds. Unless confirmed, it stops and uninstalls the matching package and retires the trial LAN file. A failed health check or explicit abort also triggers rollback. A retained private database, disabled account and trial audit directory require deliberate cleanup before another first install.

```sh
sh trial.sh begin PACKAGE TRUSTED_SHA256 LAN_FILE
sh trial.sh status
sh trial.sh abort
```

For passive monitoring without plugins use `begin-header-hour` with the same three arguments. This sets port 8787 and disables plugin access before starting the collector. Most copies are limited to 96 bytes. Since revision 3, selected naming packets use up to 2 KiB. Rollback retires the options file only if it still matches the trial settings. After confirmation keep **Allow Wirehound plugins** unchecked when saving in Services to retain this mode. Earlier signed helpers lack this command.

For a longer supervised installation with plugin access use `begin-hour` in place of `begin`. Wait for `pending`. From a separate LAN client, check routing, local DNS, the management page, SSH, Wirehound data freshness and resource headroom. Run `sh trial.sh heartbeat` only after those checks pass, normally every 30 seconds. Do not run an unconditional renewal loop on the gateway. At 120 seconds without renewal the supervisor starts rollback on its next check. The helper rejects early confirmation, expiry and renewal after an abort. Stop renewing and use `sh trial.sh abort` immediately on any regression. If the status reads `recovery-required`, use the independent console to investigate. A snapshot restore discards subsequent changes and interrupts connections.

Confirmation is a separate action after verifying routing, DNS, management access and resource headroom from another LAN client. In hour mode, run `sh trial.sh confirm` only after a complete monitored hour succeeds. Confirmation is permitted from 60 minutes until the 75-minute deadline, subject to continuous successful checks and a fresh heartbeat. Verify `confirmed` using `sh trial.sh status`. The watchdog ends at confirmation. It does not create the boot enable marker. The helper cannot recover from a kernel hang, failed storage, a crashed supervisor or power loss. Keep an independent console available, a verified configuration backup off the appliance, and a recovery image appropriate to the exact firmware before any production change. The helper must never be used to upgrade or replace an existing service. It never changes firewall rules, routes or DNS settings.

## Network history

**Compare previous period** reads the same minute counters twice in one query, covering adjacent windows of up to seven days each. A selection that includes the live minute moves back one minute for this comparison. Read the time labels on each card. The dashboard shows a difference only when both windows are complete. Coverage counts minutes with network observations, not packet capture quality. Silence, data expiry and monitoring gaps can look alike. Detailed app histories can be shorter.

**Load detailed rankings** requests only the visible dimension. A second tab reuses the same interval and loads its own values. Returning to a loaded tab does not repeat the request. Older compact blocks have no protocol or category detail, so those bytes appear as Unknown. The ranking accumulator holds up to 1,024 distinct labels and counts excess traffic in Other. The dashboard uses GET / with X-Wirehound-Panel set to rankings plus X-Wirehound-Title, or compare for a pair of minute summaries. Ranking clients retry HTTP 202 within the shared history budget.

Hidden tabs stop polling. After 90 seconds without interaction the refresh interval stretches to at least a minute. Slow updates increase the delay up to a minute. Historical Usage and Flows stay fixed. Use Refresh to reread the selection. Investigate keeps its minute cadence.

### Device activity

Direct monitoring with detailed minute history uses a rolling 24 hours of existing breakdowns. After restart the worker rebuilds in small batches. See **Settings → Alert settings → Device activity** for observed minutes and ready devices. The Inspector lists up to five identified apps alphabetically for each scope and IP. Generic transport and port hints do not count as identified apps.

Checks run on a closed five-minute block after a two-minute grace period. They require five observed minutes, at least 80% coverage of the previous day and 12 active five-minute blocks for that address. They look for

- At least 50 MB sent and five times the average upload of active blocks.
- At least 20 MB transferred after six quiet hours with continuous network observations.
- At least 10 MB exchanged with an unfamiliar domain or fallback peer IP.
- At least 2 MB for an identified app absent from that device’s baseline.

Only the latest block generates alerts. Each device gets at most one of each type per UTC day, with a network limit of 16 per block. Investigate shows a representative peer for a multi-peer observation. These alerts are clues, not proof of compromise. Device reassignment, changed app recognition or missed observations can explain them.

The in-memory limits are 128 devices, 4,096 destination keys, 1,024 app keys and 1,024 combined entries per block. Overflow can suppress alerts. No additional packet inspection, external requests or history tables are required. Only resulting alerts use the existing inbox storage.

### Choosing an interval

In unfiltered live **Usage**, choose **1h**, **24h** or **7d** to read saved Internet totals without scanning individual transfers. Tap a bar to narrow the interval, or tap it again for the full range. **View flows** opens the selected window. **Load detailed rankings** reads retained traffic and can take longer. The current interval may be partial. A gap indicates missing observations. Network totals can outlive detail, especially under disk pressure. The summary cannot reconstruct expired connections, individual packets or sites. Filtered views continue to query retained records.

For application lists covering 24 hours or longer, Usage requests only the application breakdown. It reads the existing closed history blocks and uses individual records at the boundaries or when filters require them. Detailed rankings, the map, connections and traffic profiles remain available on demand. No additional history files, maintenance jobs or memory cache are needed.

## Inspector history

Direct monitoring with one-minute rollups builds derived breakdowns for the last 30 days under a shared cap of 1/64 of the metadata budget, up to 64 MiB. Observations older than 48 hours can fold into 15-minute records and those older than seven days into hourly records. The service checks both traffic directions against the minute ledger before replacing records in one transaction. Busy or incomplete intervals can remain finer. Late observations invalidate affected buckets. Repairs require available source records and space. Recent minutes can displace older cache entries.

The start of a long ranking can advance to a complete bucket boundary. Check the effective time and resolution in the Inspector. Additional filters use underlying retained records. Network observations, device activity bars and cached time describe different coverage. Settings estimates capacity from the current mix, including partial buckets. The estimate is not a retention guarantee. Check pressure before increasing the database budget.

Open **Overview → Diagram**. Select a device to inspect one address on its observed network, or clear the selection to see the network. The live **1m** view uses the existing rolling minute. Choose **1h**, **24h**, **7d** or **30d** to hold an Internet-only snapshot while the diagram continues to move. Tap the same period again to request a newer snapshot. The server can reuse it for one minute. Selecting a different device returns to live data.

Bars represent one minute, 30 minutes, four hours or 12 hours respectively. Mint is download and violet is upload. Tap for the local start time. The newest bar can be incomplete. The historical chart shows transfer volume grouped by end time. Use **Flows** or **Services** for second-by-second detail. A device history follows its IP and scope, so address reassignment can combine activity from different machines.

The reader combines retained detail and rollups once. It writes no additional traffic records. Older summaries use their stored bucket times and may be coarser than the bars. The coverage note counts network minutes with Internet observations. Idle minutes, missing samples and retention limits can leave gaps. Even a populated minute cannot prove continuous capture. The display lists up to ten site groups plus unattributed or remaining bytes, and eight peers. Above 512 distinct site groups or peers the corresponding ranking is limited to the first 512 encountered. Totals still include every matching observation.

The server keeps at most four recent scans or results in memory. A pending request returns HTTP 202. The dashboard waits 250 ms between requests and stops requesting older slices when you leave. Each slice releases the SQLite reader. A large first read can take longer on busy gateways. The selected snapshot stays fixed through live refreshes. Use the calendar control for a custom range.

## Dashboard time and flow windows

**Settings → Display → Time zone** saves a preference for this browser. **Use system time** follows the viewing device. A named region follows its daylight saving rules. The traffic chart, Inspector, transfer times and date inputs use that zone. Timestamps in the API and exports stay in UTC. A local time in a skipped daylight saving hour is invalid.

In **Flows**, choose 5 minutes, 15 minutes, one hour, six hours or a day. Arrows step by one interval. Longer windows stay fixed while the rest of the monitor continues collecting. **Live · 1m** returns to recent traffic. The chosen range scopes raw observations, connections and profiles. Raw pages show the newest 50 first. Busy intervals can have the same first page. Fixed windows rank up to 1,024 pairs and show 60 bars across the entire range. Search this page and the quick controls narrow the displayed page. Use the DNS field to search across pages.

## Local network board

**Overview** opens the **Diagram** tree. Follow a branch from Local network through a device to its peers. Selecting a host highlights its visible links in place and narrows the flow rows. Selecting a peer isolates that pair. Live arrivals, expiry, paging and time filters can change the visible tree. Look through the peer pages for more connections. A local address can appear both as a host and as another host’s peer.

Use **Overview** for the world map, traffic totals, rates and the local workspace. Find rankings under **Usage**. **Investigate** contains transfers, evidence, packet inspection and available recordings. **Settings** controls analytics panels, optional tool availability and manual updates. Choose a preset on Usage, Flows or Investigate, or select the calendar for a custom interval in your display time zone. **Clear** returns to the default period. On a live dashboard, **Usage → Apps by period** follows the selected interval. In live mode the default is the past minute. Choose a longer period to see the app list under the chart. Select a chart bar for just that interval. Application links use the same start and end times in Flows. **Load detailed rankings** keeps the chart in place while the remaining rankings load.

The board reads the selected dataset only while open. The **Diagram** represents observed traffic between addresses. No host is queried, and the lines do not imply physical cabling. A remote address is outside the dataset's local prefixes and can be on another private subnet. Use **Clear** to clear the selected pair.

- Choose **Devices** for household cards. Each card shows observed Internet volume and the four largest domain and service groups. Choose a card to inspect its flows, then **Show services** to narrow the ranking to that address and network. **Clear** clears the selection. The browser remembers motion locally. Reloading starts in Diagram.
- **Change icon** lets you pick from pixel icons, including a GPS tracker. **Automatic** removes the override. Each name and icon belongs to the dataset, network scope and IP address. This separates virtual machines sharing a hardware address. Review labels after DHCP reassignments. The receiver returns the saved name as Alias even before the browser loads the diagram. Name stays available as the observed hostname in the API. Legacy icons and layout can migrate from a unique hardware match. Re-enter any name saved only against a hardware address. The private device-icons.json file holds up to 1,024 choices and is included in the local backup.
- **Services** counts Internet uploads and downloads once per observed domain and service pair across the selected interval, independent of flow pagination. Mint shows download and violet shows upload as shares of total bytes. Click a group for its matching flows. **Clear service** returns to the ranking. The largest 40 groups are shown, with **Unidentified** kept visible and the remaining traffic in **Other sites**. Labels come from available passive observations and local enrichment. DNS associations can be shared, encrypted traffic can lack labels, and a domain does not prove a page visit. Badges are bundled pixel artwork or initials. No favicon requests leave the browser.
- On a live dataset the default window is one minute. Mint squares move towards the LAN host on received traffic and violet squares move towards the peer on sent traffic. A direction is recent for ten seconds after the recorded observation. Two-way activity groups addresses within the same scope. It can include separate applications and sessions. Historical windows and retained summaries do not animate. The board respects reduced motion, the motion icon and the live pause control.
- Choose a device for its last observation, scope and icon evidence. Wirehound can use a self-reported DHCP name, a matching signed local device label, passive HTTP service evidence or a local mDNS service announcement. The latter requires a matching service target and source address in the same response. A printer or display icon is a hint, not verified hardware identity. The chip is the fallback. Broadcast and multicast destinations do not become devices.
- Select a peer card or wire for its address pair and last observed direction times. Standard VPN-related ports can produce a **Possible VPN** hint. The hint alone cannot establish a tunnel or authenticate a user. A LAN monitor can see a VPN client's routed address if its traffic reaches this interface. It may only see an encrypted endpoint, a translated address or nothing at all. An idle tunnel or a connection terminating on another interface may leave no recent evidence.
- Select a flow for endpoints, protocol, known port, time, byte and packet counters, service and domain. When permitted, an original capture record opens the existing packet inspector. Live monitoring does not store payloads for this feature. Flow rows are directional accounting observations. Several observations may belong to one connection. The selected detail remains fixed until dismissed.
- Use time filters to review older observations. For stable paging on a changing dataset, pause first. The board pages 64 hosts, 64 pairs and 50 flow rows at a time. A device may be absent when its traffic is outside the selected time, capture path or current page. Interface drops and partial evidence affect the board as well as the overview.

## Offline predeployment checks for rc.12

Run the following from a trusted checkout on a development workstation with Python 3.11+, tar, zstd and a separately trusted Wirehound verifier. These are development tools only. Supply the expected SHA-256 of the lab public key file from an independently authenticated record. Do not derive this value from the kit being checked.

```sh
export WIREHOUND_TEST_KIT="$PWD/dist/rc12-verified"
export WIREHOUND_TEST_VERIFIER="$PWD/bin/wirehound"
export WIREHOUND_TEST_PIN="${TRUSTED_LAB_KEY_SHA256:?independent pin required}"
python3 tools/check_candidate.py "$WIREHOUND_TEST_KIT" "$WIREHOUND_TEST_VERIFIER" "$WIREHOUND_TEST_PIN"
python3 tools/test_candidate.py -v
```

The audit checks the signed inventory and each named artifact, then compares the FreeBSD archive, package and staging bundle to the standalone binary. It checks the trial script and packaging manifest against the staging bundle and checkout. The package audit checks both manifests, platform, all 26 files, owner names, modes, contents, installation and removal hooks. It reads the archive without running its scripts. A pass proves consistency with the pinned lab key. Production publication still needs independently authenticated release signatures. Never run a verifier from the download being audited.

### Independent release verification

Keep the lab key separate from release authority. On an offline signing workstation, the release owner can generate a dedicated key once with `wirehound keygen NEW_DIRECTORY`, secure the directory and its backup, and distribute the SHA-256 of the public file through an independently authenticated channel. Never copy the private file into the kit, source tree or gateway. An operator with no independent key can still verify lab integrity. That result must remain labelled as a lab check.

After reviewing and approving a **specific** audited inventory, the owner can use `wirehound sign PRIVATE_FILE SHA256SUMS RELEASE.sig` on that workstation. Verify the returned signature with this additional check on the trusted development workstation.

```sh
python3 tools/check_candidate.py "$WIREHOUND_TEST_KIT" "$WIREHOUND_TEST_VERIFIER" "$WIREHOUND_TEST_PIN" \
    --release "$RELEASE_PUBLIC_FILE" "$RELEASE_PUBLIC_SHA256" "$RELEASE_SIGNATURE_FILE"
```

This checks a second signature on the exact audited inventory. It refuses to reuse the lab key even if encoded differently. A cryptographic pass says nothing about the release owner's identity until the fingerprint is authenticated. Do not sign an unqualified candidate for production.

### Compatibility

For the offline compatibility gate, point `WIREHOUND_TEST_CORPUS` at a local directory of reference rules, including backslash continuations. Use `WIREHOUND_REQUIRE_CORPUS=yes go test -count=1 -v -run '^TestLocalCorpus$' ./internal/signature` with that variable exported. Review the totals per file. Unsupported entries fail this gate. A missing corpus fails the required gate and skips the optional census. A parser pass alone cannot certify matching behaviour. Check representative synthetic traffic with the reference engine and verify signed passive directory fixtures separately.

#### Optional upstream replay

For a separate full-engine comparison on a disconnected workstation, supply a trusted local Suricata 8 executable, its stock YAML and trusted rules. Use a non-root account. The stock configuration must have EVE as its second output, with alerts and final totals enabled. Review all output destinations and plugins before running it. This command runs trusted software with your privileges. Use a private local temporary directory with enough space for the input copies. It does not download anything or configure a firewall service.

```sh
wirehound check-rules --local-cidr 192.0.2.0/24 \
  --suricata "$SURICATA" --suricata-config "$SURICATA_CONFIG" \
  reference.rules synthetic.pcap
```

Use absolute paths for both environment variables. The CLI runs one offline worker with DNP3, ENIP, Modbus and PostgreSQL parsing enabled. It reconciles decoded packet totals against the capture and SID counts against EVE statistics. A failed or skipped rule, alert queue overflow, missing totals, invalid replay or timeout fails the check. Limits are 32 MiB of rules, 64 MiB of capture, 64 MiB of EVE, 1 MiB per line, 100,000 alerts and two minutes. Private temporary input copies are removed on normal exit. For deliberately checksum-free synthetic fixtures only, add `--synthetic-checksums`. The development check `python3 tools/upstream_replay.py` uses the local 8.0.8 corpus and both fixture sets. This workstation comparison is independent of both the standalone matcher and the private Heavy child. This operation never activates rules or records traffic in Wirehound.

The live FreeBSD reader requests 512 KiB from BPF and normally rotates four blocks (up to 2 MiB). Sampled nDPI rotates eight blocks (up to 4 MiB). Full capture rotates 16 blocks (up to 8 MiB). The reader wakes for a full block or drains partial blocks every 50 ms. Sampled nDPI and full capture shorten that interval to 8 ms for one second after a block reaches one eighth of its capacity. A full queue applies backpressure. Check the cumulative kernel counter even if application drops are zero. Captured prefixes are cleared after processing.

### Isolated appliance test

Use only a throwaway, disconnected copy of the lab image after the package lifecycle test, containing its three synthetic alerts and retained example configuration. Never run the soak scripts on a router in service. Copy both files named `soak-test.*` from packaging/opnsense into one directory on the guest and supply the authenticated package digest as the sole argument to `WIREHOUND_DISPOSABLE_VM=yes sh soak-test.sh`. The script expects the matching lab package in /root. It installs and removes the package and temporarily replaces the fixture interface. Discard the overlay after gathering results, especially on failure.

The current generator retains every planned packet but recovers at most 20 milliseconds per 200-millisecond tick to avoid accumulating an unbounded catch-up burst. It records late ticks and the longest delay. Each phase must still finish within 5% of the target duration with exact counts and zero reported drops. The guest generates two UDP streams across a private Ethernet pair into an isolated network stack. Over two 30-minute runs the load is 300 packets/s at 710 IP bytes each. The test reads each dashboard layout in rotation, checks exact packet and byte totals, verifies reported drops and sampled resident memory, restarts the service and checks SQLite integrity and retained alerts. After the hour, use the same test with `rates` after the package digest. It checks installed root ownership and uses a different synthetic peer with four UDP sockets, first at 420 packets/s for 120 seconds with 506 IP bytes per packet and then at 560 packets/s for 60 seconds with 636 IP bytes per packet. Check actual rate as well as the totals. A slow generator fails the rate check even with perfect accounting. These two phases approximate a short aggregate sample and cannot establish line-rate capacity. Use the separate `burst` argument for 30 batches of 1,200 packets spaced four seconds apart. The harness uses the saved loopback port when configured and requires inspection enabled. Run the 30-day replay separately with `WIREHOUND_TEST_RETENTION=month go test -count=1 -run '^TestMonthOfRetention$' ./internal/store`. The Heavy horizon test runs in the normal suite. Injected time tests expiry boundaries. Physical device endurance, peak load and storage latency require separate measurements.

For the original high-alert test, keep both plugins enabled and move the saved guest fixture list out of the data directory while stopped so the 427 bundled rules load. Pass `alerts` after the package digest. Only the disposable Ethernet pair uses deferred checksums. Require 50400 occurrences across one or two five-minute groups for UDP checksum rule 2200075 alongside exactly 50400 packets and 25502400 IP bytes, zero losses and the normal rate and memory checks. The test also requests the guest login page over loopback without credentials. At least six samples must all return the form in under five seconds each. This measures local management availability, not external reachability or forwarding latency.

### What can affect the gateway

The forwarding path remains LAN ↔ OPNsense firewall and routing ↔ WAN. A read-only, locked BPF device supplies copies to Wirehound. After setup the collector drops to the service account. Suricata receives copied frames through a pipe. Neither its alerts nor Athar service labels are sent to the firewall as actions. The private web interface listens on loopback. Use an SSH tunnel for dashboard access. OPNsense management has its own listener.

- **Monitoring stops.** Traffic forwarding has no dependency on the collector. New observations stop. If the analysis queues fill, coverage can be incomplete. Check the loss counters.
- **The appliance runs short of resources.** Heavy shares CPU, memory, filesystem and disk writes with the firewall. The 192 MiB Go target is soft and excludes the child. The 2 GiB metadata budget excludes the catalog, installed assets, backups and other system files. Check free space for the full allocation plus operating system headroom. The application's 16 MiB emergency reserve alone is inadequate for operating system maintenance.
- **Package changes.** Privileged hooks restart configd and refresh plugin configuration. Administrative actions can briefly be unavailable. The first-install watchdog checks the Wirehound page and service locally and rolls back an unconfirmed trial after about five minutes. It cannot detect every LAN failure, restore an unresponsive operating system or recover a failed disk. Historical data and the service account can remain after removal.
- **Lower-risk first use.** Once the checks below pass, start without boot persistence or enabled plugins. Confirm gateway access from another device. For the smallest capture window, clear **Allow Wirehound plugins** after the trial. Enable passive Athar and then Suricata separately while observing performance. If physical recovery is unavailable, prefer a separate collector with a mirrored traffic feed or use offline imports.

### Supervised first trial

Before starting, keep a second management session open to the hypervisor by local IP. Check the VM console, available rollback point, included disks and how the management client reaches that address without routing or DNS. A disk-only rollback loses runtime sessions and all changes after the snapshot. Preserve a current configuration backup separately. A reboot by itself does not remove an installed package.

Use the first-install watchdog only with a verified package. Keep boot persistence off. During the default five-minute window or the extended supervised trial, test local management, LAN routing and DNS from an independent client. If any check fails, explicitly abort or let the trial revert. Confirmation ends automatic rollback. Use the heartbeat mode from the start for the one-hour trial. Prefer the core alone first, then test each optional engine separately. Run the high-alert generator only on a disposable machine. Never replay synthetic overload traffic on the live gateway.

### Live change prerequisites

Keep the appliance untouched if a gate is open. Verify independent management access from a client able to reach the hypervisor or console during a routing outage. Verify that an off-appliance backup can be restored in isolation with the correct interface mapping and firmware. A virtual NIC alone does not establish access to a snapshot. Confirm the package and service paths, service account and group, boot marker, trial directory, BPF availability, storage and listener again immediately before a change. Keep the LAN selection private. Do not enable boot startup during a trial. Record a baseline for routing, local DNS, gateway management, CPU, disk and memory from a separate client. If any check regresses, abort the trial and verify recovery from that client. If the OS or supervisor is unresponsive, use the independent recovery path.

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

**Settings → VPN clients** accepts up to 16 private IPv4 prefixes from /16 to /32. Enter separate tunnel networks outside the monitored LAN. The board uses recent incoming traffic on the visible peer page. A client card shows the observed address. A port hint at the gateway is marked possible. Hidden or translated tunnel addresses and idle sessions cannot be recovered from traffic.

The default Heavy dashboard cadence is ten seconds unless a saved preference overrides it. Full summaries run at most once every 30 seconds during regular diagram polling. Investigate uses the dashboard’s investigation panel to request only recent transfers and attribution evidence. Its selected time and search stay in the tab link. The live view refreshes once per minute. Fixed flow windows use on-demand summary scans. Country outlines show approximate IP country when available. Network owner registration does not establish the endpoint location.

### Alert management

**Alerts** shows security events, country matches and privacy findings together. The live inbox shows the latest 100 per list independently of the one-minute traffic view. Explicit historical ranges still apply. The badge counts displayed items, including previously seen ones. Delivery history is in **Settings → Alert settings**.

**Unfriendly country watch** starts empty. Select countries in Alert settings. The interface monitor groups repeated matches by country, direction, endpoints, scope, transport and remote port in five-minute buckets. Unknown locations and LAN-only traffic are excluded. Saved IP labels survive device changes. Previous address-change events follow normal history retention.

**Investigate** opens a selectable flow table. Imported alerts may have only approximate time and endpoint matches. The traffic view cannot reconstruct expired packets or decrypt traffic. The Flows protocol picker includes observed labels and port hints for the current page.

**Internet trend** updates both Internet traffic and the map. On a direct monitor with one-minute summaries, long unfiltered views reuse retained device, service and peer totals. The map can infer countries again from the offline address database. Older summaries omit transport, packet and timing details. Missing or bounded details are labelled.

On the shared LAN dashboard, open **Settings → Alert settings → Privacy rules**. When the server role permits policy management, anyone on the allowed subnet can preview or apply up to 16 rules to the latest 1,000 retained events. Each run evaluates the current selection of rules on demand. The checks cover the live dataset regardless of dashboard filters. Applying saves local revisions and findings. External delivery is unavailable here. The authenticated console retains its separate full dataset evaluation. With packet matching enabled, open Suricata rules to inspect, edit, validate and replace the current rules. Applications only leaves packet matching disabled. In shared HTTP and HTTPS modes, every allowed dashboard user can configure available plugins, packet rules and online updates. Keep the dashboard on a trusted network. Packet recordings and raw exports stay restricted.

**Settings → Internet updates** starts with all sources off on a new installation. Offline imports and one-time approvals never turn schedules on. Use Application Intelligence to import a Wirehound JSON export, Detection data to load an original DROP IPv4 file, and Suricata packet rules to import compatible rules when inspection is running.

Enabling an app or reputation schedule wakes the hourly worker. It checks V2Fly via codeload.github.com every seven days with Applications enabled, and Spamhaus DROP IPv4 via www.spamhaus.org daily. A DROP copy saved within the last day defers that check. These are elapsed intervals, independent of local time zones. Each automatic attempt is recorded before contact, including failures, and survives a restart. Reopen Settings to see the most recent result. Turning off a schedule leaves local data in place. An in-flight request may finish. Requests use fixed HTTPS sources without redirects and send no observed traffic. A failed validation keeps the last working copy. The community catalog preserves custom rules. DROP affects reputation matching only. Signed packet updates have an independent opt-in. Signed directories require a configured publisher.

#### Optional scheduled packet rules

This affects only the Wirehound packet matcher or its private Suricata engine. It never changes the separate OPNsense IDS. Applications only does not enable packet rules.

1. Choose a maintained rules publisher you trust. Verify the signing key independently. In Wirehound’s data directory create a regular file named `rule-source.json` with the following structure. The example URL is deliberately unusable.

   ```json
   {"URL":"https://publisher.invalid/active.rules","PublicKey":"REPLACE_WITH_64_HEX_DIGITS"}
   ```

2. The publisher must provide a complete supported ruleset beginning with `# Wirehound rules v1 1` on its own line. Increment the final positive integer for each revision. Sign the complete file with `wirehound sign PRIVATE active.rules active.rules.sig` on the publisher's workstation. Serve both files over HTTPS. The private key must never be placed on the collector.
3. In **Settings → Internet updates**, review the publisher address and enable daily signed updates. Only the fixed URL and its adjacent `.sig` file are requested. The publisher sees the public IP address. Redirects, credentials, query strings, invalid signatures and replayed revisions are rejected. Changing the URL or key requires fresh consent.
4. The scheduler checks hourly and attempts a download when 24 hours have elapsed since the previous attempt. The engine validates a full replacement before activation. Disable the schedule before editing or removing rules manually. To restore a known-good ruleset, disable the schedule and import the saved copy. A standard unsigned upstream URL cannot be used directly.

The dashboard’s **Refresh now** button requests a single update even while paused. On a phone, tap the clock to choose the interval. Investigate uses the dashboard’s investigation panel to request only recent transfers and attribution evidence. Its selected time and search stay in the tab link. The live view refreshes once per minute and keeps the current tab and draft search.

## Wirehound Learn

Wirehound Learn is built into the dashboard. Training and prediction require a live interface. Applications adds domain rules and category labels for training. Under **Settings → Wirehound Learn**, train once or import a trusted [activity model](../contracts/activity-model.schema.json). Training builds on previous checks. Import replaces the model and clears local training history. Export the previous model first if you want to switch back. **Clear learning** deletes the local model and its evidence. Anyone with dashboard configuration access can do this. Import validates structure and counts but cannot authenticate the author's measurements.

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

On OpenWrt, accelerated byte increases are an independent cross-check, never a second flow source. The monitor retains up to 2,048 TCP or UDP tuples between snapshots, scanning at most 8,192 rows or 2 MiB in a separate worker. Oversized or ambiguous snapshots invalidate the baseline. No new traffic history or per-flow writes are needed. A warning appears when accelerated flows are visible. Two successive intervals exceeding all captured IP bytes by over 25% plus 1 MiB trigger a stronger discrepancy warning. Smaller losses can go unnoticed. On FreeBSD the dashboard reports capture and queue losses since startup. Linux connection counters do not apply there.

OpenWrt retains a longer prefix only for selected opening packets and DNS. The nDPI reader on supported hosts gives delayed opening packets a second chance while protecting the last eighth of its queue for new flows. Its sample and queue limits stay unchanged. No network request is needed to identify a flow. In Flows, Observed refers to a visible HTTP Host, TLS SNI or QUIC SNI. Probable labels use DNS. Classified indicates nDPI. Assigned indicates a local rule. Reported indicates Suricata. Unverified means the original method was unavailable. Activity estimates never raise identity confidence.

## Alert cards and optional phone notifications

Open **Alerts → Security & device changes**. An alert from Suricata uses the same card and review actions as a device alert. Select **Investigate** for matching retained flows. An alert from another IDS may have only approximate matches. A rule match alone cannot confirm a compromise. Country alerts group multiple occurrences. Separate privacy checks appear in **Privacy findings**.

On the [Slate 7](../packaging/openwrt/glinet/README.md), use a private HTTPS webhook for a minute digest of inbox events, including Suricata. The JSON contains `Key`, `Mode`, `Count` and `Severity`. Deduplicate on `Key`. The digest does not send visited sites, device names, packet contents or signature text. Delivery is best effort. Enable sending again after Wirehound restarts.

For phone alerts, a small service on the LAN can translate the digest into a message such as “Wirehound · 3 alerts · highest priority 2” and [publish it to ntfy](https://docs.ntfy.sh/publish/) or a messaging bot. Keep the destination token on that service. Use a private topic with access controls. A hosted destination sends the summary outside your network. Choose a local service to keep the message on your LAN.

The general policy sender supports private webhooks and Matrix routes for configured policy events. It accepts IP literals on the private network over HTTPS, or loopback. It does not forward the entire OPNsense alert inbox to a public URL.

## Endpoint actions

Labels affect presentation. They do not rewrite DNS records or influence detection. An exact watch and a country exception can coexist. The exception affects only that country watch. Repeated ad contacts and exact watches appear in the security inbox, separately from manually evaluated privacy findings.

Firewall examples apply to outbound traffic from the computer running them. Check the address, existing rules and all sites sharing the address first. Wirehound generates text only. Linux uses [iptables or ip6tables](https://manpages.debian.org/bookworm/iptables/iptables.8.en.html). Windows uses [New-NetFirewallRule](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule) and [Remove-NetFirewallRule](https://learn.microsoft.com/en-us/powershell/module/netsecurity/remove-netfirewallrule). Copy the undo command before making a change.
