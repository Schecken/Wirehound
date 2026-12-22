# Wirehound 1.0.0-rc.12

Use the executable for your own operating system and CPU. Linux amd64 has native test evidence. FreeBSD amd64 runs in the isolated OPNsense test guest. Linux arm64 and macOS arm64 are cross-builds. The macOS build is unsigned. An appliance needs its own validation.

## First run

Run as an ordinary user in a private directory. From the unpacked archive, use a new data directory.

```sh
./wirehound version
./wirehound doctor --data-dir ./data
./wirehound import --data-dir ./data --dataset demo --local-cidr 192.168.1.0/24 contracts/flow.ndjson
./wirehound evidence --data-dir ./data --dataset demo contracts/evidence.ndjson
./wirehound eve --data-dir ./data --dataset demo contracts/eve.ndjson
./wirehound rules --data-dir ./data --dataset demo --policy contracts/policy.json --apply
./wirehound serve --data-dir ./data --listen 127.0.0.1:0
```

Open the printed address and enter the one-time code. You should see 5,500 B for Test TV and two findings. Stop with Ctrl+C. A new launch prints a fresh code. The example never sends a notification. No package manager, network service, browser extension or decoder is required.

## Captures

Use only authorised files. Stop the dashboard before importing accounting data. Replace the example prefix with the local network represented in the file.

```sh
./wirehound open --data-dir ./data --dataset packets --local-cidr 192.0.2.0/24 sample.pcap
./wirehound record --profile medium --data-dir ./data --segment 1m --files 32 sample.pcap
./wirehound serve --profile medium --data-dir ./data --listen 127.0.0.1:0 --allow-ring-export
```

Open adds an accounting dataset with a verified link to the original. Record stores independent packet evidence and rotates old unpinned segments. Use a dash for a PCAP stream on standard input. The dashboard can read closed recordings while a separate recorder runs. Open Recordings, choose segments and inspect them. TShark is optional. Use a trusted system installation with a positive decoder job limit. Raw recording downloads require the explicit export flag.

## Safe upgrade

Stop processes and keep the old executable, data directory, configuration, credentials and external captures. Keep backups private. They include addresses and local paths. Never restore an untrusted backup. Checksums detect accidental damage and are not signatures.

```sh
./wirehound backup --data-dir ./data --policy contracts/policy.json ./snapshot
./wirehound restore --data-dir ./restored ./snapshot
./wirehound serve --data-dir ./restored --config ./restored/wirehound.toml --listen 127.0.0.1:0
```

Use the same profile and configuration flags at backup as in normal operation. A backup includes the policy file only if provided. Saved packet rules, publisher settings, reputation and signed directory files are included when present. Keep signing keys outside it. Check totals, labels and delivery history after restore. Delivery stays paused. Stop the server and use `./wirehound resume-delivery --data-dir ./restored` for the pending count. Add `--apply` only after checking routes, prior sends and retries. Sending still requires a separate explicit delivery command. To roll back, stop the new instance and restart the old executable with its untouched original directory.

## Independent Heavy monitor · FreeBSD amd64

The FreeBSD amd64 archive contains a standalone executable. It supports direct capture without installing a plugin or configuring NetFlow. The separate experimental os-wirehound package installs the same binary and runs its monitor command against one Ethernet LAN interface. The OPNsense plugin manages installation and service lifecycle. Heavy uses the same embedded web interface as the other profiles. The appliance override selects a 2 GiB metadata budget and disables raw recording. This path requires no NetFlow configuration. Do not run both modes on the same dataset.

For a standalone trial on a disposable FreeBSD amd64 lab machine, use a dedicated non-root service account, an empty private data directory owned by that account and a verified Ethernet interface. Replace the example interface and reserved lab prefix with the intended observation point. Start as root so the binary can open BPF. It changes permanently to the supplied service UID and GID before reading traffic or opening the dashboard.

```sh
GOMEMLIMIT=192MiB GOMAXPROCS=2 ./wirehound monitor --profile heavy \
  --interface em0 --local-cidr 192.0.2.0/24 --dataset live --scope lan \
  --uid "$(id -u wirehound)" --gid "$(id -g wirehound)" \
  --data-dir /var/db/wirehound --listen 127.0.0.1:8787 --packet-rules
```

The standalone command runs in the foreground. Stop it with Ctrl+C. It does not create a boot service. Keep the printed login code private and use an SSH tunnel for remote viewing. The packaged appliance configuration caps metadata at 2 GiB. Standalone Heavy defaults to 4 GiB. Check free space and use an appropriate configuration file. Stop the standalone collector before enabling the plugin, and keep a verified backup if switching.

## Same-host OPNsense trial · FreeBSD amd64

The alternative NetFlow receiver is an experimental standalone process with an embedded dashboard. It has no OPNsense menu, installer, boot service or firmware upgrade integration. Test on a spare appliance first. Check free memory and sustained SQLite writes under actual load. Lite targets 64 MiB core RSS and 128 MiB metadata. These are budgets, not OS limits. Keep recording and delivery disabled. Use a private writable directory on persistent storage under a dedicated unprivileged account.

Start in the unpacked directory. Choose an unused UDP port distinct from Insight. The example uses a sample LAN prefix and an initial observation domain of zero.

```sh
umask 077
./wirehound receive --profile lite --data-dir ./live-data --dataset live --scope lan \
  --udp 127.0.0.1:12055 --exporter 127.0.0.1 --source-id 0 \
  --local-cidr 192.0.2.0/24 --listen 127.0.0.1:8787
```

In Reporting → NetFlow, use version 9 and a single LAN observation point with both directions represented. Add 127.0.0.1:12055 as a destination, preserving any existing Insight destination. Verify the actual exporter address and source ID. If the receiver logs an unexpected ID, verify it and restart with the matching value. Wait for a fresh template. Compare a known upload and download with the dashboard. Avoid combining WAN and LAN copies. Flow export timing determines when traffic appears.

From a trusted workstation with SSH forwarding enabled, substitute the appropriate account and host.

```sh
ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 USER@FIREWALL
```

Open http://127.0.0.1:8787/ and use the one-time code printed by Wirehound. Keep the same port at each end for origin checks. No public listener or WAN firewall rule is required. The default live view shows the trailing minute and refreshes every 15 seconds on Lite. Pause freezes the view while collection continues. A fixed end time disables refresh. To roll back, remove the added NetFlow destination, stop the process and close the tunnel.

## Detection data

In Settings → Detection data, you can import an original Spamhaus Project DROP IPv4 JSON file offline. Review internet update shows the exact destination, DNS and public IP implications before Download once. Stay offline is the default. The host sends a single HTTPS GET to https://www.spamhaus.org/drop/drop_v4.json with no traffic data, proxy or redirects. There is no automatic download. Wait an hour after saving before downloading again. Failed replacements retain the previous list. The local file preserves source metadata including copyright. A saved list can become outdated. Refresh Recent transfers to review matches among the latest 100 entries. There is no automated blocking.

In **Wirehound → Settings → Plugin manager**, install and then enable Suricata or Athar independently. Both start uninstalled. Only enabled Suricata launches an unprivileged child. It starts with bundled protocol event rules. Full Ethernet frames up to 16 KiB travel through a private in-memory pipe. No packet log is enabled. The standalone FreeBSD executable uses the embedded subset with `--packet-rules`. To use the separate Heavy bundle, replace `--packet-rules` with `--plugin-dir /absolute/path/to/plugins` under the Heavy profile and keep the catalog root-owned. No OPNsense IDS configuration is required.

Settings → Detection data accepts a trusted local rules file. A Heavy upload replaces the bundled list after validation. Removal pauses inspection across restarts. The supplied rule file is inside the installed Suricata directory. Custom rules are preserved on plugin removal. Only passive alerts are recorded, including for drop signatures. Imported rules cannot enable inline enforcement.

Run `./wirehound check-rules --local-cidr 192.0.2.0/24 contracts/packet-test.rules` to check syntax offline. Append a capture path to count matching packet SIDs. The sample rules are synthetic tests. Only single-line alert rules are supported, with IP networks, ports, ICMP type/code or up to eight positive content tests per rule. Explicit stream conditions support a bounded TCP prefix, HTTP request and response fields and UDP DNS questions. Limited ASCII pcre expressions and selected decoder events are supported. Rules cannot block traffic.

Wirehound can import EVE alerts. Signed passive Athar YAML fingerprints use plaintext HTTP response evidence unavailable from ordinary NetFlow. See contracts/passive-example.yaml for an example. No active probes run.

## Offline publisher and setup

Use `./wirehound keygen NEW_PRIVATE_DIRECTORY` on a trusted workstation. Keep the private file there. Copy only updates.json to the monitor data directory with owner-only permissions. Sign a synthetic example using `./wirehound sign-directory NEW_PRIVATE_DIRECTORY/private contracts/directory-example.json sample.signed.json`. Import the signed envelope under Detection data. The trusted key enables offline updates. Online review appears only with an optional fixed HTTPS URL in the trust file. Each request requires explicit consent and reveals the public IP to the publisher. No observed traffic is sent.

In the lab plugin, open Services → Wirehound to select the assigned LAN, choose the loopback port, set local packet matching and enable the service at boot. For manual setup use `wirehound setup /usr/local/etc/wirehound.lan` for the interactive LAN file wizard. Check the interface, CIDR and service status before creating the optional /usr/local/etc/wirehound.enabled startup marker. Keep the interface on loopback. Follow the operator guide for package verification and recovery. The standalone CLI verifies detached artifact signatures with `wirehound verify TRUSTED_PUBLIC_KEY FILE FILE.sig`.

For optional offline comparison only, a non-root operator can run `wirehound check-rules --local-cidr 192.0.2.0/24 --suricata /absolute/path/to/suricata --suricata-config /absolute/path/to/suricata.yaml trusted.rules synthetic.pcap` on a disconnected workstation with trusted stock Suricata 8 software and configuration. This creates temporary private copies of inputs and reports per-SID counts. The live monitor continues to use the embedded subset.

## Choose an alert source

Open **Settings → Intrusion detection**. Select one source per network. The dashboard shows the running service configuration. Changing the listening port or capture mode requires restarting that service. Existing Wirehound device and upload watches work independently.

### Receive from a local IDS

On any platform running the live collector, add `--eve-syslog-port 5514` to the existing `receive` command. The FreeBSD `monitor` command accepts the same flag. Use a valid dataset and scope. Omit the flag to turn off reception. On OPNsense the equivalent switch is **Services → Wirehound → Receive local Suricata alerts**. Apply to restart Wirehound.

Configure the existing sender separately. Forward one Suricata EVE alert JSON object per UDP datagram to **127.0.0.1 port 5514**. A syslog prefix up to 512 bytes is accepted. For OPNsense see [EVE syslog and logging targets](https://docs.opnsense.org/manual/ips.html). Verify the listener address and saved count in Settings. Check **Alerts** for **External IDS**. Keep rule editing in the source IDS. No access to its private log is needed.

Use a trusted local host. UDP can lose events and cannot authenticate local senders. The listener discards malformed and non-alert messages, records over 32 KiB and timestamps older than 24 hours or more than five minutes ahead. At most 128 events are submitted per half second. Counters restart with the process. No raw packets or additional traffic bytes are stored by this input. Remote-only sensors need a separate trusted relay on the collector or an offline EVE import.

### Install an independent engine

On FreeBSD amd64 unpack the **Heavy** archive with its adjacent `plugins/` directory intact. Follow the interface and service account steps in [Independent Heavy monitor](#independent-heavy-monitor--freebsd-amd64). Replace `--packet-rules` in that example with `--plugin-dir bundled`. Omit `--apps-only` and `--apps-ndpi` for full capture. On OPNsense select **All plugins** instead. Do not enable a second engine for the same traffic unless you intend to compare detections.

1. Open **Settings → Intrusion detection → Install in plugin manager**. Select **Install**, confirm, then **Enable**. Use **Choose .whp** for a compatible offline package if needed.
2. Open **Manage rules**. Import a trusted local rules file or choose **Edit current rules**. Search by message or SID, save a copy, edit and review. A successful replacement resets stream state. A validation failure keeps the previous rules.
3. **Update schedule** links to Internet updates. Daily signature updates require a trusted signed publisher. They replace the list, so save local edits first. Leave updates off to stay offline.
4. Monitor CPU, memory and capture drops under load. Disable the plugin to stop the engine and keep settings. Return to sampled capture at the service level to reduce capture overhead.

Linux and macOS can use an existing local Suricata sender with the receiver or import EVE files. The bundled full packet engine targets FreeBSD amd64.

## Optional dashboard password

The standalone application supports the same shared password screen as GL.iNet.
Generate a verifier using `wirehound dashboard-verifier` with the password on standard input. Store the output in a regular file readable only by the service account (mode 600). Avoid placing the password on the command line or in shell history.

Set `WIREHOUND_HTTPS_LAN` to the local address and prefix, `WIREHOUND_LAN_MODE=password`, and `WIREHOUND_VERIFIER_FILE` to that absolute file path when starting the service. The listener uses HTTPS and a local certificate. Trust that certificate on your devices before using it. Leave the mode unset to retain your existing access configuration. Losing the verifier requires setting a new password locally.

On OPNsense, open Services → Wirehound, choose **HTTPS · dashboard password**, enter at least 12 characters and apply. Leave the password blank on later saves to keep it. This password is separate from the OPNsense login. The option starts off and does not change existing LAN permissions until selected.
