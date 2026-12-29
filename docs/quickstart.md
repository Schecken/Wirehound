# Wirehound quickstart

For a source checkout, build with the Go toolchain specified in go.mod. Run `go build -trimpath -buildvcs=false -o wirehound ./cmd/wirehound`.

## First run

From the source root or unpacked archive, run as an ordinary user in a private directory. Use a fresh data directory.

**FreeBSD Heavy bundle?** It ships with plugins instead of the sample `contracts/` directory. For the demo, use the standard archive or the matching source checkout. For live monitoring, skip to [Independent Heavy monitor](#independent-heavy-monitor--freebsd-amd64).

```sh
./wirehound version
./wirehound doctor --data-dir ./data
./wirehound import --data-dir ./data --dataset demo --local-cidr 192.168.1.0/24 contracts/flow.ndjson
./wirehound evidence --data-dir ./data --dataset demo contracts/evidence.ndjson
./wirehound eve --data-dir ./data --dataset demo contracts/eve.ndjson
./wirehound rules --data-dir ./data --dataset demo --policy contracts/policy.json --apply
./wirehound serve --data-dir ./data --listen 127.0.0.1:0
```

Open the printed address and enter the one-time code. Expect 5,500 bytes for Test TV and two findings. Press Ctrl+C to stop. Each launch prints a new code.

![Demo Overview showing Test TV, 5.5 KB of Internet traffic, and an empty map](showcase/guide/first-run.png)

*Check the total before exploring. The sample has no country data, so the map stays blank.*

## Captures

Use only authorised files. Stop the dashboard before importing accounting data. Replace the example prefix with the local network represented in the file.

```sh
./wirehound open --data-dir ./data --dataset packets --local-cidr 192.168.1.0/24 sample.pcap
./wirehound record --profile medium --data-dir ./data --segment 1m --files 32 sample.pcap
./wirehound serve --profile medium --data-dir ./data --listen 127.0.0.1:0 --allow-ring-export
```

`open` imports totals linked to the original file. `record` saves packet evidence separately and rotates unpinned segments. Use `-` for PCAP on standard input. Inspect closed segments under **Recordings**. Raw downloads require `--allow-ring-export`. Optional TShark decoding requires a trusted local installation and a positive decoder job limit.

## Safe upgrade

Stop Wirehound. Keep the previous executable, original data, configuration, credentials, and external captures. Copy daily report folders (`days-*`) separately. Backups contain private addresses and paths. Use a trusted snapshot and an unused restore directory. Checksums alone cannot establish who made a backup.

Use the same profile and configuration as the running service. This example includes the sample policy. Omit `--policy contracts/policy.json` if unused.

```sh
./wirehound backup --data-dir ./data --policy contracts/policy.json ./snapshot
./wirehound restore --data-dir ./restored ./snapshot
./wirehound serve --data-dir ./restored --config ./restored/wirehound.toml --listen 127.0.0.1:0
```

Compare totals, labels, and delivery history. Delivery stays paused. Stop the restored server and run `./wirehound resume-delivery --data-dir ./restored` to count pending items. Review routes and retries before adding `--apply`. Sending requires a separate delivery command.

To roll back, stop the new process and start the previous executable with its untouched data.

## Independent Heavy monitor · FreeBSD amd64

Direct monitoring needs no NetFlow exporter. Use a disposable FreeBSD test system, a dedicated non-root `wirehound` account, and a private, empty data directory owned by that account. Substitute your Ethernet interface and LAN prefix. Start as root to open BPF. Wirehound drops privileges before reading traffic.

```sh
GOMEMLIMIT=192MiB GOMAXPROCS=2 ./wirehound monitor --profile heavy \
  --interface em0 --local-cidr 192.0.2.0/24 --dataset live --scope lan \
  --uid "$(id -u wirehound)" --gid "$(id -g wirehound)" \
  --data-dir /var/db/wirehound --listen 127.0.0.1:8787 --packet-rules
```

Use the [SSH tunnel below](#same-host-opnsense-trial--freebsd-amd64) for remote access. Ctrl+C stops this foreground process. Standalone Heavy defaults to 4 GiB of metadata, the OPNsense package to 2 GiB. Check disk space first. Back up and stop one collector before switching to another.

## Same-host OPNsense trial · FreeBSD amd64

For NetFlow without a plugin or boot service, test on a spare appliance. Use a dedicated unprivileged account and private persistent storage. Check memory and sustained writes. Leave recording and delivery off.

Choose a UDP port unused by Insight. Substitute your LAN prefix, exporter address, and observation domain (`--source-id`).

```sh
umask 077
./wirehound receive --profile lite --data-dir ./live-data --dataset live --scope lan \
  --udp 127.0.0.1:12055 --exporter 127.0.0.1 --source-id 0 \
  --local-cidr 192.168.1.0/24 --listen 127.0.0.1:8787
```

In **Reporting → NetFlow**, select version 9 and one LAN observation point covering both directions. Keep any Insight destination and add `127.0.0.1:12055`. Avoid counting both LAN and WAN copies. Verify the exporter and source ID, wait for a template, then compare a known upload and download.

On your workstation, replace the SSH account and host.

```sh
ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 USER@FIREWALL
```

Open http://127.0.0.1:8787/ with the printed code. Use matching ports for origin checks. Keep WAN access closed. To undo the trial, remove the added NetFlow destination, stop Wirehound, and close the tunnel.

## Detection data

Under **Settings → Updates → Detection data**, import trusted lists or rules.

- **Spamhaus DROP IPv4** · Import the original JSON offline or review the one-time HTTPS download. The publisher sees your public IP. No traffic history is sent. Failed replacements leave the previous list intact. Check the latest 100 transfers for matches.
- **Packet rules** · Test with `./wirehound check-rules --local-cidr 192.0.2.0/24 contracts/packet-test.rules`. Append a capture path to count matching signatures. The embedded matcher supports a subset of Suricata syntax. All matching is passive.
- **Athar** · Signed fingerprints use readable HTTP responses. NetFlow lacks this evidence. See `contracts/passive-example.yaml`.

## Offline publisher and setup

1. Run `./wirehound keygen NEW_PRIVATE_DIRECTORY` on a trusted workstation. Keep the private key there. Copy only `updates.json` to the monitor data directory with owner-only permissions.
2. Sign a sample with `./wirehound sign-directory NEW_PRIVATE_DIRECTORY/private contracts/directory-example.json sample.signed.json`. Import the signed file under **Detection data**. Keep online updates disabled for offline use.
3. For detached package signatures use `./wirehound verify TRUSTED_PUBLIC_KEY FILE FILE.sig`. Verify the public key independently.

## Choose an alert source

In **Settings → Advanced → Intrusion detection**, choose one source per network. Restart the service after changing its listening port or capture mode. Device and upload watches work independently.

### Receive from a local IDS

On any platform running the live collector, add `--eve-syslog-port 5514` to the existing `receive` command. The FreeBSD `monitor` command accepts the same flag. Use a valid dataset and scope. Omit the flag to turn off reception. On OPNsense the equivalent switch is **Services → Wirehound → Receive local Suricata alerts**. Apply to restart Wirehound.

Configure the existing sender separately. Forward one Suricata EVE alert JSON object per UDP datagram to **127.0.0.1 port 5514**. A syslog prefix up to 512 bytes is accepted. For OPNsense see [EVE syslog and logging targets](https://docs.opnsense.org/manual/ips.html). Verify the listener address and saved count in Settings. Check **Alerts** for **External IDS**. Keep rule editing in the source IDS. No access to its private log is needed.

Use a trusted local host. UDP can lose events and cannot authenticate local senders. The listener discards malformed and non-alert messages, records over 32 KiB and timestamps older than 24 hours or more than five minutes ahead. At most 128 events are submitted per half second. Counters restart with the process. No raw packets or additional traffic bytes are stored by this input. Remote-only sensors need a separate trusted relay on the collector or an offline EVE import.

### Install an independent engine

On FreeBSD amd64 unpack the **Heavy** archive with its adjacent `plugins/` directory intact. Follow the interface and service account steps in [Independent Heavy monitor](#independent-heavy-monitor--freebsd-amd64). Replace `--packet-rules` in that example with `--plugin-dir bundled`. Omit `--apps-only` and `--apps-ndpi` for full capture. On OPNsense select **All plugins** instead. Do not enable a second engine for the same traffic unless you intend to compare detections.

1. Open **Settings → Advanced → Intrusion detection → Install in plugin manager**. Select **Install**, confirm, then **Enable**. Use **Choose .whp** for a compatible offline package if needed.
2. Open **Manage rules**. Import a trusted local rules file or choose **Edit current rules**. Search by message or SID, save a copy, edit and review. A successful replacement resets stream state. A validation failure keeps the previous rules.
3. **Update schedule** links to Internet updates. Daily signature updates require a trusted signed publisher. They replace the list, so save local edits first. Leave updates off to stay offline.
4. Monitor CPU, memory and capture drops under load. Disable the plugin to stop the engine and keep settings. Return to sampled capture at the service level to reduce capture overhead.

Linux and macOS can use an existing local Suricata sender with the receiver or import EVE files. The bundled full packet engine targets FreeBSD amd64.

## Optional dashboard password

Pass the password to `./wirehound dashboard-verifier` on standard input. Keep it out of command arguments and shell history. Save the verifier in a regular service-owned file with mode 600.

Set `WIREHOUND_HTTPS_LAN` to the local address and prefix, `WIREHOUND_LAN_MODE=password`, and `WIREHOUND_VERIFIER_FILE` to that absolute file path when starting the service. The listener uses HTTPS and a local certificate. Trust that certificate on your devices before using it. Leave the mode unset to retain your existing access configuration. Losing the verifier requires setting a new password locally.

On OPNsense, open Services → Wirehound, choose **HTTPS · dashboard password**, enter at least 12 characters and apply. Leave the password blank on later saves to keep it. This password is separate from the OPNsense login. The option starts off and does not change existing LAN permissions until selected.
