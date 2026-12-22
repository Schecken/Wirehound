# Household deployment and policy design

For a single-host trial see the [Lite loopback instructions](quickstart.md). Medium on a separate Unix host remains an option. Establish a source register with installed versions, exported fields, time quality, interface, observation scope, authority, measured delay and known blind spots. Keep gateway enforcement independent. Work against sanitised samples until live integration is requested.

| Feed | Ownership | First proof |
|---|---|---|
| OPNsense NetFlow v9 | Candidate accounting authority | Compare known IPv4 and IPv6 transfers in both directions with a reference. Test a long flow and template refresh |
| Suricata EVE | Signature findings | Replay a benign example and verify original signature, action and verdict survive |
| Client DNS and DHCP | Evidence and address bindings | Test two devices sharing a destination, lease reassignment and TTL expiry |
| ntopng or classifier | Optional labels | Verify maintainable export, classifier confidence and unchanged accounting totals |
| Imported or recorded PCAP | Offline data or attached evidence | Confirm overlap and source identity before linking. Missing bytes remain unavailable |

## Example policy exercise

Create a test TV with tag local-only. Observe three outgoing attempts at minutes 0, 3 and 8. Group by policy, device and destination for ten minutes. Configure a one-hour cooldown and daily digest. A dry run previews three matches, one finding, one immediate delivery and a digest count of three. It never contacts a provider. Repeat with a fake live transport. Expect one priority delivery plus the digest. A firewall rejection remains an attempt. A simultaneous signature event retains its own finding.

Require provenance, rule revision, direction, coverage, evidence and outcome per evaluation. Use insufficient evidence for missing inputs. Route only after commit. Verify Matrix or SMTP plus ntfy or webhook using disposable test destinations. Default to a short device label, reason and authenticated link. Keep notification bodies and secrets out of routine logs.

## Running 0.5 locally

Use a dedicated directory per running instance. The receiver owns its database and starts the dashboard. This loopback example accepts one exporter IP and observation domain. Repeat the CIDR flag for additional local prefixes.

```sh
./bin/wirehound receive --data-dir ./data/receiver --dataset live --scope lan \
  --udp 127.0.0.1:2055 --exporter 127.0.0.1 --source-id 7 \
  --local-cidr 192.0.2.0/24 --listen 127.0.0.1:0
```

Both bind and exporter must be loopback or private IP literals. The sender filter provides no cryptographic authentication. Keep independent exporters and imported datasets separate. Check receiver health for missing templates, sampling, sequence gaps and clock skew before interpreting totals. Templates are held in memory and must be refreshed after restart. Use the development check in [verification](../CONTRIBUTING.md) for an isolated sender and disposable destinations.

Stop the receiver to import local evidence with the commands in the [README](../README.md), substituting the correct directory, scope and dataset. EVE accepts line-delimited alerts with optional syslog prefixes. The evidence input takes normalised lease, DNS, tag, fingerprint, service, category and country records. Preserve the observation interval and method. Conflicting labels stay ambiguous. No router connection, vendor API or online classification is required.

## Policy files and delivery

Copy contracts/policy.json into a private directory before editing. Use unique rule IDs and increment Revision after changing a saved rule. Rules accept Scope, Device and Tag selectors. Severity runs from 1 to 5. WindowMinutes groups findings and CooldownMinutes controls immediate notifications. Enabled rules can select named Routes.

| Kind | Condition or parameter |
|---|---|
| signature | Imported EVE signature |
| local-only | Upload by a device tagged local-only |
| tracker | Value is a DNS suffix matched at a label boundary |
| resolver | Value is the expected resolver address on port 53 |
| cleartext | Value is the disallowed service label |
| upload | Threshold in bytes over WindowMinutes |
| new-device, new-service | First observation after LearningMinutes |

Use `rules` for a preview, then `rules --apply` to commit. Each evaluation reads up to 10,000 retained events and rejects a larger dataset. Compact or isolate data before hitting the limit. Replaying the same revision skips recorded matches. The browser editor operates on the whole selected dataset and accepts local rules only. Save a private file separately for continuous evaluation with `receive --policy FILE`.

Live delivery requires an additional `--deliver` on receive or a separate `dispatch --data-dir DIR --policy FILE --apply` while the receiver is stopped. The latter attempts up to 64 due items. Webhooks use POST. Matrix uses PUT with the transaction key appended to the room send URL. Use a private or loopback IP literal with HTTPS. Plain HTTP is limited to loopback. Hostnames and public addresses are rejected at delivery. Environment proxies are ignored. Redirects are disabled. TokenEnv names a bearer-token environment variable. Keep secrets out of URLs, logs and policy files. The payload contains severity, mode and count. Webhooks also receive the logical delivery key. Providers should deduplicate by key after uncertain outcomes.

Routes support immediate and daily digest modes, IANA Zone, QuietStart and QuietEnd in whole hours, MinimumSeverity and optional Urgent and Recovery flags. After five failed attempts, use `retry --data-dir DIR --id DELIVERY_ID` to requeue an exhausted item. An expired lease is reclaimable. The dashboard and `action --data-dir DIR --id FINDING_ID --state resolved` update the audit history. A configured recovery follows a previously sent immediate notification.
