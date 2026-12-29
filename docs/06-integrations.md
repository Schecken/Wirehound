# Connect a flow exporter and route alerts

Use a separate directory for each receiver. Choose one source for traffic totals. DNS, DHCP, and signature evidence add context only. See the [quickstart](quickstart.md) for a local trial.

## Example policy exercise

Use the synthetic flow, evidence, and EVE files in the quickstart. Run `rules` without `--apply` first. Expect four matches, two findings, and 5,500 traffic bytes after enrichment. A preview sends nothing.

## Run a local NetFlow v9 receiver

This loopback example accepts exporter 127.0.0.1 and observation domain 7. Repeat `--local-cidr` for each local prefix. The receiver also serves the dashboard.

```sh
./wirehound receive --data-dir ./data/receiver --dataset live --scope lan \
  --udp 127.0.0.1:2055 --exporter 127.0.0.1 --source-id 7 \
  --local-cidr 192.168.1.0/24 --listen 127.0.0.1:0
```

Use private or loopback IP literals for the listener and exporter. Sender filtering cannot authenticate UDP traffic. Isolate the feed and test with known transfers. Check receiver health for sampling, gaps, clock skew, and missing templates. Exporters must resend templates after restart.

Stop the receiver before using `evidence` or `eve` on its directory. Match the dataset, scope, and time interval. EVE accepts one alert per line with optional syslog prefixes. Evidence accepts normalised lease, DNS, tag, fingerprint, service, category, and country records. Conflicts can leave labels ambiguous.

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

Preview with `rules`, then commit with `rules --apply`. Runs above 10,000 retained events fail. Isolate a smaller dataset. Replaying the same revision skips saved matches. The dashboard accepts local rules only. Use `receive --policy FILE` for continuous evaluation.

### Send alerts

Enable `--deliver` on the receiver, or stop it and run `dispatch --data-dir DIR --policy FILE --apply` for up to 64 due items. Test with a disposable destination first.

| Channel | Request |
|---|---|
| Webhook | POST JSON with key, mode, count, and severity |
| Matrix | PUT text in a JSON message, with the transaction key appended to the room send URL |
| ntfy | POST plain text with count and severity |

Use a private or loopback IP literal and HTTPS. Only loopback permits HTTP. Public ntfy.sh, hostnames, and redirects are rejected. Environment proxies are ignored. Use `TokenEnv` for a bearer token. Keep secrets out of URLs, files, and logs. Deduplicate on `Idempotency-Key`.

![Delivery history showing no queued deliveries](showcase/guide/delivery.png)

*Check Settings → Notifications for delivery attempts. A local finding can exist with an empty queue.*

Routes support immediate and daily digest modes, IANA Zone, QuietStart and QuietEnd in whole hours, MinimumSeverity and optional Urgent and Recovery flags. After five failed attempts, use `retry --data-dir DIR --id DELIVERY_ID` to requeue an exhausted item. An expired lease is reclaimable. The dashboard and `action --data-dir DIR --id FINDING_ID --state resolved` update the audit history. A configured recovery follows a previously sent immediate notification.
