# Fixture guide

flow.schema.json describes one directional flow. Read flow.ndjson in file order. expected.json uses numeric literals for small test assertions. The HTTP boundary serialises counters as decimal strings. The first import has five unique receipts, four settled contributions, 8 upload packets and 10 download packets. The repeated observation is identical. The provisional view never modifies the settled baseline.

| Row | Effect | Settled total |
|---|---|---:|
| 1 | Start cumulative series at 600 | 600 |
| 2 | Add 400 | 1000 |
| 3 | Duplicate, skip | 1000 |
| 4 | Provisional, skip for totals | 1000 |
| 5 | Add final 500 | 1500 |
| 6 | Reverse delta 4000 | 5500 |

cases.json contains independent test recipes. Each starts from a fresh database unless its steps specify a restart or replay. overview.json is a representative result. m1.sql is the embedded schema v1 migration for a new file. Dataset authority and basis, receipt time bounds and clock flags, time indexes and the checkpoint line number extend the planning DDL. Hand-created databases from the earlier draft require a fresh directory and reimport. m2.sql adds capture indexes at version 2. openapi.json also describes the usage and export operations. Generate the synthetic M2 capture with go run ./tools/demo redirected to a local PCAP file.

Schema 3 adds scoped evidence and feed health, schema 4 adds dimension rollups and schema 5 adds policy revisions, evaluations, actions and the delivery outbox. Apply the numbered migrations in order. The application snapshots prior versions before upgrading.

Use evidence.ndjson and eve.ndjson after importing flow.ndjson. The evidence labels leave 5,500 B unchanged. policy.json projects one immediate notice and a digest of three contacts. The separate signature brings the total to four matches and two findings. privacy.json is the embedded local editor starter pack. Both policy examples work offline. See [policy fields](../docs/06-integrations.md).

Version 0.7 uses the same schema 5 database. Packet recording has a separate manifest. The Recordings, CaptureRequest and PacketPage schemas in openapi.json describe the closed segment and job formats. Use the [capture jobs guide](../docs/04-api.md) for authority, limits and expiry.

The synthetic packet-test.rules fixture targets the 12-frame capture produced by tools/signaturedemo with --pcap. Expected packet hits for SIDs 9900001 through 9900005 are 2, 4, 4, 0 and 2. Counts are independent of the 1,728 measured IP bytes. The rules are test data only.

Schema 6 adds `hits`, `first_ns`, `transport` and `service_port` to signature evidence. Existing rows represent one match with first time defaulting to `at`. Private live Suricata rows use [five-minute grouping](../docs/10-packet-rules.md), with `at` retaining the latest occurrence for ordering and retention. Use `sum(hits)` for match totals and `count(*)` for stored groups. Restore accepts schema 5 and 6 backups. Older binaries need their pre-upgrade copy.
