# Accounting and persistence

Wirehound counts settled traffic once. DNS, device labels, and alerts add context without increasing totals. SQLite stores each unsigned 64-bit counter as decimal text. Sum with exact integers to avoid rounding.

## Import one batch

1. Supply a dataset, 1–64 local CIDRs, and a regular [flow file](../contracts/flow.schema.json). The local networks stay fixed. The first committed record fixes the accounting source and byte basis. Use unsampled records.
2. The importer parses a private, unlinked snapshot. Its SHA-256 digest identifies the resume position. Validation errors roll back the current batch and preserve earlier commits. A corrected file restarts at byte zero.
3. Each observation has a receipt. Replaying the same ID and data adds nothing. A conflicting reuse fails. A new source epoch starts a distinct series.
4. Compare upload and download separately. Internal and unresolved transfers stay outside Internet rankings. Queries use event end times from the inclusive start to the exclusive end.

| Observation | Effect on settled totals |
|---|---|
| Provisional | Receipt only |
| Delta | Add the stated values once |
| Cumulative | Add the increase since the last valid sample. Count the first value only with a known zero origin. |
| Counter decrease, conflicting same-time sample, or update to a closed series | Quarantine the sample |

## Implemented limits and interpretation

- **File** — Nonempty, at most 64 MiB or a quarter of the metadata budget, whichever is smaller. Each line including newline fits 64 KiB.
- **Batch** — Up to 128 records, the profile queue limits, or 250 ms, whichever comes first. Commits pause reading. Reserve at least 16 MiB free beyond staging space.
- **Time** — UTC ending in `Z`, up to nine fractional digits, representable as signed 64-bit Unix nanoseconds. Ports apply to TCP, UDP, DCCP, and SCTP.
- **Coverage** — A missing baseline, quarantined sample, unresolved direction, or early arrival can mark an interval partial. Complete input alone cannot prove all traffic was captured.
- **Identity** — The settled device count uses distinct scoped local addresses. One device can change addresses. The selector lists up to 100 dataset names in lexical order.

## Capture indexing

Use `open` with a fresh dataset, local networks, and a regular PCAP or PCAPNG file. Keep the original file. SQLite holds frame offsets and hashes, and the reader verifies selected frames against the original. Capture datasets cannot accept flow imports.

| Limit | Maximum |
|---|---|
| File | 1 GiB, 500,000 records or blocks |
| Interfaces | 1,024 |
| Frame and block | 262,144 bytes per frame, 1 MiB block buffer |

Structural errors, storage failures, or no usable IP records abort the import. Classic PCAP supports either byte order and microsecond or nanosecond timestamps. PCAPNG uses enhanced packet blocks with interface resolution and offset. Times must fit nonnegative signed Unix nanoseconds.

Ethernet, VLAN, raw IP, and Linux cooked links are supported. Scope includes interface and VLAN. A truncated payload can contribute the IP header’s declared length when the original frame supports it. Fragments count individually. Unsupported, malformed, truncated, and fragmented counts may overlap and flag partial coverage across the file.

## Explicit retention

Run `wirehound compact --data-dir DIR --dataset ID` to preview cutoffs and counts. Add `--apply` only after reviewing them and backing up the directory. This permanently removes old detail, including frame locators, without changing original capture files. Cutoffs use the latest receipt time in the dataset and the selected profile. Changing profiles alone leaves existing data intact.

Each transaction handles at most 256 contributions. Older detail becomes dimension and direction buckets with exact decimal counters. Rows outside summary history expire. Time filters on summaries select bucket starts. Check the displayed resolution before interpreting partial buckets. A range wholly before the expiry boundary returns HTTP 410. Receipts remain for replay protection. Evidence, receipts, policy audit and SQLite free pages can still occupy space. Budget checks can stop intake and compaction cannot guarantee file shrinkage.

## Recording storage

`wirehound record --profile medium --data-dir DIR INPUT` is an explicit recording action. INPUT is a regular PCAP or PCAPNG file up to 1 GiB or a dash for a continuous stream on standard input. Wirehound runs without capture privileges. A separately authorised capture helper may supply the stream. Changing the profile alone never starts capture. Lite needs a positive recording.ring_mib override. Medium and Heavy supply 2 GiB and 20 GiB budgets. Only the recorder writes packet data.

Each invocation has a stream ID. Closed segments carry random IDs, interface mapping, captured time range, frame count, length and SHA-256 in a private JSON manifest. Frames rotate at the next packet crossing the specified event-time interval, before 4 MiB or 4,096 frames, and at end of stream. An idle open segment remains invisible until closure. PCAPNG enhanced packet blocks are supported. Simple and obsolete blocks count as unsupported. Wirehound does not infer unobserved upstream packet losses.

The active ring holds up to `--files` closed segments, 1–1,024, and enforces its byte ceiling on publication. A temporary segment and manifest need additional space during publication. Free space must cover staging and a 16 MiB reserve. A single writer lock is independent of SQLite. Only the manifest lists closed segments. If interrupted publication leaves an untracked segment or staging file, stop recording, compare the directory to the manifest, and move orphan files into private storage before restarting.

`wirehound ring --data-dir DIR` lists segments, oldest accessible time, unavailable IDs and the expired count. Use `pin --data-dir DIR --id ID` to retain an immutable closed segment outside rotation. All pins share a 64 MiB and 64-segment limit. Use `unpin` with the same options to return a segment to normal rotation on the next publication. Pin actions and downloads are recorded in two rotating local audit files of approximately 1 MiB each. No payload is logged.

Ring evidence never contributes bytes to accounting. A pin does not copy data off the recording volume. SQLite backups exclude raw captures, pins, the recording manifest and local export audit. Keep separately authorised incident copies if required.

## Live Internet trend

The `dashboard_minute` cache holds upload and download totals per active UTC end minute, with no endpoints or packet bodies. It excludes internal traffic, duplicates, and evidence. Its window ends at the latest active minute and covers at most 31 days or the configured history limit, whichever is shorter. No backfill occurs.

The trend endpoint returns up to 60 whole-network intervals including the current partial minute. Empty strings mean no observations. Device filters do not apply. Reselect a range to refresh or choose **Last minute** for rolling updates.

![Internet trend with Hour selected and one of 60 intervals observed](showcase/guide/trend.png)

*Only one minute has a reading in this sample. The remaining intervals have no recorded values.*

## Device display choices

Browser-only choices are separate for HTTP and HTTPS. Shared edits persist in `device-names.json` and `device-icons.json` with 1,024 entries each. Names allow 48 printable characters and 128 UTF-8 bytes. An empty name resets the choice. Keys use dataset, network scope, and an unambiguous MAC address or the IP address. Changing identity may change the key. Overrides leave observed names, traffic, and alert evidence intact.

### Live journal retention

In direct monitoring mode the metadata limit covers the database, SQLite write-ahead log and shared memory. The monitor asks SQLite to checkpoint and shrink the journal once it reaches 16 MiB or one sixteenth of the configured budget, whichever comes first. Routine maintenance waits up to 200 milliseconds for the dashboard reader slot, then falls back to a passive checkpoint. At the storage limit, Wirehound attempts a bounded checkpoint before rechecking file sizes. A genuinely exhausted budget still stops ingestion. Never remove a WAL file manually. It can contain committed history.
