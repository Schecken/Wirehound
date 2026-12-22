# Accounting and persistence

Use contracts/m1.sql as the initial migration model. Set foreign keys on every connection. Enable WAL outside the migration transaction. Check user_version before applying DDL. Store timestamps as validated Unix nanoseconds within signed 64-bit range. Keep uint64 counters as canonical decimal text and parse in Go. For the first small fixture use checked arithmetic or arbitrary precision for totals. SQLite floating point SUM on decimal text can silently round large numbers.

## Import one batch

1. Strictly decode each line using the flow schema. Bound line length and count failures by line number. Reject trailing JSON, incompatible families, integer overflow, negative durations and dataset mismatches. The schema permits some values requiring semantic checks. A received time earlier than event time signals clock uncertainty.
2. Begin a writer transaction. Require one authoritative source, one basis and unsampled observations in M1. Reject unsupported mixes explicitly. Canonicalise the record and hash it without unstable receiver arrival metadata. A matching receipt and hash is a no-op. A reused identity with a different hash is an error, leave the original intact.
3. Derive direction using the dataset's local CIDRs. Keep internal or unresolved transfers separate. A directed series key encodes source, epoch, scope, interface, VLAN, generation, endpoints, transport, ports and basis without ambiguous concatenation.
4. Provisional records get a receipt and no settled change. Delta contributes the stated values once. Cumulative contributes the difference from its last valid sample, including only a zero-origin first value. An unknown initial baseline contributes zero. Quarantine a decreasing counter, conflicting same-time snapshot or closed-series update. A new epoch creates a new series. Record incomplete coverage.
5. Insert the receipt before dependent contributions. Save the checkpoint for that file digest and update dataset revision only on changed state. Commit all mutations together. If validation fails, roll back the current batch, report the offending line and keep previous commits. Fixture batches fit in one transaction.
6. Query upload and download independently. For M1 all external bytes are Unknown domain and Unlocated. Query on event end time with an inclusive start and exclusive end. Mixed coverage must be visible. Later introduce rollups and evidence revisions before increasing volume.

A full replay test must exercise receipt deduplication as well as checkpoint resume. In a test harness feed the same observations again from offset zero, then repeat in another dataset with remapped dataset IDs.

## Implemented limits and interpretation

- M1 takes a private, unlinked snapshot before parsing. The input must be a nonempty regular file no larger than the smaller of 64 MiB and one quarter of the metadata budget. Each line including any newline is limited to 64 KiB. The snapshot is hashed with SHA-256. Failed imports keep earlier committed batches. Corrected input with a different digest starts at offset zero and reuses original receipts.
- The synchronous reader pauses during every commit. A batch stops at 128 rows, the profile queue record or byte limit, or 250 ms on the injected clock, whichever comes first. The storage check reserves 16 MiB free and checks database, WAL and shared memory sizes with 512 KiB headroom before writes. This is a preflight check. Hard quotas, pruning, large-file handling and summary rollups are later work.
- UTC times require a trailing Z, at most nine fractional digits and a signed 64-bit Unix nanosecond round trip. Ports are accepted for TCP, UDP, DCCP and SCTP. Counter strings are parsed as unsigned 64-bit integers. Directional totals use arbitrary precision Go integers.
- The first committed row fixes authority and basis. The set of local networks is fixed on dataset creation. A new epoch creates a distinct series. Coverage is partial for a missing baseline, quarantined sample, unresolved direction or early arrival in the requested end-time interval. A provisional observation never changes the settled series. Coverage refers to the supplied records only.
- A device count is the number of distinct scoped local addresses among settled contributions. Identity across address changes is unavailable. The first 100 dataset names in lexical order appear in the selector. The API accepts any existing ID.

## M2 capture indexing

The open command accepts a fresh dataset, one or more local networks and a regular file. Capture datasets cannot take additional flow imports. A version 1 store gets a private rollback snapshot with SQLite quick_check before the additive version 2 migration. The profile-independent schema keeps packet metadata and SHA-256 digests alongside the source path, with payloads in the original file.

- The reader limits a capture to 1 GiB, 500,000 records or blocks, 1,024 interface declarations, 262,144 bytes per frame and a 1 MiB block buffer. It streams into one transaction. Any structural or storage error aborts the import. No usable IP records yields a diagnostic instead of an empty dataset.
- Classic PCAP supports either byte order and microsecond or nanosecond timestamps. PCAPNG uses section byte order and interface resolution and offset for enhanced packet blocks. Timestamps must fit nonnegative signed Unix nanoseconds. Unsupported, malformed, truncated and fragmented counts are file-wide and may overlap. They flag partial coverage even in a shorter query.
- Ethernet, VLAN, raw IP and Linux cooked links are decoded. IP header lengths supply the traffic counter when the original frame length supports them. A truncated payload can therefore contribute a known IP length. Fragments are counted individually without reassembly. The first two transport fields supply ports when present on supported protocols. Offsets identify captured bytes and a hash verifies each selected frame.
- Capture scope combines interface and VLAN. Conversations use the local and remote endpoints, ports when available, and protocol across the selected interval. LAN pairs are ordered consistently. The explorer groups a LAN pair under the first endpoint and unresolved traffic under its source. Internet rankings exclude both categories.

## Explicit retention in schema 5

Run `wirehound compact --data-dir DIR --dataset ID` to preview cutoffs and counts. Add `--apply` only after reviewing them and backing up the directory. This permanently removes old detail, including frame locators, without changing original capture files. Cutoffs use the latest receipt time in the dataset and the selected profile. Changing profiles alone leaves existing data intact.

Each transaction handles at most 256 contributions. Older detail becomes dimension and direction buckets with exact decimal counters. Rows outside summary history expire. Time filters on summaries select bucket starts. Check the displayed resolution before interpreting partial buckets. A range wholly before the expiry boundary returns HTTP 410. Receipts remain for replay protection. Evidence, receipts, policy audit and SQLite free pages can still occupy space. Budget checks can stop intake and compaction cannot guarantee file shrinkage.

## Recording storage

`wirehound record --profile medium --data-dir DIR INPUT` is an explicit recording action. INPUT is a regular PCAP or PCAPNG file up to 1 GiB or a dash for a continuous stream on standard input. Wirehound runs without capture privileges. A separately authorised capture helper may supply the stream. Changing the profile alone never starts capture. Lite needs a positive recording.ring_mib override. Medium and Heavy supply 2 GiB and 20 GiB budgets. Only the recorder writes packet data.

Each invocation has a stream ID. Closed segments carry random IDs, interface mapping, captured time range, frame count, length and SHA-256 in a private JSON manifest. Frames rotate at the next packet crossing the specified event-time interval, before 4 MiB or 4,096 frames, and at end of stream. An idle open segment remains invisible until closure. PCAPNG enhanced packet blocks are supported. Simple and obsolete blocks count as unsupported. Wirehound does not infer unobserved upstream packet losses.

The active ring holds up to `--files` closed segments, 1–1,024, and enforces its byte ceiling on publication. A temporary segment and manifest need additional space during publication. Free space must cover staging and a 16 MiB reserve. A single writer lock is independent of SQLite. Only the manifest lists closed segments. If interrupted publication leaves an untracked segment or staging file, stop recording, compare the directory to the manifest, and move orphan files into private storage before restarting.

`wirehound ring --data-dir DIR` lists segments, oldest accessible time, unavailable IDs and the expired count. Use `pin --data-dir DIR --id ID` to retain an immutable closed segment outside rotation. All pins share a 64 MiB and 64-segment limit. Use `unpin` with the same options to return a segment to normal rotation on the next publication. Pin actions and downloads are recorded in two rotating local audit files of approximately 1 MiB each. No payload is logged.

Ring evidence never contributes bytes to accounting. A pin does not copy data off the recording volume. SQLite backups exclude raw captures, pins, the recording manifest and local export audit. Keep separately authorised incident copies if required.

## Live Internet trend

The optional display of longer intervals uses an automatically maintained SQLite cache, `dashboard_minute`. Each active UTC minute stores only its dataset, time and two decimal byte totals. Each accepted live Internet delta is assigned to its end minute in the accounting transaction. Internal traffic, duplicates and evidence overlays add nothing. The cache contains no endpoints or packet bodies. It never feeds accounting or extends detailed retention. The latest active minute bounds the window to the smaller of 31 days and the configured history limit. There is no backfill. Older executables ignore the additive table.

The authenticated trend endpoint returns up to 60 whole-network bins, including the current partial minute. Empty strings mean no observations. The chart excludes device and other drill-down filters. Select a range again to refresh it. Last minute returns to the rolling view.

## Device display choices

Viewer edits use local browser storage. They are separate on HTTP and HTTPS and can be cleared using the editor or browser settings. Administrator edits are stored locally in device-names.json and device-icons.json. Each file supports 1024 entries. Names allow 48 printable characters and up to 128 UTF-8 bytes. Empty resets the name. Each key hashes the dataset, network scope and a single consistent MAC address or the IP address when no unambiguous MAC is available. Changing address identity may change the key. Display overrides never change contributions, alert evidence or the observed hostname. Flow detail retains the original endpoint addresses.

### Live journal retention

In direct monitoring mode the metadata limit covers the database, SQLite write-ahead log and shared memory. The monitor asks SQLite to checkpoint and shrink the journal once it reaches 16 MiB or one sixteenth of the configured budget, whichever comes first. Routine maintenance waits up to 200 milliseconds for the dashboard reader slot, then falls back to a passive checkpoint. At the storage limit, Wirehound attempts a bounded checkpoint before rechecking file sizes. A genuinely exhausted budget still stops ingestion. Never remove a WAL file manually. It can contain committed history.
