# Wirehound
## Architecture and implementation specification · v1 draft

**Purpose** — A portable, local network monitor that answers which devices are talking to which services, how much they transfer, what changed and what evidence remains. Design approved in principle. This is the proposed engineering contract for future development. No application, performance results or compatibility certifications are included.

This specification replaces both earlier planning documents. Use it as the repository architecture reference. The accompanying TOML profiles are proposed defaults. The JSON Schema and synthetic example describe the first interface to implement. Where an example conflicts with a requirement, correct the example and record the decision.

### Reading order

- Sections 1–3 define the product, deployment and operating limits.
- Sections 4–7 define module ownership, inputs, accounting and persistence.
- Sections 8–11 specify the interface, investigation, rules and delivery.
- Sections 12–14 define release engineering, acceptance and reference material.

## 1. What the user sees

The first screen should answer an everyday question in one glance. Let the user investigate any number without losing the device, time and network context. Keep raw packet fields, rule IDs and sensor settings behind details.

**Example journey** — Choose Living Room TV and Last 24 hours. Select an upload spike, then a country on the map. Open the top domain to see its evidence and related connections. Open a privacy finding and inspect the triggering rule. Select a connection to view its packets if retained. Return to the same filtered chart. An expired recording still leaves the connection and alert available for their own retention periods.

Wirehound must remain useful with just an offline file, just exported metadata, or a complete recording setup. Source quality must travel with every result. A quiet network, a failed source and a missing capture are different states.

## 2. Profiles and operating modes

Distribute one executable per OS and CPU combination. Lite, Medium and Heavy are runtime presets in the same binary, using one database format, API, interface and rule language. A small machine can enable one advanced feature without moving up a whole tier. Profiles choose budgets. Modes describe the source of evidence.

| Proposed default | Lite | Medium | Heavy |
|---|---:|---:|---:|
| Intended workload | Occasional use, small receiver | Everyday home monitor | Sustained collection and investigations |
| Core RSS design target, MiB | 64 | 128 | 256 |
| Inbound queue, records / MiB | 512 / 2 | 2048 / 8 | 8192 / 32 |
| Metadata storage budget, MiB | 128 | 1024 | 4096 |
| Detailed history ceiling | 6 hours | 72 hours | 168 hours |
| Summary history ceiling | 7 days | 90 days | 180 days |
| Alert history ceiling | 7 days | 30 days | 90 days |
| Rollup resolution | 1 hour | 5 minutes + hourly | 1 minute + hourly |
| Screen refresh hint | 15 s | 5 s | 2 s |
| On-demand TShark jobs by default | 0 | 1 | 1 |
| Proposed packet budget when enabled | Set explicitly | 2 GiB | 20 GiB |
| Continuous packet recording | Off | Off | Off until source and storage selected |

Memory figures are targets for the core process under measured workloads. The OS, browser, helper processes and filesystem cache cost extra. Retention ends when either the age or size ceiling is reached. A 128 MiB store cannot promise six hours at arbitrary flow rates. Surface actual coverage per data type and forecast remaining time from recent write rates. A refresh hint never implies fresh source data.

| Capability | Lite | Medium | Heavy |
|---|---|---|---|
| Map, device inventory, ranked usage, search | Included | Included | Included |
| Security events, privacy rules, notification routes | Included | Included | Included |
| PCAP/PCAPNG import, basic packet tree, bytes and export | Streaming | Streaming | Streaming |
| Domain and application evidence | Supplied by sources or bundled parsers | Same, optional enrichment | Same, optional classifier |
| Advanced protocol decoding | Enable with a job budget | Available with TShark | Available with TShark |
| Packet recording | Explicit override and disk budget | Opt in | Recommended where visible |
| Historical replay and baseline rules | Within retained window | Within retained window | Within retained window |

### Modes are composable

1. **Offline** reads a capture or saved events into an isolated dataset. Use capture time for charts and rule evaluation. Disable external delivery for imports and dry runs. Do not contaminate live baselines. Open a large file by streaming records and retaining sparse seek offsets. If the original moves, show unavailable and offer relinking by verified file identity.
2. **Receiver** accepts configured flow, identity and alert feeds. Requires ordinary network reachability to the sender. Works without capture privileges. Support an explicit evidence-only attachment of an overlapping capture to live history.
3. **Recorder** adds a local capture source and bounded storage. Use a capture-capable helper with narrowly scoped permissions. A recorder may also supply accounting if explicitly selected. A separate flow export may then serve as comparison data.

**First run** defaults to Lite, loopback, a writable user-owned directory and no inbound telemetry listeners. Offer Open file, Receive data and Configure recording. Prefer Medium for the permanent household deployment. Heavy remains an opt-in resource choice.

**Configuration order** — Built-in defaults, selected profile, explicit TOML overrides, then CLI overrides. Reject unknown keys, negative budgets and unsafe paths with actionable errors. Validate before binding sockets. Persist profile-independent device labels, rules and routes in SQLite. Keep service settings and secrets separate. Expose effective values and their origin in diagnostics. A profile downgrade previews affected retention and requires an explicit cleanup action before pruning pre-existing history. Pause optional writes at the new cap until resolved. Never silently delete preserved incidents.

## 3. First deployment on the existing network

OPNsense is the internet gateway and already runs Suricata and ntopng. Its virtualisation, link speed, installed packages and mirror availability are unconfirmed. Run Wirehound Medium on a spare supported host or Proxmox guest. Keep routing and prevention independent of it.

```mermaid
flowchart TD
    G["OPNsense NetFlow v9"] --> A["Source adapters"]
    S["Suricata EVE alerts"] --> A
    D["DNS, leases and optional labels"] --> A
    A --> C["Normalise and correlate"]
    C --> W["Single SQLite writer"]
    W --> H["Dashboard and API"]
    W --> N["Notification outbox"]
    M["Optional LAN traffic copy"] --> P["Bounded packet files"]
    P --> Q["On-demand decoding"]
    Q --> H
```

- Evaluate the built-in OPNsense NetFlow v9 exporter first for both IP families. Check source templates, interface direction, counter intervals and observed device addresses. Select one accounting boundary and test both directions with a known transfer. Verify that duplicate observations across interfaces or NAT cannot inflate totals. [1,2]
- Retain Suricata as security authority. Receive the supported EVE alert output via a compatible syslog receiver or trusted local relay. Verify actual framing, facility, JSON and available fields on the installed version. Keep existing prevention behaviour. Alert counters cannot measure normal usage. [3,4]
- Use client-aware resolver data and leases where available. Evaluate ntopng as a source of application labels and a comparison meter. Upstream support does not guarantee a persistent OPNsense plugin setting. Avoid manual edits to generated configuration. [5]
- For full recording, establish LAN-side visibility before NAT. Check a virtual mirror if the relevant path traverses a virtual switch, otherwise a managed switch mirror or TAP. Verify both directions against a controlled reference. Document coverage of IPv6, Wi-Fi, guest networks, VPNs, VLANs, same-host and same-switch exchanges. A normal bridge attachment alone provides no coverage guarantee. [6]
- No mirror available? Ship receiver mode with file import. The next upgrade is a validated traffic copy or an existing capture supplied by the operator. Historical flow records cannot recreate packets.

A recorder on another host can initially supply exported capture files. Automated remote packet retrieval is a later extension with a separate authenticated protocol. Keep the first release independent of a central management server.

## 4. Implementation boundaries

Build a Go application with an embedded HTTP server, HTML templates, small local JavaScript modules, Canvas or SVG charts, embedded migrations and a local SQLite database. Use the standard Go embed package. Choose a pure Go SQLite driver after testing size, supported targets, cancellation and backup behaviour. No mandatory runtime package manager, daemon supervisor, Python, Node, Docker, cloud API or external database. [7,8]

| Suggested repository path | Responsibility and boundary |
|---|---|
| cmd/wirehound | Parse CLI, validate paths, compose services, handle shutdown and migrations |
| internal/config | Merge presets, calculate capabilities and reject inconsistent budgets |
| internal/model | Versioned domain types, typed units, source identity and validation. No I/O |
| internal/source | Separate adapters for NetFlow, EVE, DNS, leases, captures and optional classifiers |
| internal/accounting | Normalise direction, reconcile counters and issue additive or corrective contributions |
| internal/evidence | Time-bound identity, domain and service labels, confidence, geolocation and correlation |
| internal/store | SQLite writer, read queries, migrations, quotas, backups and checkpoints |
| internal/policy | Deterministic evaluation, baselines, alert state, suppressions and dry run |
| internal/delivery | Durable outbox, routing, grouping, retry and delivery history |
| internal/capture | File manifests, indexes, recorder lifecycle, bounded decoding and export |
| internal/httpapi | Authentication, request limits, shared query filters, JSON and SSE invalidations |
| web | Embedded templates, map outlines, charts, styles, accessible components and licence notices |
| testdata | Small sanitised fixtures, expected totals, fake clock and fake delivery provider |

Define small Go interfaces at consumers. A Source emits validated observations into a bounded sink. A Meter converts observations to contributions. Enrichers return label evidence and cannot write counters. The Store serialises mutations. Queries consume committed snapshots. A Decoder accepts a capture locator and limits. A Destination receives a redacted notification and delivery key. Keep dependencies pointing towards model types. Use process boundaries for optional external helpers. Avoid runtime Go plugins.

**Proposed CLI** — Running `wirehound` starts the foreground server. `wirehound open sample.pcapng` creates an offline dataset. `wirehound serve --profile medium --config wirehound.toml` starts a configured instance. `wirehound doctor` reports capabilities, file permissions, sources, clock quality, free space and optional tool versions without revealing secrets. Include config check, rules test, backup, restore and version commands. The supplied profile files are complete preset examples for the proposed parser.

## 5. Ingestion contract

Use immutable source observations and derived usage contributions. The file `contracts/flow.schema.json` covers one normalised **directional** flow record before device attribution. A bidirectional input produces two records with distinct IDs. Addresses are canonical IPv4 or IPv6 strings. UTC timestamps use RFC 3339 with fractional seconds where available. Represent large counters and source identifiers as decimal strings through browser-facing JSON. Validate time order, address families, transport constraints and integer bounds after schema validation.

Required common envelope for the other event kinds consists of schema version, kind, dataset ID, source ID, source epoch, observation ID, event time, received time and scope ID. Flow records add start and end. Keep a stable receiver ID on journal replay. Preserve producer IDs when present. Use event time for accounting and arrival time for lag. Reject unsupported major versions. Upgrades migrate saved examples explicitly.

| Kind | Additional evidence |
|---|---|
| flow | Endpoints, protocol, interval, counter kind, byte basis, bytes, packets, flow generation, optional interface and VLAN |
| lease | Network, valid interval, IP, identifier type and value, optional hostname, source reliability |
| dns | Client, resolver, query type, response code, answer records with individual owner, type, value and TTL |
| label | Target flow or candidate tuple, classification kind and value, method, confidence, version and validity |
| security | Source rule ID and revision, signature, severity, action, available verdict, endpoints, optional flow and Community IDs |
| capture | Source, file identity, interface, time bounds, link type, length limits, availability and loss observations |
| health | Source heartbeat or counters, last success, queue depth, drop cause, clock quality and estimated lag |

### Adapter behaviour

- NetFlow v9 templates are scoped to exporter identity, source ID and template ID. Handle refresh, restart, exporter uptime wrap, missing templates and supported IPv6 fields. Bound any pending template buffer. Count unresolved records. Sequence anomalies are diagnostic signals. Never silently treat sampled data as complete. [2]
- Unwrap syslog separately from EVE JSON. Accept explicitly supported message formats. Limit message size, record rejected counts and keep a capped diagnostic sample with sensitive values removed. A quiet alert stream alone does not prove failure. Show unknown health without a heartbeat.
- Use leases and client-specific DNS answers with CNAME chains. A resolver log containing only queries establishes interest, never a successful connection. Use passive metadata parsing only where a suitable source exists.
- For offline captures, support PCAP and PCAPNG with Ethernet, VLAN tags, raw IP and common Linux cooked link types as initial targets. Handle per-interface timestamps and snap lengths. Record unsupported records, fragments and truncation explicitly. Parse network and transport headers, DNS and supported plaintext names incrementally. Limit reassembly per conversation and globally.
- For optional DPI, prefer existing service labels if verifiable. Otherwise evaluate an external nDPI/NFStream worker on a capable host against a fixed labelled sample. Join by scope, time and endpoints. Provide protocol and Unknown when classification fails. A service classification never authorises adding a second copy of its bytes.

### Backpressure and recovery

Bound both record count and bytes. Reserve capacity for security and health events. Batch writes by count or elapsed time, starting with 128 events or 250 ms. Pause file readers when full. For UDP, expose dropped records and incomplete intervals. Checkpoint seekable files by identity and offset in the same transaction as accepted contributions. Only advance a durable receiver journal after commit. A crash can lose unjournalled input. Do not promise exactly-once upstream delivery. On shutdown, stop intake, drain to a deadline, commit checkpoints and mark incomplete intervals.

## 6. Accounting, identity and attribution

**Invariant 1** — One active accounting source per dataset, boundary and time interval. Secondary sources add evidence. When switching, close the old interval and record a cutover. Quarantine unresolved overlap. An attached capture is evidence-only unless opened as a separate dataset.

**Invariant 2** — Internal to external is upload. External to internal is download. Classify via configured local CIDRs and observation scope for both IP families. Keep LAN-to-LAN, gateway-originated and unknown direction distinct. Store the actual byte basis. Never silently mix link-layer, IP and application bytes. Keep attempted traffic distinguishable from confirmed delivery.

**Invariant 3** — The uniqueness key is dataset, source, epoch and observation ID. Skip committed replays. Delta contributes once. For a cumulative series keyed by flow generation and direction, subtract the preceding valid value. Count the first value only when the series starts at an observed zero origin. Otherwise save a baseline and flag the preceding gap. Quarantine decreasing or out-of-order snapshots for reconciliation. A final snapshot contributes the residual. Provisional active-flow estimates are displayed separately and excluded from settled totals.

**Invariant 4** — Assign a delta to its recorded end-time bucket and preserve its full source interval. Label this as end-time accounting when it crosses buckets. Derive a live rate only from verified contiguous samples over measured durations. Otherwise display a labelled interval average or a delayed state. Never animate old completions as current packets.

**Invariant 5** — Top ten + Other + Unknown equals all measured bytes for identical filters, separately per direction. Other covers remaining identified groups. Unknown contains missing or ambiguous evidence. A late label subtracts the prior grouping and adds the replacement atomically. Keep raw observations unchanged. Freeze summary labels after supporting detail expires and expose the revision cutoff.

### Identity and labels

Use an internal device ID with time-limited address bindings. Combine network scope, leases, visible MAC addresses, router inventory and manual overrides. Support temporary IPv6 addresses, address reassignment and randomised MACs. Allow audited merge and split with preview. Never merge solely on a software fingerprint. Optional passive device or service fingerprints carry method, value, version, first/last seen and uncertainty. An Athar-compatible import can be evaluated separately for product evidence and licence compatibility. [9]

Preserve observed hostname and registrable-domain grouping using a versioned Public Suffix List. Store observed HTTP host evidence, visible handshake name, same-client DNS candidates within valid TTLs, application classification and category as separate fields. Keep ambiguous shared-CDN names under Unknown. HTTP/2 and HTTP/3 may share connections across origins. Encrypted DNS, ECH or VPNs can remove evidence. Website totals describe bytes associated with an observed name. They cannot establish exact page usage, foreground time or personal data contents. [10–13]

Join alerts to conversations using scope, tuple, time overlap, available NAT mapping and optional Community ID with compatible seed. Record measured clock tolerance per source pair. A reused tuple or ambiguous match retains candidate links. Preserve unmatched alerts. [14]

## 7. Persistence and query design

Keep SQLite on local storage. Use WAL, one writer, bounded readers, short transactions, foreign keys and explicit schema migrations. Monitor WAL size and checkpoint pressure. Use supported consistent backup procedures. [8]

| Logical table | Key and important indexes |
|---|---|
| datasets, sources, scopes | Stable IDs, accounting role, version, capability, local networks and cutover bounds |
| checkpoints, receipts | Source epoch and cursor. Unique observation key within replay horizon |
| devices, bindings | Device ID. Index scope, address, valid start and end |
| observations, contributions | Unique receipt, flow generation and direction. Index dataset, scope, device and end time, plus tuple and time |
| conversations, evidence | Conversation ID, candidate links, label type, revision, valid interval and provenance |
| usage | Unique dataset, scope, resolution, bucket and dimension tuple. Bytes and packets by direction |
| captures, jobs | Capture ID and time range. Job owner, state, expiry, protected file references |
| policies, baselines, alerts | Versioned policy ID, group key, evidence snapshots, lifecycle, first and last observation |
| routes, outbox, attempts | Unique delivery key, next-attempt index, lease expiry, channel result |
| health, audit | Source/time and actor/time with bounded retention |

Keep a compact dimension tuple of device, country, domain, service, category and protocol for cross-filterable rollups. Dictionary-encode repeated values. Measure high-cardinality storage. Under pressure coarsen time first. If detail must be collapsed, retain an explicit overflow group and report which filters are no longer supported. Avoid reconstructing precise intersections from independent top lists.

A write transaction commits receipts, counter state, contributions, revised rollups and pending rule work together. Evaluate durable rule work in order per policy group. Commit alert state, evaluation checkpoint and outbox entries atomically. On replay the same revision and event cannot produce duplicate logical deliveries. Retain deduplication state for the supported replay window. Reject stale reimports outside it or open a new dataset.

Bound metadata including WAL and temporary work. Reserve space before large writes. Prune expired records in small batches after rollups commit. Preserve pending deliveries and their minimum evidence. If a cap prevents safe writes, enter degraded mode, expose losses and suspend optional imports. Keep packet ring, pinned incidents, job staging and backup budgets separate. Use an explicit minimum free-space reserve on each volume.

## 8. Browser experience and API

Adapt Wirewatch's visual clarity and GL.iNet's client selector, ranked trends and directional totals. Use local assets, a dark default, compact typography, a restrained palette and reduced-motion support. Retain licences for any reused components. Avoid external fonts, favicons, analytics or per-IP lookup calls. [15,16]

| Screen | Required interaction |
|---|---|
| Overview | Header with time, device, network and search. Compact totals, active devices and unresolved findings. World map beside current destinations. Top services and devices below. Collection freshness always visible |
| Usage | Applications, Websites & domains, Categories and Protocols. Hour, day, week and custom ranges. Line trend, ranked bars, sortable download/upload/total, percentage of filtered bytes and evidence drawer |
| Devices | Name, role, tags, first/last seen, address history, services, changes, alerts, evidence-backed fingerprint candidates and policy shortcut |
| Alerts | Security and Privacy tabs, severity, state, source, grouping, evidence and delivery history. Acknowledge, suppress with expiry, archive, inspect or preserve evidence |
| Investigate | Time-ordered conversations, device/domain/service/address search, packet availability, packet list, tree, hex and ASCII, supported stream context and export |
| Settings | Sources, local networks, timezone, profiles, quotas, geodata, rule editor, routes, test delivery, permissions and diagnostics |

Map country bubbles use the selected metric. A coarse home marker is optional. Arcs are illustrative associations. Label approximate remote IP locations. Country selection filters other panels. Preserve an Unlocated bucket and a country list when geodata is missing. Sample only animation. Keep counts complete. Never treat geography alone as suspicious. Live, historical and explicitly replayed data must remain distinguishable.

### HTTP contract

Prefix with /api/v1. Use UTC half-open intervals [from,to), opaque IDs, bounded pagination and stable ordering by time then ID. Shared filters include dataset, scope, device, direction, country, domain, service, protocol and alert. Within a dimension use OR, across dimensions use AND. Preserve URL state with opaque selection IDs where sensitive. Use the same query planner for totals, chart, map and drilldown. Cancel stale queries when filters change.

| Method and relative path | Contract |
|---|---|
| GET /capabilities and /health | Effective profile, sources, helpers, available features, missing reasons, last success, loss and retention bounds |
| GET /overview, /map, /usage | Shared filter result. Usage adds group, metric and resolution. Return actual aggregation resolution and Unknown breakdown |
| GET /devices and /devices/{id} | Identity, address history, labels and evidence. PATCH by revision for edits |
| GET /connections and /connections/{id} | Paginated conversations, candidate labels, counters, related alerts and packet coverage |
| POST /imports | Bounded file import or evidence attachment. Return 202 and job ID. Local CLI may register a user-selected file |
| POST /capture-jobs | Select connection, bounded time range, optional display filter and operation. Return 202 with owner-scoped job ID |
| GET /capture-jobs/{id} | State, progress, coverage, packet cursor and expiring export link. DELETE cancels or releases results |
| GET /packets/{locator} | Authorised capture-scoped protocol tree and selected bytes |
| GET /alerts and /alerts/{id} | Findings and evidence. POST /alerts/{id}/actions applies an audited state transition |
| GET or POST /rules and /routes | Read or create. PUT /rules/{id} and /routes/{id} use optimistic revision checks. Provide dry-run and test actions |
| GET /events | Server-sent invalidation events with committed revision. A reconnect triggers a snapshot refresh |

Return data plus metadata containing interval, as-of time, measurement basis, coverage, freshness, label method, missing reasons and next cursor where relevant. Define states complete, partial, delayed, unavailable and expired. An empty complete result can mean zero. An unavailable result cannot. Use 400 for invalid filters, 403 for denied permissions, 409 for revision conflicts, 410 for expired evidence, 422 for unsupported combinations, 429 for work limits and 503 for temporarily unavailable dependencies. Return stable error codes and a useful recovery message.

## 9. Packet investigation

The built-in reader supplies basic headers, timing, length, direction, bytes, protocol fields and bounded export. Use TShark for broader dissection, supported Wireshark display filters and eligible stream views. Preserve original timestamps, interfaces and truncation. Encrypted application content stays encrypted. [17,18]

1. Resolve a trusted capture ID, source, time bounds and candidate tuple. Identify relevant segments, including neighbours for conversation context. Return available, partial, expired or never recorded before starting an expensive query.
2. Protect selected closed files from rotation by verified snapshots or copies under a separate quota. Do not rely on a path into an overwriting ring. For open segments wait for close or label a bounded snapshot incomplete. Check file identity again before reading.
3. Stream results in pages. Use a locator tied to dataset, immutable segment ID, interface and packet ordinal. For a multi-file stream keep the mapping to original frames. Report missing beginnings, gaps and filter limitations.
4. Run external decoders unprivileged, using trusted executable paths, fixed argument arrays, a restricted working directory, no unnecessary network access, bounded output and a deadline. Disable unsafe extension loading. Do not expose a shell or arbitrary paths. Cancel descendants and clean staging on timeout.
5. Export only selected frames as PCAPNG where possible. Separate download permission from browsing. Audit preserved incident copies and downloads. Expire temporary results. Pin an incident only by explicit action within quota.

Use dumpcap or an equivalent tested recorder with time/size rotation and a hard file-count budget. At 10 Mbit/s average captured throughput, 20 GiB holds about 4 hours 46 minutes before file overhead. Show the actual oldest accessible packet. Keep raw files outside ordinary VM backups. Compare controlled reference traffic with the mirror, NIC and recorder counters. Surface observable loss and document upstream omissions that cannot be measured.

## 10. Security, privacy and notifications

Keep the existing Suricata ruleset authoritative for signature detections. Preserve rule ID, revision, signature, severity, action and available final verdict separately. A reported attempt does not establish delivery. Wirehound rules are declarative local policies. Changing a finding does not modify OPNsense enforcement.

| Initial policy | Evidence and default handling |
|---|---|
| Security signature | Group repeated source findings and preserve original severity and verdict |
| Local-only device reaching out | Tag plus external attempt, warning with device and available verdict |
| Telemetry or tracker destination | Observed domain and versioned list match, grouped notice with attribution |
| New service or destination | After a configured learning period with sufficient coverage, informational until promoted |
| Unexpected resolver | Observable resolver outside configured list, visibility limitation shown |
| Disallowed cleartext protocol | Recognised protocol and matching device policy |
| Unusual upload | Device threshold or established baseline over complete windows, behavioural notice |
| New device or identity change | Review binding evidence and randomisation uncertainty |

Use selected, versioned privacy feeds such as HaGeZi Native Tracker lists. Keep a last-known-good copy, source, licence, checksum, update time and stale state. Handle domain suffixes at label boundaries. A tracker match identifies an association and cannot establish what content was shared. [19]

**Rule contract** — ID, revision, enabled flag, category, scope, selectors, comparison, aggregation, window, minimum coverage, schedule, severity, grouping key, cooldown and route references. Evaluate true, false or insufficient evidence. Do not promote missing data to a violation. Baselines require retained coverage of the learning window. Persist compact novelty state separately or declare insufficient history. Use bounded sets and show resets. Preview historic matches, suppressed repeats and projected notifications without mutating live state. Store the exact evidence and policy revision that fired.

**Example behaviour** — A TV tagged local-only contacts an external service three times in ten minutes. One open privacy finding records three attempts. A matching rule sends one priority notification, then suppresses repeats for one hour. A daily digest includes the count. A coincident Suricata alert remains a separate security finding linked to the same conversation.

**Routing** — Support ntfy or HTTP webhook plus SMTP or Matrix as initial channels. Configure per route by category, minimum severity, device/tag, schedule, immediate or digest, timezone, quiet hours, explicit urgent override, repeat grouping and recovery notices. Use an IANA timezone and test daylight-saving boundaries. Default to short redacted messages with a protected link. Provide a test button and visible delivery history. [20]

**Delivery state** — Pending → leased → sent, retry scheduled or exhausted. Use a durable unique key per route, finding group and delivery window. Recover expired leases. Honour provider retry delays, bounded backoff and maximum attempts. Permit manual retry. Provider timeouts may cause duplicates. Hide credentials, use protected secret references and forbid remote delivery by default during fixture import or replay.

## 11. Security and operational boundaries

- Bind the UI to loopback by default. Use a local first-run credential or one-time bootstrap and protected session cookies. Require TLS and authentication for shared access. Validate Origin, Host and CSRF tokens, escape packet text, restrict browser content sources and disable sensitive response caching.
- Grant distinct view, inspect, export and administration permissions. Scope jobs and exports to the requesting principal. Keep configuration changes, evidence actions and route updates auditable. Avoid domains and raw payloads in routine logs.
- Limit telemetry senders to configured paths and trusted networks. Treat unauthenticated flow transport as untrusted. Use an authenticated relay or protected network when crossing trust boundaries. Treat all inputs as malformed until validated. Keep the application unprivileged.
- Support manual foreground use, service examples for systemd, rc.d and launchd, and consistent user-owned storage. On shared Proxmox hardware, cap query I/O and protect router CPU and memory. Do not require Proxmox.
- Back up rules, labels, routes, configuration and a consistent database snapshot. Keep secrets separately restorable. Before migrations, check free space, lock against a second writer and produce a rollback snapshot. Restore with delivery paused until outstanding outbox leases and routes are reviewed.
- Report source age, event lag, clock skew, unknown templates, dropped records, ingest backlog, queue memory, storage growth, oldest available evidence, decoder health, database checkpoint age and delivery failures. Prioritise preserving incoming alerts over animations, enrichment and optional queries.

## 12. Implementation order and proof

| Milestone | Build | Exit condition |
|---|---|---|
| M0 · Portability | CLI, preset parser, diagnostics, native release matrix, SQLite spike and embedded UI | Launch offline from a clean directory as an ordinary user, no external assets, publish measured size and idle memory |
| M1 · Accounting | Model, migration, writer, fixture reader and directional rollups | Bundle fixture reconciles after a restart, replay and partial batch failure |
| M2 · Offline vertical slice | Streaming capture import, basic packet inspector, map, device and usage drilldown | A selected device leads to a matching packet and exported capture without helper tools |
| M3 · Household receiver | NetFlow v9, EVE, leases, DNS, health and optional ntopng labels | Representative household data reconciles with controlled transfers and coverage is documented |
| M4 · Product views | Complete five views, evidence drawers, search, classification, map interaction, retention | All views share filters and totals, including ambiguous domains and unlocated IPs |
| M5 · Findings | Rule editor, signature ingestion, privacy packs, dry runs, delivery routes and outbox | A matching test finding survives restart and delivery failure, then resolves into a single grouped notification under normal delivery |
| M6 · Recorder | Traffic visibility proof, rotation, TShark, packet jobs, protected export and incident retention | Cross-file results agree with desktop Wireshark for the same inputs, bounded jobs cannot block intake |
| M7 · Release | Native smoke tests, limits, backup/restore, migration, privacy, upgrade and soak | Document supported targets, measured workloads, losses, open limitations and rollback |

**First executable acceptance case** — Use the supplied six ordered records. The first cumulative value starts at an observed zero origin, the second includes it, the third repeats the second, and a provisional update is followed by a settled residual. One reverse delta supplies download. Expect 1,500 upload and 4,000 download bytes. Replaying the same file into the same dataset leaves the total at 5,500. A separate offline dataset may independently contain another 5,500. TEST-NET addresses in the fixture are synthetic external peers relative to the declared LAN. Keep them unlocated.

### Release measurements

For Lite, start with 10 records/s and 10 devices. For Medium, start with 100 records/s and 50 devices. For Heavy, start with 500 records/s and 100 devices. Exercise each for one hour with one dashboard viewer, then repeat at measured household peaks. Record RSS, CPU, sustained writes, loss, queue depth, oldest retained detail, binary size, browser cost and helper peaks. Compare high-cardinality short flows with long transfers. Keep the first target for common summary queries at one second at the 95th percentile on the declared dataset. Fail a profile target honestly and revise defaults or implementation after profiling. Run a week of normal household operation before retiring any redundant source.

First native test candidates are Linux amd64 and arm64, FreeBSD amd64 and macOS arm64. Test both musl and glibc Linux hosts. Add other BSDs, older Macs and 32-bit ARM when native tests pass. Publish checksums, target-specific feature support and dependency licences. A generic FreeBSD build needs separate appliance validation before claiming OPNsense support.

## 13. Requirement traceability

| ID | User outcome | Proof before release |
|---|---|---|
| R01 | Wirewatch-inspired map | Country click filters usage. Static, sampled, live and historical modes reconcile with Unlocated included |
| R02 | GL.iNet-style usage by website, application, service, category and protocol | Test hour/day/week/custom, device filters, top ten, Other, Unknown and both directions |
| R03 | Device identity and optional fingerprint evidence | Reassign IP, rotate IPv6, show uncertain evidence and verify manual labels survive upgrade |
| R04 | Connection search | Preserve time and scope through map, usage, device, finding and back navigation |
| R05 | Packet detail and DPI | Test imported files and ring, built-in headers, optional deep decoder, raw bytes, stream context, filters, expiry and export |
| R06 | Security rulesets | Ingest EVE, group repeats, preserve actions and unmatched alerts, keep router enforcement independent |
| R07 | Privacy rules | Dry-run all initial policies with missing evidence, shared IPs and inadequate baselines |
| R08 | Configurable notifications | Test two channels, grouping, cooldown, quiet hours, digest, retry, redaction and delivery status |
| R09 | Bounded history | Exercise rotation, quota pressure, pinned evidence, profile downgrade and restore |
| R10 | Honest measurement | Test duplicate export, lost template, sampled data, delayed flow, clock mismatch, late labelling and offline source |
| R11 | Portable lightweight distribution | Run all presets against the same schema and profile workloads, verify offline startup and useful missing-helper states |
| R12 | Private operation | Verify no unsolicited outbound requests, role restrictions, local assets and safe handling of hostile strings |

**Deferred choices** — Select the SQLite driver and packet reader after M0 tests. Pick the country dataset based on local lookup coverage, footprint and redistribution rights. Confirm actual exporter fields and deployment topology during M3. Treat active enforcement, automated remote capture retrieval and endpoint-specific attribution as separate future projects. No original monitoring requirement depends on them.

## 14. Engineering references

These sources inform the design. Profile limits, proposed commands, APIs and schema are Wirehound design decisions.

1. [OPNsense NetFlow exporter](https://docs.opnsense.org/manual/how-tos/netflow_exporter.html)
2. [RFC 3954 · NetFlow v9](https://www.rfc-editor.org/rfc/rfc3954.html)
3. [OPNsense IDS and IPS](https://docs.opnsense.org/manual/ips.html)
4. [OPNsense Suricata template](https://github.com/opnsense/core/blob/master/src/opnsense/service/templates/OPNsense/IDS/suricata.yaml)
5. [ntopng flow export](https://www.ntop.org/guides/ntopng/flow_dump/syslog/) and [OPNsense plugin configuration](https://github.com/opnsense/plugins/blob/master/net/ntopng/src/opnsense/service/templates/OPNsense/Ntopng/ntopng.conf)
6. [Wireshark Ethernet capture](https://wiki.wireshark.org/CaptureSetup/Ethernet)
7. [Go embed](https://pkg.go.dev/embed)
8. [SQLite WAL](https://www.sqlite.org/wal.html) and [backup API](https://www.sqlite.org/backup.html)
9. [Athar](https://github.com/Athar-HQ/Athar)
10. [Public Suffix List](https://publicsuffix.org/learn/)
11. [HTTP/2 connection reuse](https://www.rfc-editor.org/rfc/rfc9113.html#section-9.1.1)
12. [HTTP/3 connection reuse](https://www.rfc-editor.org/rfc/rfc9114.html#section-3.3)
13. [Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html)
14. [Community ID](https://github.com/corelight/community-id-spec)
15. [Wirewatch](https://github.com/Midstream-Integrations/wirewatch)
16. [GL.iNet data statistics](https://docs.gl-inet.com/router/en/4/interface_guide/data_statistics/)
17. [dumpcap](https://www.wireshark.org/docs/man-pages/dumpcap.html)
18. [TShark](https://www.wireshark.org/docs/man-pages/tshark.html)
19. [HaGeZi lists](https://github.com/hagezi/dns-blocklists)
20. [ntfy delivery](https://docs.ntfy.sh/publish/)
