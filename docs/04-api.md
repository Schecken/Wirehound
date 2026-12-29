# Dashboard HTTP API

Read the [OpenAPI contract](../contracts/openapi.json) for request and response fields. Paths below use `/api/v1` unless marked as root paths. Keep the session and dashboard on the same origin.

## Local session and filters

- **Loopback** — Open the printed IP and port. Submit the single-use terminal code to root `POST /session` as a URL-encoded `code` field (1 KiB form limit). Success redirects to `/`. The HttpOnly, SameSite=Strict session expires after 24 hours or on restart. Restart for a new code.
- **LAN** — Password-protected HTTPS and shared access have different permissions. HTTPS sets Secure cookies. Shared dashboards expose only the configured live dataset. Shared settings can permit changes by anyone with dashboard access. Keep credentials out of URLs.
- **Filters** — Supply one `dataset`. Optional `from` and `to` use UTC RFC3339 ending in `Z`. Event end times include the start and exclude the end. Omit empty bounds. Unknown or repeated parameters and empty or reversed intervals return 400.
- **Failures** — Expect 401 without a required session, 403 for denied access, 404 for missing resources, and 503 for unavailable storage. Missing data is never a measured zero.

## Read traffic

| GET | Result |
|---|---|
| `/health` | Storage readiness |
| `/capabilities` | Profile and feature availability |
| `/overview?dataset=demo` | [Example totals and coverage](../contracts/overview.json) |
| `/usage?dataset=demo` | Top ten identified entries by total bytes then name. Other collects the rest. Unknown and Unlocated mark missing labels. |
| `/report?dataset=demo` | Totals, rankings, inventory, activity, evidence, receiver health, retention, alerts, findings, and deliveries |

Traffic filters include `scope`, `client` (local address or identity), `direction`, `protocol`, `country`, `domain`, `service`, `category`, and `q` (substring). Findings and deliveries use dataset and time independently of traffic labels.

![Internet usage for all devices showing 3.5 KB total, 2.6 KB downloaded, and 864 B uploaded](showcase/guide/usage.png)

*The dashboard rounds each byte count for display. Use the API’s decimal byte strings for exact comparisons.*

Root `GET /export` accepts dataset, time and conversation filters, and ascending frame ordinals. It verifies up to 64 frames (4 MiB combined) and returns PCAPNG with captured bytes, link types, original lengths, and nanosecond timestamps. Any missing or changed frame fails the download. Never send source paths.

## Rules and actions

Use same-origin dashboard forms. Root `POST /rules` takes the dataset, local policy JSON without routes, and `mode=preview` or `mode=apply`. Root `POST /action` takes dataset, finding ID, and state. Normal changes require configuration access and the embedded CSRF value. The shared live rule editor has a separate bounded path using `X-Wirehound-Policy: live`. Opening Settings writes nothing.

## Device names

`GET /local` returns observed or configured `Hosts[].Name`, saved `Alias`, device `Evidence`, and optional vendor `Manufacturer`. A vendor is never a hostname. Recent names may persist for under ten minutes with matching scoped address and hardware. Conflicting hardware suppresses automatic identification.

`GET /hostname?key=<IconKey>` requires `X-Wirehound-Lookup` set to `PTR` (local resolver) or `mDNS` (one direct request to an eligible private IPv4 device). **Find name** checks existing evidence before trying these methods. Success returns plain text without saving. A 404 means no usable name, 503 a resolver failure. Stop on access denial (403), stale device (409), rate limit (429), or transport error.

## Daily comparisons

For the active dataset, use `GET /pulse` for the daily report, `?history=1` for retained history, or `?probe=1` for capture health. NetFlow daily totals cover accepted Internet transfers ending on receipt day or the previous UTC day. Older transfers retain their ledger timestamps.

`GET /pulse?week=1` returns Unix seconds in `Now` and up to eight UTC days in `Days`, newest first. The extra day supports the earliest comparison. Check `Partial` and device `Limited`. Device `Hours` holds 24 totals. Optional `Breakdown` contains hourly `Video`, `Social`, and `Up`. Derive Other by subtracting Video and Social. Derive download by subtracting Up. Network `HourUp` and `HourDown` cannot establish individual device directions. Keep missing splits unavailable.

## Alert and privacy detail

### Advertising evidence

- **Inspector** — `AdContacts.Top` and `Providers` rank up to eight domains and providers independently. `ProviderCount` and `Domains` describe the whole sample. Provider `Destinations` lists up to three top domains by total traffic. Directional bytes are decimal strings. `Purpose` describes a typical service, never proven content.
- **Daily** — Up to 16 `AdDestinations` per device include hostname, provider, category, name method, integer direction totals, and first and last Unix seconds. `Service` identifies an app family. `Custom` marks a changed classification. Entries are subsets of `Ads`. Any remainder lacks detail.
- **Readable requests** — Signed-in direct monitor sessions with inspection access can see `AdFieldCheck` and `Fields`. A type confirms at least one matching readable HTTP request without revealing its value, timestamp, or frequency. Missing types prove nothing. Disabling checks preserves earlier observations. Shared and NetFlow dashboards omit field types.

Use `GET /endpoint-rules` with the existing CSRF header to read the current preferences and ETag. `AdFields` defaults to false for an administrator. Shared dashboards omit this private flag and preserve it during other changes. To change the flag use the signed-in administrator's direct monitor with the normal same-origin JSON PUT, CSRF token, `If-Match` and `X-Wirehound-Ad-Fields: change`. Preserve all other settings. A change without the confirmation or without permission returns 403. A stale ETag returns 412. Settings transfers exclude this preference.

### Country watches

`GET /country-groups?dataset=demo&country=HK&view=open` reads the newest 1,024 retained records before filtering by `open` or `history`. `Limited` marks truncation. Read original directional records via `/country-events`. Neither changes review state.

- `Hits` equals sent and received matches plus `UnresolvedHits`. `RepeatHits` counts later five-minute windows for the same scoped addresses, name, transport, and remote port. `PreviouslyReviewed` can overlap. `CurrentName` is the current workspace label.
- **Category** combines similar routes in the browser. UDP port 123 suggests clock sync. This differs from an ad provider’s `Category`. **Time** reads events across both review states.
- Optional `Baseline.Day` is UTC midnight for the latest match. `Seen` counts comparable prior days with traffic to that country across any service, even before the watch began. Missing baseline means unavailable. Zero means absent from the sample.
- Require one hardware identity at that address and an active matching hour with country evidence. Compare 3–7 earlier days with the same address and identity, at least 20 hours of report coverage, 12 active device hours, and some located traffic. Exclude ambiguous, partial, or limited observations. This cannot identify every alert’s source device.

### Coverage and provider estimates

For `GET /inspector`, compare `AdCheckedBytes` with `Usage.Total - WireGuardBytes`. Outside-tunnel named bytes equal `HostnameBytes - WireGuardNamed` and may exceed checked bytes. Use exact integers and skip missing or zero denominators.

`/local` can include `WireGuard[].Role`. Daily devices may have `WireGuardRole` and per-peer `VPN` roles. `client`, `server`, and `mixed` describe the local device. Omission means unknown. A port or label alone cannot determine a role.

An optional `ProbableProviders` object on a daily device or a completed, unfiltered device Inspector response contains numeric `Unnamed`, boolean `Limited` and up to 16 `Rows`. Each row carries a built-in `Provider`, `Confidence` (`low` or `moderate`), `Upload` and `Download` in bytes. The key is provider plus confidence. Rows are disjoint subsets of the sampled unnamed bytes on web ports outside WireGuard. Their sum never exceeds `Unnamed`. Empty rows indicate a measured sample with no retained estimate. An omitted object means unknown. Keep these bytes in their original traffic totals. Never add them to `Resolved`, `HostnameBytes`, `AdCheckedBytes`, ads, fields or alerts.

Only committed direct observations support [provider confidence](ad-privacy.md#what-does-a-probable-provider-mean). The index is bounded to two five-minute windows of 1,024 addresses and 1,024 device endpoints each. The Inspector uses recent device summaries, up to 1,024 closed device windows, without exposing peer evidence. Incomplete coverage or discarded rows can set `Limited`. The daily checkpoint omits tentative matches for an open window. After restart, a partially observed period is skipped. Saved daily data needs no migration.

Daily `Visibility` preserves the original measured intersections. The optional `SiteTraffic` sample can begin later. Its `Bytes` includes `WireGuard`. Subtract that counter to get outside traffic. `WireGuardUpload` is the sent tunnel subset. `Named`, `Upload`, `UploadNamed`, `TCP443`, `TCP443Named`, `UDP443` and `UDP443Named` cover only the outside subset. Never sum overlapping directions and ports. Check each sample against the device’s `Up + Down`. Legacy days with potentially matched peer names keep their original totals as limited, non-comparable history.

`GET /pulse` includes `AdProviderPeriods` on devices with retained timing evidence. It counts the union of active five-minute windows across categories of each provider within a UTC day. `AdPeriods` retains the category-specific counts. Each `AdUploads` key gives the sent portion of the matching `Ads` total. A missing key means the split is unknown, including after compaction or an upgrade mid-day. `TrackerDays` and `TrackerNamed` map UTC midnight timestamps to listed and named bytes respectively. Missing coverage is distinct from a measured zero. Older positive matches can lack a named-byte denominator.

Each daily device can include `NameCoverage`. For new observations, `Observed` counts usable direct handshake and HTTP names, `DNS` counts probable DNS associations and `Recorded` counts other retained names, including an imported name without matching direct evidence. Their byte counts sum to `Resolved`. The remaining bytes fall into `TCP443`, `UDP443`, `OtherTCP`, `OtherUDP` or `OtherIP` by transport and remote port. All eight fields sum to `Up + Down`. The split is omitted when unavailable or inconsistent. Preserve that distinction when combining devices. These fields do not add traffic to totals. Earlier summaries cannot recover the split during a mid-day upgrade.

## Capture jobs

One authenticated local session has one launch-time role. View allows summaries. Inspect adds packet detail, recording manifests and decode jobs. Export adds file downloads. Admin also permits rule and finding changes. Downloading a job result additionally requires the server flag `--allow-ring-export`. The server accepts only the session's exact origin for job mutations. Send the dashboard value in X-Wirehound-CSRF. Job IDs contain no paths.

| Operation | Result |
|---|---|
| GET /recordings | Closed segment manifest, oldest accessible timestamp, decoder and export availability |
| POST /capture-jobs | JSON selection from 1–16 segment IDs, optionally constrained by endpoint Address and UTC From and To. Imported Dataset and 1–64 ascending Frames may be used instead for Deep decoding. Returns 202 with ID |
| GET /capture-jobs/{id} | 202 while running, then 50 packets per page. Use offset and packet as zero-based absolute indices. Hex is limited to 4 KiB |
| POST /capture-jobs/{id} | JSON array of 1–64 ascending zero-based result indices for audited PCAPNG export |
| DELETE /capture-jobs/{id} | Cancel execution and discard results. Later lookups return 410 |

Selection, verification and decode run outside ingest transactions. Snapshot limits are 4 MiB of frame data and 4,096 packets per job. Missing or changed selected segments fail the whole operation. A verified snapshot survives later rotation. There are at most two jobs, one by default. The basic inspector remains available with zero decoder jobs. Jobs have a ten-second processing deadline and two-minute lifetime. Deep decoding uses TShark in a temporary profile with name resolution disabled, fixed arguments, an optional 256-byte display filter, six-second timeout and 1 MiB output limit. Only trusted system installations are eligible. The helper runs as the local user with access to installed system plugins. It is not an OS sandbox.

Original segment ID, ordinal and interface remain attached through sorting and filtering. Streams are scoped to the selected input. Missing neighbours may change stream numbering or leave an incomplete stream. A successful selection never implies continuous upstream coverage.

## Signed intelligence

POST /directory requires an authenticated administrator, same-origin Origin, X-Wirehound-CSRF and an explicit X-Wirehound-Source value. Use offline-file with a signed envelope of at most 4 MiB, internet-once without a body after confirming the configured publisher URL, or rollback without a body. The server rejects an unconfigured key, busy updates, invalid signatures and version replays. A successful response reports Configured, URL, Version, History and Rollback. The update changes future attribution only. See the [operator guide](11-operator.md).
