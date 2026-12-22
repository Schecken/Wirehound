# First HTTP interface

The machine contract in contracts/openapi.json starts with authenticated GET operations under /api/v1. Serve embedded assets from the same origin. Establish a local session using a single-use bootstrap code printed to the terminal and exchanged by a same-origin form. Keep credentials out of URLs. Use HttpOnly and SameSite cookies, Secure under HTTPS. Reject unexpected Host headers. Defer shared access until TLS and authorisation are available.

| Request | Example success |
|---|---|
| GET /health | {"state":"ready","messages":[]} |
| GET /capabilities | {"profile":"lite","features":{"offline":"available","recorder":"unconfigured"}} |
| GET /overview?dataset=demo | See contracts/overview.json |

The overview defaults to the whole selected dataset. Apply optional UTC from/to bounds to settled contributions. All byte values are strings. Coverage describes accepted input over the requested interval. An unavailable source yields a typed failure and an unavailable UI, never an invented zero. Use 400 for invalid times, 401 for absent session, 403 for denied access, 404 for an unknown dataset and 503 for unavailable storage. Return a code and safe message. Verify the fixture response against the schema. Extend the API in later milestones following architecture section 8.

## Local session and filters

GET / serves the sign-in form until authenticated. POST /session accepts a same-origin URL-encoded form with one field named code, up to 1 KiB total. A successful exchange redirects to / and issues a process-local HttpOnly SameSite=Strict session that expires after 24 hours or on restart. Only the printed IP and port are accepted. A new bootstrap code requires restarting the server. No shared access is implemented.

The overview accepts one dataset and at most one of each bound. The API rejects blank times, unknown parameters, repeated fields and reversed or empty intervals. The UI uses the same query with blank bounds omitted. Both apply inclusive from and exclusive to to the event end time. A five-second query deadline and four in-flight request slots bound work. The closed Overview JSON object is unchanged. The page also displays counts and packet details from the same snapshot.

## M2 read operations

Authenticated GET /api/v1/usage takes the overview filters. Every ranked dimension returns Upload, Download and Total as decimal strings. The top ten identified entries are ordered by total bytes then name. Other aggregates the remainder. Without enrichment, the entire Internet total is Unknown for domains and Unlocated for geography. Capture datasets add the protocol dimension.

The HTML explorer preserves dataset and time bounds across device, conversation and packet selections. Pages show up to 50 entries. Packet detail displays at most 4 KiB in hex and ASCII. Authenticated GET /export takes the selected dataset, optional time and conversation filters and repeated ascending frame ordinals. It verifies each requested frame and emits a PCAPNG with compact interface IDs, nanosecond timestamps, link types, original lengths and the captured bytes. Selection is limited to 64 frames and 4 MiB in aggregate. A missing or changed frame fails the complete download. The browser sends no source paths.

## Schema 5 operations

GET /api/v1/report returns the overview, rankings, inventory, activity, evidence, receiver health, retention, alerts, findings and delivery history. Traffic queries accept scope, client, direction, protocol, country, domain, service, category and q in addition to dataset and UTC bounds. Client accepts a local address or identity. Search matches substrings. Receipt diagnostics describe the dataset interval. Unmatched signatures retain their own scope and addresses. Findings and deliveries use dataset and time so absent traffic labels cannot hide them.

POST /rules and POST /action are dashboard forms at the server root. Both require the local session, exact Origin and the embedded CSRF value. The rules form accepts a dataset, policy JSON without delivery routes and mode preview or apply. The action form takes dataset, finding id and state. Browser suppression lasts one hour. See [OpenAPI](../contracts/openapi.json).

## Capture jobs

One authenticated local session has one launch-time role. View allows summaries. Inspect adds packet detail, recording manifests and decode jobs. Export adds file downloads. Admin also permits rule and finding changes. Downloading a job result additionally requires the server flag `--allow-ring-export`. The server accepts only the session's exact origin for job mutations. Send the dashboard value in X-Wirehound-CSRF. Job IDs contain no paths.

| Operation | Result |
|---|---|
| GET /api/v1/recordings | Closed segment manifest, oldest accessible timestamp, decoder and export availability |
| POST /api/v1/capture-jobs | JSON selection from 1–16 segment IDs, optionally constrained by endpoint Address and UTC From and To. Imported Dataset and 1–64 ascending Frames may be used instead for Deep decoding. Returns 202 with ID |
| GET /api/v1/capture-jobs/{id} | 202 while running, then 50 packets per page. Use offset and packet as zero-based absolute indices. Hex is limited to 4 KiB |
| POST /api/v1/capture-jobs/{id} | JSON array of 1–64 ascending zero-based result indices for audited PCAPNG export |
| DELETE /api/v1/capture-jobs/{id} | Cancel execution and discard results. Later lookups return 410 |

Selection, verification and decode run outside ingest transactions. Snapshot limits are 4 MiB of frame data and 4,096 packets per job. Missing or changed selected segments fail the whole operation. A verified snapshot survives later rotation. There are at most two jobs, one by default. The basic inspector remains available with zero decoder jobs. Jobs have a ten-second processing deadline and two-minute lifetime. Deep decoding uses TShark in a temporary profile with name resolution disabled, fixed arguments, an optional 256-byte display filter, six-second timeout and 1 MiB output limit. Only trusted system installations are eligible. The helper runs as the local user with access to installed system plugins. It is not an OS sandbox.

Original segment ID, ordinal and interface remain attached through sorting and filtering. Streams are scoped to the selected input. Missing neighbours may change stream numbering or leave an incomplete stream. A successful selection never implies continuous upstream coverage.

## Signed intelligence

POST /api/v1/directory requires an authenticated administrator, same-origin Origin, X-Wirehound-CSRF and an explicit X-Wirehound-Source value. Use offline-file with a signed envelope of at most 4 MiB, internet-once without a body after confirming the configured publisher URL, or rollback without a body. The server rejects an unconfigured key, busy updates, invalid signatures and version replays. A successful response reports Configured, URL, Version, History and Rollback. The update changes future attribution only. See the [operator guide](11-operator.md).
