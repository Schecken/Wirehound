# Local packet rules

| Choose | Use it for | Limits |
|---|---|---|
| Heavy with Suricata | Full engine on compatible FreeBSD amd64, including the OPNsense package | Passive inspection only, up to 16 KiB per frame |
| Standalone Go matcher | A small local list on a direct monitor | Restricted syntax, up to 2,048 bytes per frame |
| NetFlow receiver | Importing alerts from another sensor | No packet bodies to inspect |

## Heavy with private Suricata

The bundled Suricata 8.0.6 engine includes libraries, notices, configuration, and 427 upstream event rules. These identify protocol and decoder events. No threat subscription is included. Wirehound opens one read-only BPF descriptor, drops privileges, sends PCAP frames over a private pipe, and receives EVE metadata. It counts traffic once and leaves OPNsense IDS settings unchanged.

1. Allow plugins under **Services → Wirehound** or use `--profile heavy --plugin-dir /absolute/path/to/plugins` with the [direct monitor arguments](quickstart.md). Match the packaged FreeBSD major version and architecture. Protect the catalog and its parents from service-account writes.
2. In **Settings → Plugins → Plugin manager**, install and enable Suricata. Wirehound checks the package and installed files. The child needs no listener, database, or internet access.
3. To replace the rules, open **Settings → Updates → Detection data**. Test a trusted file on a disposable guest first. Replacement briefly runs two engines and resets connections. A failed validation keeps the previous engine.

**Import limits.** Up to 8 MiB, 20,000 signatures, and lines shorter than 64 KiB. Only passive `alert` and `drop` rules qualify. Neither blocks traffic. Scripts, datasets, and extraction are excluded. The engine must load at least one rule without skips or failures. Removal saves a pause marker in `suricata.rules`. Upload the verified package’s `default.rules` to resume defaults.

**Monitor losses.** Check engine status, BPF drops, skipped frames, and lost alerts. The FreeBSD queue holds 2,048 complete frames. The separate optional [OpenWrt engine](../packaging/openwrt/README.md) queues 128. Accounting continues if inspection falls behind or fails. Up to three restarts per service run can lose in-flight work. The Go memory target excludes the child. Large lists can exhaust memory despite separate engine pool limits.

## Repeated live detections

**Alerts → Security alerts** shows the count and first and last matches in each fixed five-minute UTC window. Grouping requires matching dataset, scope, addresses, transport, destination port, signature ID, revision, message, severity, action, and verdict. A changing source port alone does not split the group.

![Synthetic packet alert with rule 9900005, a possible service match, and an Investigate button](showcase/guide/signature.png)

*Select Investigate to inspect the evidence. The rule matched traffic. No block was reported.*

A partial time filter shows the whole overlapping count. The policy sees one event per group. Restarting within a window resumes it. Imported EVE and standalone matches remain separate. Review the SID and capture point before excluding rules. Checksum offload can make valid outbound packets appear invalid.

## Standalone Go matcher

Use only trusted [Suricata alert rules](https://docs.suricata.io/en/latest/rules/intro.html) within the subset below. This matcher runs without Suricata. Its syntax check cannot validate a full Heavy ruleset or authenticate the source.

## Try it offline

Open **Settings → Updates → Detection data → Import local rules** on a standalone monitor with packet rules enabled. Review the filename and choose **Validate and replace**. Wirehound replaces the whole local list after validation. An error identifies the first invalid line. A rejected file leaves the old rules active. **Remove rules** stops matching and deletes the file while preserving existing alerts.

The direct monitor reads wirehound.rules from its private data directory on startup. The current backup command includes this file. Keep a trusted source copy. To enable this interface on a standalone FreeBSD amd64 monitor add `--packet-rules`. No file means inactive. A damaged saved file fails startup until corrected. NetFlow carries no packet body and never runs these rules.

**Alerts → Security alerts** shows local matches with a Wirehound prefix, SID, revision, priority as severity, time and endpoints. EVE imports remain separate. Feed counters cover the most recent collector run, while alert rows follow the selected time and device filters. Each hit is attached to the corresponding traffic transaction. Matching never adds traffic bytes.

The portable CLI checks rules without changing the active list. From the repository root, run the following with a development build.

```sh
go build -o bin/wirehound-dev ./cmd/wirehound
go build -o bin/signaturedemo ./tools/signaturedemo
mkdir -p logs
bin/signaturedemo --pcap >logs/packet-test.pcap
bin/wirehound-dev check-rules --local-cidr 192.168.1.0/24 contracts/packet-test.rules logs/packet-test.pcap
```

Omit the capture for syntax only. This synthetic example matches 12 packets across five rules. It is unsuitable for production detection. Neither command changes the active list.

## Supported syntax

Use a trusted file in UTF-8. Each enabled line must be a single complete alert rule. Blank lines and whole-line comments beginning with # are skipped. There are at most 256 rules, 4,096 bytes per line and 256 KiB total. Every rule needs one message and a unique positive SID.

| Part | Supported subset |
|---|---|
| Action and protocol | alert with ip, tcp, udp, icmp, icmpv6, http, dns or pkthdr |
| Endpoints | any, a literal IP or prefix, $HOME_NET or $EXTERNAL_NET, with optional ! negation. HOME_NET is the configured prefix set. EXTERNAL_NET is its complement. |
| Ports and direction | any, one decimal port or an inclusive colon range for TCP/UDP. Forward or bidirectional arrows |
| Metadata | msg, sid, rev (default 1), priority (default 3) |
| Packet tests | Numeric itype and icode for ICMP, exact dsize for TCP/UDP, flow stateless or no_stream |
| Payload | Up to eight independent positive content literals of up to 256 bytes each with optional pipe-delimited hex, ASCII nocase, offset and depth or startswith and endswith |
| TCP state | flow established, to_server, to_client and only_stream with observed handshakes |
| Application fields | HTTP/1 http.protocol, http.accept, http.accept_enc, http.accept_lang, http.connection, http.content_len, http.location, http.referer, http.method, http.uri.raw, http.host, http.host.raw, http.user_agent, http.request_line, http.response_line, http.stat_code, http.stat_msg, http.server and http.content_type in the first messages. UDP dns.query uses the first question. |

The tracker bounds each collector to 512 connections with two minutes of idle time, four pending gaps per direction and an 8 KiB prefix in each direction. It suppresses repeated stream hits for the same rule and direction until state resets. Packet rules can repeat. Missed handshakes, larger streams, pipelining and gaps can prevent detection. The engine does not decrypt data, implement full TCP semantics or evaluate flowbits, the full PCRE dialect, relative content offsets or thresholds. Unsupported syntax rejects the whole import. The plain rules importer checks syntax only. Verify the source separately.

## Additional conditions

The pcre option uses a restricted, bounded Go regular expression over ASCII inputs. One expression per rule, limited to 256 pattern bytes and a bounded repetition cost. Only i, m and s flags are accepted. Lookaround, backreferences and PCRE-specific constructs are unsupported. Newline and byte semantics can differ from PCRE. The parser rejects unsupported flags. Non-ASCII buffers cannot satisfy a regular expression.

For complete captured transports, the pkthdr decoder exposes udp.hlen_too_small, udp.pkt_too_small, udp.len_invalid, tcp.pkt_too_small, tcp.hlen_too_small, icmpv4.pkt_too_small and icmpv6.pkt_too_small. UDP port 53 provides limited app-layer-event handling for dns.malformed_data, dns.not_request, dns.not_response and dns.z_flag_set. It infers direction from the resolver port. There is no claim of equivalent protocol dissection. The local census counts individual lines accepted by the parser. A mixed file containing an unsupported rule is still rejected as a whole.

## Bounds and privacy

Packet mode copies at most 2,048 bytes per Ethernet frame into volatile memory, including possible payload, even with the rule list empty. Basic header-only monitoring uses 96 bytes. Plugin modes can copy more. No packet bodies are written by the matcher. Incomplete IP bodies and fragments are skipped for matching. Unsupported frames, capture or queue loss and skipped packets can leave gaps. At most 128 packet alerts are saved per collection window of roughly one second. Additional hits count as dropped alerts. Stored metadata and rule messages are sensitive. Monitor disk consumption during trials.
