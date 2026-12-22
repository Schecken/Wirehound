# Local Suricata packet rules

## Heavy with private Suricata

The FreeBSD amd64 Heavy archive and Services plugin include an unmodified Suricata 8.0.6 executable, its non-base shared libraries, notices, a private configuration and 427 protocol and decoder event rules. This is the bundled upstream event set, not a subscribed threat feed. Wirehound opens a single read-only BPF descriptor, permanently drops privileges, and sends frames to its child over a private PCAP pipe. The engine cannot forward or block traffic. It returns EVE alert metadata on its output pipe. Wirehound records alerts separately and accounts for each observed packet once. OPNsense IDS settings are untouched.

Allow plugins in **Services → Wirehound** or start the Heavy archive with `--profile heavy --plugin-dir /absolute/path/to/plugins` and the direct monitor arguments in [quickstart](quickstart.md). Protect the catalog and its parents from service-account writes. In **Wirehound → Settings → Plugin manager**, select **Install** on Suricata and then **Enable**. Wirehound verifies the archive and checks installed contents before starting the engine. The child requires no TCP listener, database, internet or other running service. Use the same FreeBSD major version and architecture as the packaged engine.

In **Settings → Detection data**, import a trusted local file and confirm replacement. Only passive alert and drop rules are admitted. Drop actions are observations. Imports are limited to 8 MiB, 20,000 signatures and lines shorter than 64 KiB. Script, dataset, file extraction and other side-effect options are excluded. The child must report a nonzero count, no skipped rules and no failures. A rejected list leaves the prior process running. Replacing the whole list resets connection state and briefly uses memory for two engines. The saved list is `suricata.rules`. Removal saves a pause marker so a restart does not unexpectedly reactivate the defaults. To restore the supplied list, upload `default.rules` from the verified Suricata package. No automated update requests are sent.

Complete Ethernet frames up to 16 KiB are copied through a bounded 2,048-frame queue. Capture continues when inspection falls behind. Check skipped frames, lost alerts, BPF drops and engine status in the dashboard. A child exit triggers up to three automatic restart attempts per service run. In-flight work can be lost on a crash. A failed engine restart leaves accounting running and reports unavailability. The Go memory target excludes the child. The configuration caps flow, stream, reassembly and defragmentation pools separately. A large custom ruleset can still exceed the appliance budget. Test new lists on a disposable guest before use.

The CLI command `check-rules` without engine options checks the standalone subset. The opt-in workstation reference replay uses a separately supplied executable. Neither command changes the active Heavy list.

## Repeated live detections

In **Alerts → Security alerts**, a repeated private Suricata detection shows the count, earliest match and most recent match. Groups use fixed five-minute UTC windows. A detection at 12:04:59 and another at 12:05:00 start separate groups. The source and destination IPs, scope, dataset, transport, destination port, signature ID, revision, message, severity, action and verdict must match. Changes to the client source port alone do not split a group.

Wirehound keeps the count and endpoints of the time interval. It does not keep every intermediate timestamp. A time filter that overlaps only part of a group labels the full count. A policy sees one event per group. The feed reports all successfully stored matches. Imported EVE, the standalone matcher and traffic byte totals are unchanged. Reopening a database within a window resumes its groups.

Review noisy rules against representative traffic before enabling them. For example, deferred checksums can make a valid outgoing packet appear invalid at capture time. Check the rule ID and the capture point before excluding a rule. The default list remains intact and inspection losses remain visible. Grouping reduces database writes and duplicated notifications. Suricata still examines packets and produces events before grouping.

## Standalone Go matcher

Wirehound interprets a subset of [Suricata alert rules](https://docs.suricata.io/en/latest/rules/intro.html) in Go. It has no Suricata runtime dependency. No OPNsense IDS configuration, packet upload, internet access or traffic blocking is involved. No provider feed ships enabled.

## Try it offline

Open **Settings → Detection data → Import local rules** on a standalone monitor with packet rules enabled. Review the filename and choose **Validate and replace**. Wirehound replaces the whole local list after validation. An error identifies the first invalid line. A rejected file leaves the old rules active. **Remove rules** stops matching and deletes the file while preserving existing alerts.

The direct monitor reads wirehound.rules from its private data directory on startup. The current backup command includes this file. Keep a trusted source copy. To enable this interface on a standalone FreeBSD amd64 monitor add `--packet-rules`. No file means inactive. A damaged saved file fails startup until corrected. NetFlow carries no packet body and never runs these rules.

**Alerts → Security alerts** shows local matches with a Wirehound prefix, SID, revision, priority as severity, time and endpoints. EVE imports remain separate. Feed counters cover the most recent collector run, while alert rows follow the selected time and device filters. Each hit is attached to the corresponding traffic transaction. Matching never adds traffic bytes.

The portable CLI checks rules without changing the active list. From the repository root, run the following with a development build.

```sh
go build -o bin/wirehound-dev ./cmd/wirehound
go build -o bin/signaturedemo ./tools/signaturedemo
bin/signaturedemo --pcap >logs/packet-test.pcap
bin/wirehound-dev check-rules --local-cidr 192.0.2.0/24 contracts/packet-test.rules logs/packet-test.pcap
```

Omit the capture to validate syntax alone. Repeat the prefix option for additional local networks. The example uses synthetic data and matches 12 individual packets across five rules. It is unsuitable for production detection. Running bin/signaturedemo without flags serves an isolated loopback preview for up to four hours with a disposable database. The development comparison script tools/compare_signatures.py runs a local Suricata executable on that same fixture. It disables checksum verification for the generated packets.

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

The development comparison in tools/compare_signatures.py uses two synthetic PCAPs and sixteen rules including split HTTP, response fields, regular expressions, DNS and multiple content conditions. Suricata is a development reference only. Passing these cases establishes no general provider compatibility.

## Additional conditions in rc.3

The pcre option uses a restricted, bounded Go regular expression over ASCII inputs. One expression per rule, limited to 256 pattern bytes and a bounded repetition cost. Only i, m and s flags are accepted. Lookaround, backreferences and PCRE-specific constructs are unsupported. Newline and byte semantics can differ from PCRE. The parser rejects unsupported flags. Non-ASCII buffers cannot satisfy a regular expression.

For complete captured transports, the pkthdr decoder exposes udp.hlen_too_small, udp.pkt_too_small, udp.len_invalid, tcp.pkt_too_small, tcp.hlen_too_small, icmpv4.pkt_too_small and icmpv6.pkt_too_small. UDP port 53 provides limited app-layer-event handling for dns.malformed_data, dns.not_request, dns.not_response and dns.z_flag_set. It infers direction from the resolver port. There is no claim of equivalent protocol dissection. The local census counts individual lines accepted by the parser. A mixed file containing an unsupported rule is still rejected as a whole.

For large lists, a bitmap of adjacent folded bytes can rule out packet literals before exact comparison. A bitmap hit alone cannot produce an alert. Stream and application buffers bypass this check.

## Bounds and privacy

Packet mode copies at most 2,048 bytes per Ethernet frame into volatile memory, including possible payload, even with the rule list empty. Default monitoring without the option retains the 96-byte copy limit. No packet bodies are written by the matcher. Incomplete IP bodies and fragments are skipped for matching. Unsupported frames, capture or queue loss and skipped packets can leave gaps. At most 128 packet alerts are saved per collection window of roughly one second. Additional hits count as dropped alerts. Stored metadata and rule messages are sensitive. Monitor disk consumption during trials.
