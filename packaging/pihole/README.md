# Optional Pi-hole DNS evidence

Use this helper when Pi-hole v6 answers DNS outside Wirehound’s view. It follows new log entries without changing DNS, firewall rules, or traffic totals. It needs no API password.

Build on Linux from the source root.

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o wirehound-dns ./cmd/wirehound-dns
```

Install the binary in `/usr/local/bin`. The [systemd unit](wirehound-dns.service) needs `DynamicUser`, `LoadCredential`, and read access to `/var/log/pihole/pihole.log` through the pihole group.

In **Settings → Plugins**, find **Applications**.

![Applications in the Wirehound plugin guide on an example OPNsense installation](../../docs/showcase/guide/setup-plugins.png)

## Enrolment

1. Generate a unique 32-byte random key for this pair of hosts. Transfer only over an authenticated, encrypted management channel. Never include the key in logs, repositories, backups for sharing or command arguments.
2. Each private configuration file contains one ASCII line with the local private IPv4 address, a space and the remote private IPv4 address, then a newline followed by exactly 32 raw key bytes. Reverse the addresses on the other host. On the collector use plugins/dns.conf inside its private data directory, service-owned mode 0600. On Pi-hole use /etc/wirehound-dns/feed owned by root with mode 0600.
3. Enable Applications in Wirehound. If already enabled, disable and re-enable it to reload the optional configuration. Verify UDP 48787 is bound only to the collector LAN address. No listener is created without the file. A bad configuration leaves standalone classification running and reports the feed unavailable.
4. Install and start the helper unit on the resolver. Verify that new observations contain the Pi-hole association marker before enabling startup. No historical log import occurs. A listener indicates readiness only. It does not prove evidence is arriving.

## What reaches Wirehound

- Each AES-256-GCM datagram carries a timestamp, client IPv4 or IPv6 address, public destination, and hostname. Keep clocks synchronised. Only the configured sender and in-scope clients qualify.
- The helper forwards up to 128 matching A or AAAA answers per second, including cached results. It skips uncertain aliases and interleaved replies.
- Names are hints. Direct observations take priority. The collector holds up to 4,096 address pairs for 30 seconds, rejects conflicting names, and binds each pair to the first observed client MAC.
- Normal metadata retention applies. The helper sends no URL paths, HTTP content, historical logs, or resolver credentials.

To disconnect, disable and stop wirehound-dns.service, retire both configuration files and cycle Applications. Existing historical labels remain. The DNS server does not depend on Wirehound.
