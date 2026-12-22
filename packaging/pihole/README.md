# Optional Pi-hole DNS evidence

Wirehound and the Applications plugin work independently. Install this helper only when an existing Pi-hole v6 resolver handles DNS outside the monitored path. It does not change Pi-hole, DNS forwarding, firewall policy or packet accounting. The helper follows new entries in the existing query log. A supervisor can stop it at any time.

Build the optional Linux binary with `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o wirehound-dns ./cmd/wirehound-dns`. The [systemd unit](wirehound-dns.service) expects the binary under /usr/local/bin, a readable /var/log/pihole/pihole.log and a systemd version supporting LoadCredential and DynamicUser. It uses the pihole group for read access. No web API password is required.

## Enrolment

1. Generate a unique 32-byte random key for this pair of hosts. Transfer only over an authenticated, encrypted management channel. Never include the key in logs, repositories, backups for sharing or command arguments.
2. Each private configuration file contains one ASCII line with the local private IPv4 address, a space and the remote private IPv4 address, then a newline followed by exactly 32 raw key bytes. Reverse the addresses on the other host. On the collector use plugins/dns.conf inside its private data directory, service-owned mode 0600. On Pi-hole use /etc/wirehound-dns/feed owned by root with mode 0600.
3. Enable Applications in Wirehound. If already enabled, disable and re-enable it to reload the optional configuration. Verify UDP 48787 is bound only to the collector LAN address. No listener is created without the file. A bad configuration leaves standalone classification running and reports the feed unavailable.
4. Install and start the helper unit on the resolver. Verify that new observations contain the Pi-hole association marker before enabling startup. No historical log import occurs. A listener indicates readiness only. It does not prove evidence is arriving.

Each AES-256-GCM datagram carries a timestamp, client IPv4 or IPv6 address, public destination and hostname. Only the configured sender and clients within the monitor scope are accepted. Keep clocks synchronized. Names are hints. The helper accepts matching plain A or AAAA replies or cached answers directly after a query, skipping uncertain aliases and interleaved replies. It sends up to 128 answers per second. The collector retains up to 4,096 address pairs in memory for 30 seconds, suppresses conflicting names and binds to the first observed client MAC. Direct names take precedence. No URL paths, HTTP content, DNS history or resolver credentials are exported. The normal Wirehound metadata retention policy applies to labelled traffic.

To disconnect, disable and stop wirehound-dns.service, retire both configuration files and cycle Applications. Existing historical labels remain. The DNS server does not depend on Wirehound.
