# Running the dashboard away from the gateway

A dashboard refresh reads stored traffic. It does not change forwarding rules. Database work, CPU contention and memory pressure on a shared host can still slow traffic. A capacity snapshot alone cannot identify the cause.

## Compare before moving

Run equal observation windows at similar traffic rates with the dashboard closed, paused and open on one device at 10 and 30 seconds. Compare gateway CPU, available memory, swap activity, disk latency, collector drops, LAN round trip and an existing WAN latency monitor. Repeat with a second viewer. Keep the collector and router settings fixed for all comparisons. Use the same time range and avoid speed tests on a busy household connection.

## Candidate layouts

- Keep the collector on the gateway for the simplest packet visibility. Pausing updates stops browser polling while collection continues.
- Use a dedicated FreeBSD amd64 VM on a host with spare resources for the independent interface monitor. A trial starting point is two virtual CPUs, 2 GiB of memory and a 32 GiB disk, subject to actual retention and load measurements. Give it a management interface and an isolated receive interface. The latter needs copies of both directions from the chosen LAN observation point. Simply joining the LAN bridge cannot provide that visibility. Verify that the virtual switch and guest actually deliver mirrored frames to the monitor. Test with synthetic traffic before using any live mirror. Do not put this VM in the forwarding path.
- A Linux guest can receive NetFlow v9 from an exporter. This loses packet-level evidence for DNS, TLS names, fingerprinting and Suricata. A separate Linux dashboard cannot currently query the gateway's live SQLite store remotely.

Do not stretch a live database over a network filesystem. Keep collectors in separate datasets when comparing them. Check byte direction, duplicate traffic, application evidence, resource use and drops before cutover. Keep the current installation intact for rollback. Revert by stopping the trial collector, removing the trial feed and restoring the previously recorded service state. No routing change is required.
