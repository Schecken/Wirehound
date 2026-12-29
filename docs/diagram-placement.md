# Running the dashboard away from the gateway

Opening the dashboard elsewhere still uses the collector’s CPU and disk. **Pause** stops browser polling while capture continues.

## Compare before moving

Compare equal periods with the dashboard closed, paused, then refreshing every 10 and 30 seconds. Keep traffic and settings similar. Repeat with a second viewer. Watch CPU, memory, swap, disk latency, missed frames, and LAN and WAN latency. Avoid speed tests during the comparison.

![Refresh rate menu with 30 seconds selected](showcase/guide/refresh.png)

*Open the clock control and compare 10 seconds with 30 seconds on the same dashboard.*

## Candidate layouts

| Placement | Trade-off |
| --- | --- |
| Gateway | Simplest packet visibility. Start here if resources allow. |
| FreeBSD amd64 VM | Use separate management and receive interfaces. Mirror both LAN directions. Joining a bridge alone is insufficient. Start a trial with 2 vCPUs, 2 GiB RAM, and 32 GiB disk. Verify synthetic traffic before mirroring live data. Keep the VM outside the forwarding path. |
| Linux VM | Receive NetFlow v9. Flow records lack packet evidence for names, fingerprints, and Suricata. A remote dashboard cannot query live gateway SQLite directly. |

Keep SQLite on local disk. Use separate datasets to check direction, duplicates, service labels, load, and drops. Preserve the original installation. To revert, stop the trial collector, remove its feed, and restore the previous service state.
