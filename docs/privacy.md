# Privacy in Wirehound

Wirehound processes traffic and stores history on your hardware. The dashboard and reports work offline. No cloud account is required. Wirehound sends no usage reports to its developers.

**For a private setup**, use [HTTPS with a password](quickstart.md#optional-dashboard-password), choose [encrypted storage](11-operator.md#optional-encrypted-storage) before collecting history, and leave external integrations off.

## What can Wirehound see?

Devices appear as they exchange traffic past the monitor. No scan or device app is needed. Quiet devices and traffic that bypasses the monitor can be missing.

- **Connections** show addresses, ports, times, and bytes sent and received. Visible hostnames and recent DNS queries can help identify services.
- **[Probable providers](ad-privacy.md#what-does-a-probable-provider-mean)** estimate where some unnamed traffic went. Several services can share a server.
- **Encrypted traffic** stays encrypted. A VPN can reveal its endpoint, timing, and volume. Forwarded traffic may appear under the gateway’s address without identifying the client.

## Investigate a privacy concern

Open **Daily report → Privacy**, select a device, and expand a **Privacy incidents** card. Check who used the address at the time, then review the hosts and bytes sent.

![Privacy incidents for the selected day with 20 ID5 hosts in one card](showcase/guide/incidents.png)

*One card can cover many hosts. A shared address makes attribution uncertain.*

If your TV contacts an ad service, review personalised advertising on the TV and in the streaming app. Change one setting and repeat the activity. A connection alone cannot confirm that an ad played or an identifier was shared.

On a supported direct monitor, a signed-in administrator can enable **Settings → Privacy & ads → Check readable ad requests**. This saves [recognised field types](ad-privacy.md#optional-checks-on-a-direct-monitor) and discards their values. Disabling it stops new checks. Earlier results expire normally.

![Check readable ad requests switched off](showcase/guide/field-check.png)

*Field checks are off by default.*

## Who can see the history?

Dashboard users can see device activity and destinations. Shared LAN access may also allow settings changes. HTTP exposes dashboard data in plain text. Limit access to trusted users.

**Packet recording is separate and off by default.** Recordings can include messages or identifiers. Protect them, screenshots, and exports as carefully as the database.

## How long does history stay?

[Retention](dashboard.md#compare-profiles) depends on the profile, available space, and traffic volume. RAM-only history disappears on reboot. Backups and exports can outlast dashboard records.

**Encryption at rest is optional and off by default.** On supported systems, Wirehound can require an encrypted volume for its database and backups. The operating system manages the key. Changing locations leaves old files in place. [Restore earlier history to encrypted storage](11-operator.md#enable-and-verify) and verify it before retiring any original. Protect exports separately.

## When can information leave the monitor?

- **Updates** reveal your public IP and requested file to the publisher. Offline imports are available. **Check V2Fly** requests suggestions from GitHub with permission.
- **Name lookups** can send an address to a DNS resolver that may forward the query.
- **Alert delivery** shares configured details with the destination and anyone who can read it.
- **Remote viewing and exports** send data to another browser or create another copy.

[Dashboard guide](dashboard.md) · [Advertising and tracking evidence](ad-privacy.md) · [Daily reports](daily-report.md)
