# Release notes

## 1.0.0

First stable release. The application and database format are unchanged from rc.12. The OPNsense package is 1.0.0 and the Slate 7 package is 1.0.0-1. The signed checksum list covers all published downloads.

## 1.0.0-rc.12

Initial GitHub snapshot of the current Wirehound application. The gateway installer is build 59 and the Slate 7 installer is revision 29.

- Discover active devices, arrange a shared diagram and inspect connections.
- Correlate visible DNS, TLS names and optional inspection evidence with services.
- Explore retained traffic by device, app, network and country.
- Review privacy and country alerts, confirm service labels and manage watches.
- Keep history queries separate from foreground reads within the existing cache budget.
- Use an optional shared password on standalone, OPNsense and GL.iNet installations.

Monitoring is passive and offline by default. Optional updates and lookups contact external services only when configured. Storage is not encrypted by the application. See the current [security assessment](docs/security.html).

## Verification

Automated Go tests, vet, targeted race checks, browser workflows and native gateway recovery checks passed. The current gateway and Slate builds were verified with live traffic. Short performance samples are workload-dependent. Physical iPhone/Safari, independently labelled household classification, roaming VPN clients and external notification delivery have remaining validation limits. A seven-day view only includes retained records.
## 1.0.0 qualification

- Default and OpenWrt Go suites, vet, focused race checks, browser scenarios at desktop and mobile widths, and Linux amd64 import passed. The Go advisory scan found no known vulnerabilities in the six executable checks. It does not cover native plugin or OS packages.
- An isolated OPNsense guest passed forced downgrade, upgrade, guest capture and reboot. Live OPNsense and Slate checks preserved settings. The Slate upgrade used the existing trusted public key.
- During four minutes of dashboard and history checks on each router, the gateway recorded 342,239 additional frames and the Slate recorded 191,992. Neither reported a capture or queue miss. These short observations cannot guarantee lossless monitoring.
- A gateway database read briefly took 3.07 seconds. Repeated reads were usually under a millisecond. One Slate ping was lost during an installer transfer. A repeat returned 225 of 225 on each router, with intermittent delays on the shared network path.
- Physical Apple devices, external notification delivery, VPN roaming and classification accuracy against labelled household traffic remain unverified. See the security assessment for accepted risks.
