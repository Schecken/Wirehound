# Release notes

## 1.1.0

- Wirehound is now MIT licensed. Optional engines retain their original terms.
- Install [signed nDPI and Suricata plugins](docs/optional-engines.md) separately or choose them during fresh ARM64 router setup.
- Check memory before installation and reject altered or unsigned engine uploads.
- Update OPNsense to revision 19, GL.iNet to 9, and OpenWrt to 15. The embedded application still reports 1.0.0.

## 1.0.1

- Stock OpenWrt core and LuCI packages now share revision 14 across opkg and apk builds. Managed feeds use the same SDK recipe.
- Compare seven days in Daily report → Changes, inspect hourly Video, Social, and Other traffic, and compare uploads and downloads through matching hours. Older reports show totals where the breakdown is unavailable.
- Explore local processing, optional encrypted storage, and outbound connections in the [privacy guide](docs/privacy.md). Try the new device privacy examples and daily comparison in the tour.

- Discover active devices from observed traffic and organise the network diagram by configured subnet.
- Review advertising and analytics contacts by provider. Recognised VPN traffic has separate visibility limits.
- Compare daily traffic and investigate unusual uploads. Review urgent alerts first, hide matching repeats, and restore them from History.
- Use alert actions directly on the card, including on narrow screens.
- Build a guided installer for compatible GL.iNet and OpenWrt routers. Verify hardware and storage requirements before use.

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
