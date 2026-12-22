# Release notes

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
