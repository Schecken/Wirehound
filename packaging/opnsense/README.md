# Wirehound Heavy on OPNsense · lab package

This local FreeBSD amd64 package adds **Services → Wirehound**. The standalone executable does not add this page. Use an isolated test appliance first. Verify the package and keep a separate [history backup](../../docs/heavy-reference.md#capacity-and-confirmed-recovery-copies) before upgrades.

[Download the amd64 package](https://github.com/Schecken/Wirehound/releases/latest/download/os-wirehound-1.0.0_19.pkg) · [Verify the download](https://github.com/Schecken/Wirehound/releases/latest)

The public build includes Applications and Athar. Suricata and nDPI engines are separate.

## Firmware plugin installation

**Fresh lab install from a file** · On a disposable, disconnected OPNsense guest with no previous installation or history, verify the package signature and firmware compatibility. As root, run `pkg add ./os-wirehound-VERSION.pkg` using the actual filename. Open **Services → Wirehound**. For existing installations, follow the [backup and recovery procedure](../../docs/heavy-reference.md#setup-and-recovery) before changing packages.

**System → Firmware → Plugins** lists configured repositories only. With a trusted repository configured, refresh the catalogue, choose **os-wirehound**, and confirm the third-party prompt. Check for other package changes. Installation reloads configd and plugin caches.

For local traffic classification and rule alerts, install [signed optional plugins](../../docs/optional-engines.md) from the dashboard after setup.

## Services → Wirehound

1. Sign in with the Services Wirehound privilege. Choose an enabled LAN or optional interface with a static IPv4 address. Existing history is tied to its interface and network. Back up before changing either.
2. Choose a free dashboard port (1024–65535, default 8787). Start with loopback and an [SSH tunnel](../../docs/quickstart.md#same-host-opnsense-trial--freebsd-amd64), or [configure LAN access](#optional-lan-https).
3. Select [plugin access](../../docs/11-operator.md#offline-plugin-manager). **Applications only** is the lightest option for service names. Install and enable individual plugins under **Settings → Plugins**.
4. Check **Enable Wirehound now and at boot** and choose **Save and apply**. Verify that capture counters increase. Applying interrupts monitoring briefly. Clear the checkbox and save to disable startup. A widget stop is temporary.
5. Choose **Open dashboard** if a LAN address is configured. **Refresh** discards unsaved edits.

**Receive local Suricata alerts** starts a loopback UDP listener on port 5514 after restart. It works in sampled mode. [Configure the sender separately](../../docs/quickstart.md#receive-from-a-local-ids). Leave it off unless needed.

If startup fails, check settings and service status. Wirehound attempts to restore the previous files and running state. A failed restore requires operator recovery. An unconfirmed trial locks edits. Appliance `config.xml` saves form settings only. Back up history, credentials, and generated files separately. Reapply settings after restoring the appliance configuration.

![OPNsense Services → Wirehound with HTTPS, dashboard password, and encrypted GELI storage selected](../../docs/showcase/guide/setup-opnsense.png)

## Optional LAN HTTPS

Keep loopback access unless you need a LAN listener. For a monitored private IPv4 /24 with a static address, run `sh packaging/opnsense/setup-https.sh LAN_ADDRESS` once as root from verified source on the appliance. It creates a one-year self-signed certificate and a legacy credential. Restart Wirehound and apply **LAN dashboard access**.

| Mode | Who can view traffic and change dashboard settings |
| --- | --- |
| HTTPS · dashboard password | Anyone with the shared Wirehound password. Use at least 12 characters. Leave blank on later saves to keep it. This is separate from OPNsense. |
| HTTPS · sign-in required | Users with the legacy credential in the root-only file `/usr/local/etc/wirehound-https/access`. |
| HTTPS · shared settings | Everyone on the permitted LAN, without a Wirehound login. |
| HTTP · shared settings | Everyone on the permitted LAN. Traffic and controls are unencrypted. |

Prefer HTTPS with a password. Use **Download public certificate** on the authenticated Services page and compare its SHA-256 fingerprint before trusting it. Some clients require a trusted issuing CA. Never distribute the private key. Back up the HTTPS directory separately. No WAN rule is needed.

## Encrypted history

**History location → Encrypted GELI volume** is optional. Unlock the volume outside Wirehound. Mount UFS directly from its `/dev/*.eli` provider at `/mnt/wirehound`. The root-owned mount must allow root writes and service traversal (for example 0755). Wirehound creates a private `data` directory.

Mount before startup or restart after unlock. An unverifiable provider prevents protected startup. Switching storage selects existing data without moving it. The default path is `/var/db/wirehound`. See [performance, migration, and recovery](../../docs/heavy-reference.md#optional-encrypted-storage).

## Scope

Use the LAN side. The monitor opens read-only, non-promiscuous BPF capture and drops to the service account. It aggregates matching endpoints, ports, protocol, and VLAN for about a second. Offloads, tunnels, fragmentation, and same-switch traffic can hide activity.

- **Sampled modes** usually copy 96 bytes and up to 2 KiB for selected packets.
- **All plugins** permits 16 KiB transient copies, including payload. [Suricata](../../docs/10-packet-rules.md) runs only when enabled and uses additional memory.
- **Appliance limits** include two-second refresh, one-minute summaries, a 2 GiB metadata budget, and a 192 MiB soft Go memory limit. Actual memory can exceed this. Recording and policy delivery start disabled. Detail can expire early under pressure. Collection stops at the storage guard. Monitor drops and disk use under load.

## Reproduce in an isolated guest

1. [Stage pinned engine inputs](../heavy/README.md) with the Go cache populated. Transfer `dist/opnsense/bundle.tar` to a clean, disconnected amd64 OPNsense guest. Verify against `SHA256SUMS`, extract privately, and run `sh build.sh`. The bundle is build input.
2. Before installing, run `WIREHOUND_DISPOSABLE_VM=yes sh standalone-test.sh`. Expect privilege drop, authenticated API access, and 384 upload bytes. Compare the FreeBSD executable hash with the same standalone build.
3. Only in that disposable guest, run `WIREHOUND_DISPOSABLE_VM=yes sh guest-test.sh`. It creates an account, interfaces, and test data, then installs and removes the package. Destroy the guest afterwards. Never run these tests on a working gateway.

## Service contract

The package leaves initial interface selection to the operator. A root-owned /usr/local/etc/wirehound.lan contains one line with two fields, for example `em1 192.0.2.0/24`. There is no shell evaluation. The service refuses unconfigured startup. Use the OPNsense service controls or /usr/local/etc/rc.d/wirehound with start, status, restart or stop. Refresh configd after installing or removing actions. The private /var/run/wirehound/access.txt contains a one-time code. Forward loopback port 8787 over SSH using the same port at both ends. Do not open a WAN listener.

On rollback stop the service and remove os-wirehound. Preserve /var/db/wirehound, the LAN configuration and service account for recovery. Verify the process and listener have exited. No firewall, interface, DNS or NetFlow changes are needed for normal service operation.

## Applications and nDPI

Apply **Applications + nDPI**, then install and enable both in the plugin manager. Standalone Heavy uses `--apps-ndpi --plugin-dir /absolute/catalog`.

Every five seconds the reader accepts up to 384 packet prefixes, at most six per untagged TCP or UDP tuple. Its deadline is three seconds. Labels can apply to that tuple for 90 seconds. Existing names take priority. Skipped samples still count toward traffic totals. Check classification and failure counts on the plugin card.

Standalone `--eve-metadata /absolute/readable/eve.json` reads up to the last MiB every five seconds. It uses unambiguous recent TLS or HTTP names matching both endpoints and ports. It leaves external service permissions alone.

Rebuilding nDPI requires the four pinned packages in `packaging/heavy/ndpi.sha256` alongside engine inputs.

## Guest network

On FreeBSD amd64, an optional second LAN can share the primary monitor. Place a single line in the root-owned file `/usr/local/etc/wirehound.guest` with the guest interface name and its assigned private IPv4 address including the prefix length, for example `vlan10 10.20.0.1/24`. Use a distinct subnet. Restart only Wirehound. Remove the file and restart Wirehound to return to one interface.

The standalone equivalent is `--guest-interface vlan10 --guest-cidr 10.20.0.1/24`. Use the LAN side of the router. The two capture devices share one dataset and the main dashboard access rules. Traffic crossing both LANs is counted once. Only the configured guest IPv4 range is added. Same-switch traffic, offloaded packets and clients hidden behind another NAT may be absent.

Watch for missed frames and offloaded traffic after adding the second interface.

### Before expanding a gateway disk

Schedule a recording pause. Preserve a separate, verified cold backup and test a restore. Check the current database with the operator script from this checkout. It requires the SQLite command line tool and can take several minutes on a large database.

```sh
sh packaging/opnsense/check-history.sh /var/db/wirehound/wirehound.db
```

Use the actual history path if storage is encrypted. Keep Wirehound stopped through the shutdown, disk change, restart, and filesystem growth. Record the existing startup preference and prevent automatic startup during the maintenance window. Verify that the collector has exited before taking a powered-off snapshot. Never move an active swap partition.

Run the check on the stopped database before maintenance, after reboot before growing the filesystem, and again after growth. Compare the minute counts and saved report checksums. Stop on any error or unexplained difference. Preserve the database, journals, and snapshot together. Do not automatically repair, replace, or merge history.

Once the checks pass, restore the startup preference and verify that capture and new minutes advance. Repeat the check after resumed writes. A check during recording holds a read transaction, so allow space for the write-ahead log. Monitor storage during long checks. These checks can detect structural and reference errors but cannot prove that every historical observation was recorded.
