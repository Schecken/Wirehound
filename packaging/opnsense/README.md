# Wirehound Heavy on OPNsense · lab package

This third-party package keeps packet accounting, storage, reputation lookups, dashboard and consent prompts inside Wirehound. OPNsense supplies the FreeBSD kernel, account and service controls. No Insight, NetFlow exporter, system Suricata daemon, separate database or remote service is required for collection.

## Services → Wirehound

**Receive local Suricata alerts** is off by default. Enabling it starts a loopback UDP listener on port 5514 when Wirehound restarts. It leaves the gateway IDS and syslog configuration untouched. Follow [Choose an alert source](../../docs/quickstart.md#choose-an-alert-source) to configure a local sender or install an independent engine. The local receiver works in sampled mode.

The local third-party package adds a native page to **Services → Wirehound**. Installing it reloads configd and refreshes the plugin caches. The page uses OPNsense authentication, the Services Wirehound privilege and the built-in form protection. The standalone executable does not install the page. The package is distributed as a local file, outside the public plugin catalogue.

1. Choose the assigned LAN. The page derives the device and local network from an enabled LAN or optional interface with a static IPv4 address. WAN is excluded. An existing LAN file locks the history to its original device and network. Back up before migrating history.
2. Choose a loopback web GUI port from 1024 through 65535. The default is 8787. This changes only Wirehound. Reserve a free port, forward it over SSH and use the displayed local address. The code stays in the private service output and changes after a restart.
3. Choose **Applications only** for lightweight service labels, **Applications + nDPI** for selective packet samples up to 2 KiB, **All plugins** to permit 16 KiB copies and additional engines, or **Off** to suspend plugins. Install and enable each separately under **Settings → Plugin manager**. See the [capture limits](../../docs/11-operator.md#offline-plugin-manager).
4. Check **Enable Wirehound now and at boot**, then **Save and apply**. Applying while enabled causes a brief monitoring gap. Clear the box and save to stop collection and remove automatic startup. Temporary stops from the service widget do not clear startup. The page blocks changes during an unconfirmed supervised trial.
5. On failure, check service state and the saved settings. A failed start attempts to restore the prior LAN file, options, boot marker and running state. An unreachable supervisor or failed restore requires operator recovery. An appliance backup of config.xml includes the form settings. Wirehound history and generated files require their own backup. Reapply the page after restoring the appliance configuration.

## Optional LAN HTTPS

Loopback remains the initial listener. For a private static IPv4 /24, configure the monitored LAN first. As root run `sh packaging/opnsense/setup-https.sh LAN_ADDRESS` from the verified source checkout on the appliance. This creates a dedicated one-year self-signed certificate and a legacy login credential. Restart Wirehound. Under **Services → Wirehound** choose **LAN dashboard access** and apply.

Both shared modes let everyone allowed on this LAN view live traffic and configure the diagram, installed plugins, alerts and update schedules without a separate Wirehound login. The OPNsense Services page controls service startup and plugin availability. Share only on trusted networks.

- **HTTPS · shared settings** encrypts the shared dashboard. Prefer this option.
- **HTTP · shared settings** exposes the same data and controls without encryption. Anyone on the path may read or modify them.
- **HTTPS · sign-in required** preserves the legacy behavior on upgrades unless an open viewer mode has been selected. This mode uses the root-only credential at `/usr/local/etc/wirehound-https/access`. Keep it private. The separate loopback listener retains its single-use sign-in.

Use **Download public certificate** on the authenticated Services page. Compare its SHA-256 fingerprint before trusting it for that host. Some clients require a trusted issuing CA. A self-signed leaf cannot automatically make devices trust it. Never distribute the private key. Back up the HTTPS directory separately from config.xml. No WAN listener or firewall change is added.

## Firmware plugin installation

System → Firmware → Plugins lists packages supplied by configured repositories. A local package file alone does not appear there. The disconnected test used a signed local FreeBSD repository containing the matching firmware package and Wirehound. After a trusted repository is configured, refresh the catalogue, choose os-wirehound and confirm the third-party prompt. Check Services → Wirehound afterwards. The firmware installer can update catalogues and remove orphan packages. The protected first-install procedure uses a verified local file and leaves the appliance repository configuration unchanged.

## Scope

The monitor opens one read-only, non-promiscuous FreeBSD amd64 Ethernet BPF device. With All plugins selected the package sets `--plugin-dir /usr/local/share/wirehound/plugins` and limits transient copies to 16 KiB, locks the device, drops to the service account and parses headers. These copies can contain payload. Only directional metadata and matching alert details are stored. In Applications only mode, candidate QUIC client Initials also qualify for the 2048-byte limit. Without full inspection the monitor normally copies 96 bytes. Selected UDP discovery packets and TCP handshake or HTTP request candidates use up to 2048 bytes transiently. It groups equal endpoints, ports, protocol and VLAN for about a second. The live view covers the most recent minute. Kernel and queue drops mark coverage partial. The device clock supplies processing time. Hardware offloads, tunnels, unsupported link types, fragmentation and traffic that never crosses the selected interface can affect visibility. Choose the LAN side only. Changing interface or address scope requires a separate dataset.

The appliance preset keeps Heavy's two-second refresh, 8,192 record queue and one-minute rollup. It limits metadata to a 2 GiB budget, disables recording and delivery, and uses a 192 MiB Go soft memory limit on two Go execution threads. RSS can exceed that limit. At the metadata guard the collector stops instead of silently overwriting records. The monitor automatically compacts old detail and shortens retention under pressure. See the [operator guide](../../docs/11-operator.md) for setup, opt-in startup, signing and recovery. Do a sustained write-rate test before relying on the history targets.

The [private passive engine](../../docs/10-packet-rules.md) starts on enable with bundled event signatures. Its RSS is additional to the Go memory target. The signature view also reads imported EVE findings. No Athar scanner runs. Local IPv4 DROP comparisons cover displayed recent transfers. All internet list downloads require explicit confirmation. Neither boot nor polling requests a database from a provider.

## Reproduce in an isolated guest

Run `sh tools/stage-opnsense.sh` from the repository root using the populated Go module cache and an offline directory of pinned FreeBSD packages specified by `WIREHOUND_FREEBSD_PACKAGES`. See [engine inputs](../heavy/README.md). Transfer the resulting bundle.tar from dist/opnsense to a clean, disconnected amd64 OPNsense guest. Confirm its checksum against SHA256SUMS. In a private writable directory extract it and run `sh build.sh`. Only the guest needs FreeBSD pkg. The stage archive is build input, not an installable package.

Before installing the plugin, run `WIREHOUND_DISPOSABLE_VM=yes sh standalone-test.sh` in the isolated guest. It runs the binary directly against a synthetic interface, checks privilege drop and the authenticated Wires API, then checks for exactly 384 upload bytes. The test leaves a private fixture directory in the disposable guest. Compare the executable SHA-256 with the standalone FreeBSD archive from the same build.

Run `WIREHOUND_DISPOSABLE_VM=yes sh guest-test.sh` only on that disposable test guest. This test creates an account, synthetic Ethernet pair, private configuration and database. It installs and removes the package and checks traffic totals. Destroy the guest afterwards. The test deliberately retains data after removal. Do not run this test on a firewall carrying household traffic.

## Service contract

The package leaves initial interface selection to the operator. A root-owned /usr/local/etc/wirehound.lan contains one line with two fields, for example `em1 192.0.2.0/24`. There is no shell evaluation. The service refuses unconfigured startup. Use the OPNsense service controls or /usr/local/etc/rc.d/wirehound with start, status, restart or stop. Refresh configd after installing or removing actions. The private /var/run/wirehound/access.txt contains a one-time code. Forward loopback port 8787 over SSH using the same port at both ends. Do not open a WAN listener.

On rollback stop the service and remove os-wirehound. Preserve /var/db/wirehound, the LAN configuration and service account for recovery. Verify the process and listener have exited. No firewall, interface, DNS or NetFlow changes are needed for normal service operation.

## Verification record

In an isolated OPNsense 26.1.6 serial live guest on FreeBSD 14.3-RELEASE-p10 amd64, the private package installed and was listed by pluginctl. The service refused unconfigured startup, ran as wirehound, listened on 127.0.0.1:8787 and survived a restart. The OPNsense configctl start, status, restart and stop actions succeeded. Package removal stopped the process and retained the database. A subsequent installation reused the data. The authenticated page showed Heavy, the selected interface, rolling minute and detection data.

On an isolated Ethernet pair three 128-byte IP packets produced exactly 384 bytes. A second virtual network stack then returned five 128-byte and 300 1,228-byte echo replies. Cumulative totals were 369,424 bytes uploaded and 369,040 downloaded with zero queue and kernel drops. Process RSS samples were 18,232 and 19,736 KiB. The second test used a virtual network inside the guest and did not involve a physical NIC. This is a functional check, not a throughput benchmark.



The LAN access selector also offers **HTTPS · dashboard password**. Enter at least 12 characters on first setup. Later saves keep the verifier when the field is blank. This is a shared Wirehound password, separate from OPNsense. It grants the same dashboard controls to people who sign in. Existing shared LAN mode is preserved until you choose the password option.
