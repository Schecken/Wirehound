# Heavy operator guide

Use Heavy for local traffic analysis on OPNsense. Start with app names and add deeper inspection only if you need it. For standalone FreeBSD, commands, and troubleshooting, see the [technical reference](heavy-reference.md).

## Setup and recovery

1. Verify the package signature against an independently trusted key. Try the [OPNsense installation](../packaging/opnsense/README.md) in an isolated lab first.
2. Open **Services → Wirehound**. Select the LAN you want to monitor. Keep the dashboard on loopback and forward port **8787** over SSH, or configure [LAN HTTPS](../packaging/opnsense/README.md#optional-lan-https) with a password.
3. Choose plugin access below. For normal operation, **Enable Wirehound now and at boot** starts collection when you **Save and apply**. Leave automatic startup off during a supervised trial.
4. Open the dashboard. In **Settings → Monitoring**, check that capture counts rise while a device uses the internet. Check for dropped traffic before enabling more inspection.

## Offline plugin manager

Choose the lowest level that answers your question. Applying a change briefly interrupts recording.

| You want to see | Plugin access |
| --- | --- |
| Traffic totals and devices | Off |
| App names from known websites | Applications only |
| More app matches from samples up to 2 KiB | Applications + nDPI |
| Service clues from Athar or packet alerts from Suricata | All plugins, up to 16 KiB per frame |

Open **Settings → Plugins** as an administrator. Select **Requirements** to see what each plugin needs, then [install and enable it](heavy-reference.md#offline-plugin-manager).

![The Plugins panel lists Applications, nDPI, and Athar with links to their requirements](showcase/guide/heavy-plugins.png)

## What can affect the gateway

Wirehound reads copies of traffic. It shares the gateway’s CPU, memory, and disk. If routing or DNS slows down, stop monitoring and [check resource use](heavy-reference.md#what-can-affect-the-gateway). Keep independent console access and a tested off-device backup before making changes.

## Capacity and confirmed recovery copies

Open **Settings → Storage & history → Refresh storage**. **Above reserve** must cover a fresh backup and a separate test restore. If space is tight, postpone the upgrade. Keep the previous package, configuration, and original history.

### Test a restore from a compressed cold backup

Follow the [restore procedure for your backup format](heavy-reference.md#test-a-restore-from-a-compressed-cold-backup). Restore to an unused directory. Verify the saved totals before switching.

### First-install recovery drill

Run recovery tests only on a disposable guest. Never run guest-test.sh on a household gateway. [Review installation safeguards](../packaging/opnsense/README.md).

## Optional encrypted storage

Encryption is off by default. The operating system manages the key.

### Enable and verify

Prepare an encrypted volume and test the recovery key first. Changing locations leaves earlier history on the original disk. [Follow the migration and verification steps](heavy-reference.md#enable-and-verify).

## Alert management

Select **Investigate** to check the traffic behind a match. **Acknowledge** handles one occurrence. **Don’t show again** moves [matching repeats](heavy-reference.md#alert-management) to History for everyone. Hiding a country watch covers all devices.

### Send alerts to ntfy, Telegram, or Discord

The [phone alert setup](heavy-reference.md#send-alerts-to-ntfy-telegram-or-discord) requires OpenWrt. The OPNsense plugin cannot send the full inbox directly.
