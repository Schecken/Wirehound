# Install Wirehound on a test router

Wirehound adds a dashboard to your existing firmware. **Never upload a package to Firmware Upgrade or Restore.** Use a spare router. Keep your main gateway running.

## Downloads

**[Download Wirehound Setup for Linux x86-64](https://github.com/Schecken/Wirehound/releases/latest/download/Wirehound-Setup)** · [Check file hashes](https://github.com/Schecken/Wirehound/releases/latest/download/SHA256SUMS) · [Manual packages](#manual-installation)

Setup includes installation and removal. Download optional engines separately. Run `sha256sum Wirehound-Setup` in the download folder. Compare the result with a trusted copy of the checksums before running Setup. There’s no public package feed.

[Third-party notices](https://github.com/Schecken/Wirehound/releases/latest/download/THIRD_PARTY_NOTICES.txt)

## Guided installation

You need a Linux x86-64 computer with OpenSSH and a compatible **opkg** router. This download covers the two [listed architectures](#manual-installation). Use the [APK lab instructions](lab/INSTALL.md) for apk instead.

### 1. Open the wizard

Connect by Ethernet and keep the router’s existing internet connection. Open a terminal in the download folder.

```sh
chmod u+x Wirehound-Setup
./Wirehound-Setup
```

Keep the terminal open. If the browser doesn’t open, paste the full private link into it. Don’t share the link.

### 2. Check your router

Enter the router’s main LAN address and select **Check router**. Setup identifies the edition.

![Wirehound Setup with the router address and Check router button](../../docs/showcase/setup-connect.png)

Verify the SSH host key before accepting it. Stop on an unexpected change. Enter the router’s SSH password only in the terminal if prompted.

### 3. Review and install

Check the model, firmware, and edition. If a check fails, follow the message and check again. **Already installed** means you can skip to the last screen below.

![Standard OpenWrt review showing compatibility, storage, memory, and Back up and install](../../docs/showcase/setup-review.png)

On supported ARM64 routers, [nDPI and Suricata](../../docs/optional-engines.md) are optional. Place their signed files beside Setup before checking the router. Select either, both, or neither. Choose **Review selection** after changing a choice.

![Optional engines in Wirehound Setup](../../docs/showcase/setup-plugins.png)

Select **Back up and install** once. Stay connected. Setup verifies a settings backup in your home folder. Keep it private. It may contain passwords and excludes firmware and traffic history. If interrupted, check the router again before retrying.

### 4. Start monitoring

Keep the backup at the location shown. Sign in to the router’s usual administration page over HTTPS and refresh it.

- **GL.iNet** — Open **Applications → Wirehound**. Turn on **Monitor the main LAN**, choose **Password · HTTPS**, set a unique Wirehound password, and select **Apply**.
- **Standard OpenWrt** — Open **Services → Wirehound** in LuCI. Follow the setup steps, select **Main LAN**, choose your storage and access settings, and select **Start monitoring**.

![GL.iNet installation complete with a sample backup location and instructions for turning on monitoring](../../docs/showcase/setup-finish.png)

### Already installed?

For a running password-protected dashboard, choose **Open dashboard** and verify its certificate fingerprint against the router panel before signing in. Otherwise, use the panel above.

![Existing GL.iNet installation with the Open dashboard button](../../docs/showcase/setup-existing.png)

Download a file through the router and check that your device’s traffic increases. The default RAM history clears on reboot. When finished, press **Ctrl+C** in the terminal to close Setup. Monitoring continues on the router.

## Uninstall with the wizard

1. Run the same installer and select **Check router**. On **Already installed**, select **Uninstall Wirehound**.
2. Check the router address and edition. Close any other router settings pages. **Cancel** returns to the dashboard link without changing the router.
3. Choose **Back up and uninstall**. Wait for **Wirehound uninstalled** and keep the backup folder private. It contains the router settings archive and a separate copy of Wirehound settings.

![Uninstall confirmation with the router, edition, Cancel, and Back up and uninstall](../../docs/showcase/setup-uninstall.png)

Recording stops and settings remain disabled. History stays on the router, outside the backup. Save RAM history before rebooting. Retained settings block a fresh wizard install. Review them before reinstalling manually. Managed lab users must use their [original installer](lab/INSTALL.md).

## Manual installation

[All architectures and OpenWrt APK pairs](https://github.com/Schecken/Wirehound/releases/latest)

Match the exact architecture from `opkg print-architecture` and the installed firmware. Choose **one** edition. GL.iNet SDK4 in Router mode uses one plug-in. Stock OpenWrt with LuCI needs both files, even on GL.iNet hardware.

| Firmware | Exact architecture | Manual packages |
| --- | --- | --- |
| GL.iNet | `aarch64_cortex-a53_neon-vfpv4` | [GL.iNet plug-in](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-gl_1.0.0-9_aarch64_cortex-a53_neon-vfpv4.ipk) |
| Standard OpenWrt | `aarch64_cortex-a53_neon-vfpv4` | [Wirehound](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound_1.0.0-15_aarch64_cortex-a53_neon-vfpv4.ipk) + [LuCI controls](https://github.com/Schecken/Wirehound/releases/latest/download/luci-app-wirehound_1.0.0-15_all.ipk) |
| GL.iNet | `x86_64` | [GL.iNet plug-in](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound-gl_1.0.0-9_x86_64.ipk) |
| Standard OpenWrt | `x86_64` | [Wirehound](https://github.com/Schecken/Wirehound/releases/latest/download/wirehound_1.0.0-15_x86_64.ipk) + [LuCI controls](https://github.com/Schecken/Wirehound/releases/latest/download/luci-app-wirehound_1.0.0-15_all.ipk) |

Verify the files against [SHA256SUMS](https://github.com/Schecken/Wirehound/releases/latest/download/SHA256SUMS). For APK-based lab routers, see the [lab installation guide](lab/INSTALL.md).

[Build and test the desktop wizard](wizard/README.md).

## 1. Choose one edition

Check [GL.iNet hardware notes](glinet/README.md) or [stock OpenWrt requirements](README.md). If no row matches, stop. Never force an architecture or dependency mismatch.

## 2. Get ready

1. Use Ethernet. Make sure traffic passes through this router, including when it uses a Wi-Fi uplink.
2. Back up settings to your computer. In LuCI, select **System → Backup / Flash Firmware → Generate archive**. On GL.iNet, follow the [settings backup instructions](https://docs.gl-inet.com/router/en/4/tutorials/how_to_upgrade_downgrade_router/). Protect the archive and save history separately.
3. Check `ubus call system board`, `df -h /overlay /tmp`, and `free`. Allow space for installation, temporary files, and future updates. Stop if space is low.
4. For SSH commands below, use a **fresh installation**. Open a terminal in the verified package folder, substitute the main LAN address for `ROUTER`, verify its SSH key, and stop on any error.

## 3. Install the package

### GL.iNet

In [Applications → Plug-ins](https://docs.gl-inet.com/router/en/4/interface_guide/plugins/), install `wirehound-gl` from a trusted catalogue or select its verified IPK if local uploads are supported. [Private update files](glinet/INSTALL.md) require an existing signed installation.

If neither option appears, save the verified IPK as `wirehound.ipk` and use SSH.

```sh
ssh root@ROUTER 'test ! -e /etc/config/wirehound && mkdir -m 700 /tmp/wh-install'
scp -O wirehound.ipk root@ROUTER:/tmp/wh-install/
ssh root@ROUTER 'cd /tmp/wh-install && sha256sum wirehound.ipk'
```

Compare the displayed SHA-256 digest with the original supplied by your trusted builder. Only if they match, run the installation command.

```sh
ssh root@ROUTER 'cd /tmp/wh-install && opkg install ./wirehound.ipk && rm ./wirehound.ipk'
```

Refresh the GL.iNet Admin Panel over HTTPS. Under **Applications → Wirehound**, enable **Monitor the main LAN** and keep port **8787**.

- **Password · HTTPS** — Enter a unique password twice (at least 12 characters), select **Apply**, then **Open dashboard**. Before signing in, compare the certificate SHA-256 fingerprint against the panel. Stop on a mismatch. Recheck after each restart.
- **Router only** — Select **Apply** and use the tunnel in step 4.

If the menu is missing, check the [panel requirements](glinet/README.md) before continuing.

For a fresh SSH installation with a missing menu, you can start the same monitor from your computer.

```sh
ssh root@ROUTER '/usr/libexec/wirehound-panel apply 1 loopback 8787'
```

Check that the reply begins with `1 1 loopback 8787` and ends in `ok`. The first two numbers mean enabled and running. If the command reports `restored`, the old settings were put back. Check free space and port availability before trying again.

### Standard OpenWrt

Save the matching opkg pair as `wirehound.ipk` and `luci-app-wirehound.ipk`.

```sh
ssh root@ROUTER 'test ! -e /etc/config/wirehound && mkdir -m 700 /tmp/wh-install'
scp -O wirehound.ipk luci-app-wirehound.ipk root@ROUTER:/tmp/wh-install/
ssh root@ROUTER 'cd /tmp/wh-install && sha256sum *.ipk'
```

Compare both checksums with the values from the trusted builder. If both match, run

```sh
ssh root@ROUTER 'cd /tmp/wh-install && opkg install ./wirehound.ipk ./luci-app-wirehound.ipk && rm ./wirehound.ipk ./luci-app-wirehound.ipk'
```

Refresh LuCI. Open **Services → Wirehound**. Choose **Main LAN**, **Router RAM**, **Router only · SSH tunnel**, and port **8787**. Select **Start monitoring**.

## 4. Open the dashboard and check traffic

**For Router only access**, replace `ROUTER` on your computer and open the private connection.

```sh
ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:8787:127.0.0.1:8787 root@ROUTER
```

In that SSH window, run `cat /tmp/wirehound-run/access`. Keep the code private. Leave the window open and sign in at [http://127.0.0.1:8787/](http://127.0.0.1:8787/). If port 8787 is busy, select a free port in Wirehound and use that same number in both places in the tunnel and in the browser address.

**Traffic check.** Download a known file on the connected computer. Check that your device appears and downloaded bytes increase. If the dashboard opens but traffic is missing, check that the computer uses this router and review **Settings → Monitoring → Traffic visibility**. Network acceleration can hide traffic. A working dashboard alone does not prove complete accounting.

The default Lite profile keeps history in RAM and summarises traffic in five-minute intervals. Detailed privacy incidents require one-minute history. An unavailable report does not mean no tracking occurred. For longer retention, check whether your build supports [USB storage](glinet/README.md) before changing settings.

## 5. Stop or remove it

Closing SSH ends tunnel access. Monitoring continues until you disable it and apply the change in the router panel. For the SSH shortcut above, run `ssh root@ROUTER '/usr/libexec/wirehound-panel apply 0 loopback 8787'`. Check internet access.

To uninstall on GL.iNet, remove **wirehound-gl** under **Applications → Plug-ins**. On stock OpenWrt, remove **luci-app-wirehound** before **wirehound** using the [manual removal steps](README.md#stop-restore-or-remove) for opkg or the [managed installer](lab/INSTALL.md) for managed builds. Settings and saved history can remain. Keep your backup until you have checked routing and sign-in.
