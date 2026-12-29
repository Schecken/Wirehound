# Private installation and offline updates

![Wirehound in the GL.iNet test panel](panel-1040.png)

Use a signed `wirehound-gl` IPK first. Wizard packages have no update key. Signed files authenticate the publisher and contents but remain readable.

## First installation

1. Check firmware and `opkg print-architecture`. The tested Slate AX 4.8.5 label was `aarch64_cortex-a53_neon-vfpv4`. Other versions can differ.
2. Open a trusted **Check-installer.html** in a browser supporting Web Crypto Ed25519. Verify its key ID independently and choose the IPK. The checker verifies the signed list, size, and digest locally.
3. Use [Applications → Plug-ins](https://docs.gl-inet.com/router/en/4/interface_guide/plugins/) if local uploads are supported or follow [manual SSH installation](../START-HERE.md#manual-installation). Never use Firmware Upgrade or Restore.
4. Refresh **Applications → Wirehound** and verify the update key ID. Fresh installs start disabled.

## Subsequent releases

Choose **Private updates → Import update**, select a newer matching **.whupdate**, review the signed version and size, then choose **Install update**. Keep the device powered and the page open. Once installed, refresh the panel and check status, settings and version. Updates restart monitoring. The running firmware and other plugins are outside the update.

The GL SDK4 importer checks signature, architecture, increasing version, length, space, offsets, digest, and an offline opkg dry run. The 16 MiB limit applies to each update. Transfers use 24 KiB chunks. Partial uploads may remain in RAM until the next import or reboot. No scheduled polling, downgrades, or automatic binary rollback. Keep a known-good installer and recovery path.

## Maintaining the private feed

Keep an encrypted backup of the existing usign keys outside the checkout. Create a keypair only for a new installation. Changing keys breaks existing updates. Use directory mode 0700 and file mode 0600. Never distribute the private key.

Increment `VERSION` in `packaging/openwrt/build.py`. From the repository root, select the required targets.

```sh
python3 packaging/openwrt/feed.py aarch64_cortex-a53_neon-vfpv4 x86_64
```

Keys default to `~/.local/share/wirehound-signing/{feed.key,feed.pub}`. Under `dist/private-feed`, each new architecture directory contains the IPK, signed index, public key, checksums, offline checker, and update file. Existing directories are refused.

## Repeat the lab tests

Use Linux with namespace support, the stock OpenWrt x86-64 24.10.2 rootfs, usign, Lua 5.1 with LuaSocket MIME, Playwright, Chromium and a local Vue 2 runtime. Use test keys only for fixture releases.

```sh
p=packaging/openwrt/glinet
sh "$p/test-fixtures.sh" logs/feed-fixtures
sh "$p/test-feed.sh" "$ROOTFS" logs/feed-fixtures
python3 "$p/test-browser-feed.py" "$VUE_RUNTIME" "$ROOTFS" logs/feed-fixtures logs
python3 "$p/test-release.py" "$(command -v usign)" "$RELEASE_DIRECTORY"
```

The test replaces the proprietary transport with a local pipe to the packaged Lua module. GL dependencies, service status and the base64 helper are simulated. The test executes real opkg, UCI and usign in a network-isolated filesystem. Only the disposable test system imports a test key into opkg. Real firmware discovery, administrator-only enforcement, upload limits, update timeouts, free flash, service restart and on-device recovery remain unverified.
