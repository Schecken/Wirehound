# Private installation and offline updates

Wirehound can be distributed as files. No public listing, feed server or internet connection is needed to prepare a local update once the build tools and modules are cached. Signing verifies the source and integrity of a release. It does not encrypt the files.

## First installation

The router needs an installation mechanism before it can run the Wirehound import page. On the Slate AX look under **Applications → Plug-ins**. The [GL.iNet guide](https://docs.gl-inet.com/router/en/4/interface_guide/plugins/) describes package management. It does not establish that your version accepts a local IPK or lets you add a private source and verification key.

1. Check the model, firmware and package architecture. The arm_cortex-a7 preview is a candidate for GL-AXT1800, pending firmware confirmation.
2. Open **Check-installer.html** from a trusted private release directory in a browser with Web Crypto Ed25519 support. Check the key ID against an independent trusted record. Select the **.ipk**. The checker verifies the signed package list and the file's size and SHA-256 locally. It does not connect to the router. Anyone able to replace the checker can change its behaviour, so keep it in a trusted location.
3. Only if the stock panel supports local IPK installation, choose that IPK. Do not submit it to Firmware Upgrade, Restore or an unrelated import page. If the panel only lists known packages and offers no trusted private source option, the first GUI-only install remains blocked on that firmware. No package feeds or global trust settings are changed by Wirehound.
4. After installation, reload the Admin Panel and check **Applications → Wirehound**. Monitoring starts disabled. Verify the update key ID. The initial private build carries the verification key. The earlier unsigned preview lacks this import feature.

## Subsequent releases

Choose **Private updates → Import update**, select a newer matching **.whupdate**, review the signed version and size, then choose **Install update**. Keep the device powered and the page open. Once installed, refresh the panel and check status, settings and version. Updates restart monitoring. The running firmware and other plugins are outside the update.

The importer uses GL SDK4 admin RPC and the router's usign and opkg. Its key is scoped to Wirehound. It checks the signature, exact package and architecture, increasing version, declared length and available temporary space. It accepts up to 16 MiB in 24 KiB chunks, checks offsets and verifies the final digest before installation. An offline opkg dry run precedes the local install. There is no scheduled polling. A partially transferred file can remain in RAM until the next import or reboot. The importer rejects downgrades. Retain a known-good installer and a supported recovery path. Automatic binary rollback is not implemented.

## Maintaining the private feed

On the build machine only, retain an encrypted backup of the dedicated signing directory outside the checkout. Never copy the private key to the router, release folder, source control or a web server. For a new independent installation only, create a new usign keypair once in a private directory with mode 0700 and files with mode 0600. Replacing the key breaks update continuity for existing installations.

For each new release increment VERSION in packaging/openwrt/build.py. Run from the repository root with the existing key directory and OpenWrt usign available.

```sh
python3 packaging/openwrt/feed.py arm_cortex-a7 aarch64_cortex-a53 x86_64
```

The default key directory is ~/.local/share/wirehound-signing with feed.key and feed.pub. Each release under dist/private-feed has a separate directory per architecture. The builder refuses to overwrite a release. It produces an IPK, Packages, Packages.gz, Packages.sig, feed.pub, SHA256SUMS, an offline installer checker and the single-file update. The signed index is the same uncompressed Packages document used by opkg and by the private import file. Only the public key is embedded.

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
