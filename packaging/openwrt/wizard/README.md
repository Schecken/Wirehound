# Build Wirehound Setup

[Install or remove Wirehound](../START-HERE.md) with one Linux executable. It embeds the wizard, router checks, and opkg packages. The computer needs a browser, terminal, and OpenSSH.

![Wirehound Setup review screen for a standard OpenWrt router](../../../docs/showcase/setup-review.png)

## Package from the repository root

Use Python 3 and the repository Go toolchain with cached modules on Linux x86-64. Build into a new directory so older IPKs cannot enter the checksum list.

```sh
out=$(mktemp -d) &&
python3 -B packaging/openwrt/wizard/bundle.py aarch64_cortex-a53_neon-vfpv4 x86_64 --packages "$out" --output "$out/Wirehound-Setup" &&
(cd "$out" && sha256sum Wirehound-Setup */*/*.ipk > SHA256SUMS) &&
"$out/Wirehound-Setup"
```

Distribute the executable and checksum privately through trusted channels. A direct Go build without bundled files runs checks only. Use `-no-browser` to print a private link without opening it. SSH uses the default port, the root account, normal host key checks, and a temporary connection socket. Custom SSH configuration is skipped. No browser password collection or background service is required.

## Installation boundaries

The launcher binds to IPv4 loopback on a random port and checks the host, origin, and per-run token. A five-minute single-use confirmation covers one private IPv4 address and router boot. Rechecking invalidates the previous confirmation. The wizard requires the main LAN bridge address, a /24 through /30 subnet, matching opkg architecture and dependencies, enough free storage for the installed payload plus 4 MiB, 40 MiB temporary space, and 80 MiB free RAM on a 256 MiB class device or larger.

Setup verifies the settings backup, rechecks the router, checks IPK digests, runs an opkg dry run, and verifies installed versions. Existing settings, RAM history, or installed files block a fresh install. Inspect interrupted installs manually. The backup excludes history and firmware. [APK setup](../lab/INSTALL.md) is separate.

## Optional ARM64 plugins

Place the matching signed files beside the launcher before **Check router**. Only select the plugins you want. Choose **Review selection** to check the new storage and memory requirements, then confirm the installation.

| File | Purpose | Extra available RAM required |
| --- | --- | --- |
| `wirehound-ndpi-openwrt-arm64.whp` | Identify more applications | 32 MiB |
| `wirehound-suricata-openwrt-arm64.whp` | Alert on rule matches | 192 MiB |

Both start disabled. Open **Settings → Plugins** to enable one at a time and check routing performance. The installer retains verified copies on flash. A new RAM history folder after reboot installs fresh disabled copies. Removing a plugin from the dashboard leaves the installer copy intact.

## Removing Wirehound

For unmanaged opkg packages, a second confirmation checks the router boot, operation, versions, and settings hash. Pending edits or mismatches block removal. Use the [original installer](../lab/INSTALL.md) for managed packages.

Setup backs up router and Wirehound settings, stops monitoring, and removes the packages and unchanged plugin copies it staged. History and disabled settings remain. Check service state after interruptions. Review retained settings before a manual reinstall.

## Verification

```sh
go test ./packaging/openwrt/wizard
python3 packaging/openwrt/wizard/test_browser.py
python3 packaging/openwrt/wizard/test_rootfs.py /path/to/openwrt-24.10.2-x86-64-rootfs.tar.gz "$out/Wirehound-Setup"
```

The browser test needs Playwright and Chromium. The isolated test needs Linux user, mount, and network namespaces, the checked x86-64 root filesystem, and the x86-64 bundle. It substitutes the SSH transport, unbooted network and resource data, backup producer, and GL SDK dependency. Both paths run real opkg. Set `WH_SCREENSHOTS` to a writable output directory to capture documentation examples with Chromium. The existing-dashboard example uses simulated HTTPS status. Refresh the matching embedded PNGs in the offline instructions page when changing screenshots.

Set WIREHOUND_SIGNED_FIXTURES to the private directory with the two signed ARM64 files to exercise the real verifier and both plugins in the root filesystem test. This variant simulates ARM64 package metadata on an x86-64 test root. It does not run ARM executables.
