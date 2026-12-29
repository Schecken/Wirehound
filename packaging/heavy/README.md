# Private engine build

Build offline for FreeBSD 14 amd64. The engine runs as the collector user and exchanges PCAP and EVE records through pipes. No upstream daemon or updater is installed.

1. Obtain [pinned OPNsense packages](packages.sha256) from a verified repository. The lab used 26.1.11_10 amd64. Set `WIREHOUND_FREEBSD_PACKAGES` to their directory. The scripts do not download them.
2. From the repository root, with Go, Python, GNU tar, and zstd available, run the following commands.

```sh
sh tools/package.sh
sh tools/stage-opnsense.sh
sh tools/package-heavy.sh
```

Staging verifies package hashes, [engine configuration](engine.yaml), [asset hashes](assets.sha256), and [plugin pins](../../internal/plugins/packages.sha256). Review changed inputs independently before replacing pins.

Use the [isolated OPNsense guest](../opnsense/README.md#reproduce-in-an-isolated-guest) to build the appliance package. For the optional engine test, set `WIREHOUND_PRIVATE_ENGINE` to the matching absolute engine directory and run `go test -count=1 -run TestPrivateEngine ./internal/heavy` as a non-root user.

After installation, open **Settings → Plugins**. Select **Requirements** to check what each inspection engine needs.

![Wirehound plugin guide on a test installation showing Applications, nDPI, and Athar requirements](../../docs/showcase/guide/setup-plugins.png)

The original license notices are combined in the staged NOTICES file. This private lab build contains GPLv2 software. Before any public distribution, assemble and verify complete corresponding source for the exact upstream packages, port patches and build instructions, review all dependency licenses and arrange independent signing. The hashes and license texts alone do not provide source. No public release is made by these scripts.


For a standalone Applications catalog without private engine inputs run `python3 tools/build_plugins.py --apps-only dist/applications`. Compare the emitted digest with the apps.whp entry in internal/plugins/packages.sha256. The matching executable verifies the digest again during installation. Python is only used at build time.
