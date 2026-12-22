# Private engine build

This is an offline lab build for FreeBSD 14 amd64. The private engine is a separate executable. It exchanges PCAP and EVE records through pipes and runs as the collector service user. The package does not install upstream system service scripts, update clients or Python modules.

1. Prepare the original OPNsense 26.1 amd64 packages listed in [packages.sha256](packages.sha256) from a verified firmware repository. The development scripts never fetch them. The recorded hashes correspond to the offline 26.1.11_10 lab inputs.
2. Set `WIREHOUND_FREEBSD_PACKAGES` to their directory. Run `sh tools/package.sh`, `sh tools/stage-opnsense.sh`, then `sh tools/package-heavy.sh` from the repository root. Development requires Python, GNU tar and zstd in addition to the normal Go build tools.
3. Staging checks the original hashes, extracts the exact binary and library files, combines upstream variables and application protocol settings with [engine.yaml](engine.yaml), and checks [assets.sha256](assets.sha256). Changes to upstream inputs require independent review and new pins. Do not regenerate checksums from an untrusted download.
4. Follow [the disconnected guest procedure](../opnsense/README.md) to build the plugin. The standalone Heavy archive contains the same FreeBSD Go executable and offline catalog. Staging creates deterministic USTAR packages and verifies the package hashes against [the compiled pins](../../internal/plugins/packages.sha256). Use the [plugin manager](../../docs/11-operator.md) to install and enable each independently. Run the optional integration test as a non-root account with `WIREHOUND_PRIVATE_ENGINE` pointing at the absolute path of the matching engine directory and `go test -count=1 -run TestPrivateEngine ./internal/heavy`.

The original license notices are combined in the staged NOTICES file. This private lab build contains GPLv2 software. Before any public distribution, assemble and verify complete corresponding source for the exact upstream packages, port patches and build instructions, review all dependency licenses and arrange independent signing. The hashes and license texts alone do not provide source. No public release is made by these scripts.


For a standalone Applications catalog without private engine inputs run `python3 tools/build_plugins.py --apps-only dist/applications`. Compare the emitted digest with the apps.whp entry in internal/plugins/packages.sha256. The matching executable verifies the digest again during installation. Python is only used at build time.
