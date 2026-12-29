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

## Separate release candidates

Run `sh tools/package.sh` followed by `python3 -B tools/stage_optional.py` in a fresh export. The base FreeBSD Heavy archive and OPNsense build bundle only include Applications and Athar. Build the appliance package using the staged build script in a FreeBSD guest.

For the optional engines, collect both matched source trees, local patches, dependencies, and notices before distribution. Use a separate private output directory. With Python 3.14, Debian archive keys, gpgv, and dpkg-deb installed, run the following from the repository root using your own input directories.

```sh
python3 -B tools/plugin_sources.py "$evidence" --deb "$arm_ndpi" --deb "$arm_ids" --pkg "$bsd_ndpi" --pkg "$bsd_ids" --fetch
python3 -B tools/plugin_sources.py "$evidence" --deb "$arm_ndpi" --deb "$arm_ids" --pkg "$bsd_ndpi" --pkg "$bsd_ids"
```

The second pass verifies cached inputs offline. Review the exact build options and licences separately. Rebuild the FreeBSD modules using the private staging procedure above. For ARM64, follow the [router build steps](../openwrt/glinet/README.md). Compare all four results with the pinned manifests.

With signing authorisation, run `python3 -B tools/sign_plugins.py INPUT TARGET OUTPUT` for each pair of pinned modules. TARGET is `freebsd-amd64` or `openwrt-arm64`. The signer uses usign and a private external key directory. The signed file contains a WHP1 line, the decoded 74-byte usign signature record, and the original package bytes. Verify against the installed public key and the platform digest before extraction. A signature establishes package identity only.

### Rebuild and replace

Collect notices with `python3 -B tools/plugin_notices.py "$evidence" "$signed" "$notices"`. Preserve the engine source, signed Debian indexes, Debian packaging patches, both ports trees, compiler inputs, notices, and build scripts next to the matching binaries.

- **Debian ARM64** — In an isolated trixie builder, use the source version and files in inventory.json. Verify the signed source index and hashes. Unpack each .dsc with `dpkg-source -x`, install its declared build dependencies, and run `dpkg-buildpackage -b -us -uc` inside the unpacked source. Follow debian/rules for architecture and backports options. Rebuilt packages can have different hashes.
- **FreeBSD amd64** — Use a disposable FreeBSD 14 build jail and the matching OPNsense ports tree recorded for each input. Supply the distfiles in DISTDIR. In each recorded port directory apply the options from the package metadata, then use `make checksum` and `make package`. Review defaults for packages without recorded options. Keep the patches and compiler logs. Matching versions alone do not establish an identical rebuild.
- **Replacing a library or reader** — You may modify and relink the helper programs under their respective licences. For a self-built distribution, rebuild the affected package and refresh its binary digest in the platform input list. Regenerate the module and review the individual file hashes plus archive digest in internal/plugins. For a changed file layout, update the installer allowlist. Rebuild the core and Setup with your own public key, matching signer fingerprint, and updated ARM64 wizard pins. Use a separate usign key pair you control, keep the secret outside the source tree, and sign the replacement modules. Test on a spare target before installing your build. No Wirehound private key or online activation is required.
