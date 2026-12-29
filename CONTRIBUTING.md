# Building Wirehound

Use the Go version in go.mod. Run `go test ./...` and `go vet ./...` before proposing code changes. Browser checks use synthetic loopback data and are development tools only.

Build the standalone application with `go build -trimpath -buildvcs=false -o bin/wirehound ./cmd/wirehound`. Run `sh tools/package.sh` for the four portable archives. Optional native plugins and appliance installers have their own build guides under packaging/. No Python or Node runtime is required by Wirehound.

Use synthetic fixtures. Keep packet captures, databases, credentials, local settings, logs and machine-specific deployment material out of commits.

## Preview the tour and guides

For documentation builds only, use Python 3 with Markdown and Beautiful Soup 4. Run `python3 tools/build_guides.py . site-preview` from the repository root with a fresh destination. Open site-preview/index.html and choose **Read the guides**. Serve the entire output as a single static site so the installer links, images, and relative navigation work under a project path. To update Pages, copy the generated guides folder into docs/guides and validate the tour links in docs/index.html. Keep docs/security.html intact.

[OpenWrt installer build](packaging/openwrt/wizard/README.md) · [OPNsense lab](packaging/opnsense/README.md)
