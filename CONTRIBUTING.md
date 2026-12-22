# Building Wirehound

Use the Go version in go.mod. Run `go test ./...` and `go vet ./...` before proposing code changes. Browser checks use synthetic loopback data and are development tools only.

Build the standalone application with `go build -trimpath -buildvcs=false -o bin/wirehound ./cmd/wirehound`. Run `sh tools/package.sh` for the four portable archives. Optional native plugins and appliance installers have their own build guides under packaging/. No Python or Node runtime is required by Wirehound.

Use synthetic fixtures. Keep packet captures, databases, credentials, local settings, logs and machine-specific deployment material out of commits.
