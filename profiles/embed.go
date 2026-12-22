package profiles

import "embed"

//go:embed *.toml
var Presets embed.FS
