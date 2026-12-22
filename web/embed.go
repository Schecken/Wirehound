package web

import "embed"

//go:embed *.html *.css *.svg *.js
var Assets embed.FS
