// Package webui embeds the zero-dependency Apple Liquid Glass Web UI assets.
package webui

import "embed"

// AssetsFS embeds static HTML, CSS, and JavaScript under assets/.
//
//go:embed all:assets
var AssetsFS embed.FS
