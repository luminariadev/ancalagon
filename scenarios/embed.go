// Package scenarios embeds all built-in MITRE ATT&CK YAML simulation scenarios for Layers 1-7.
package scenarios

import "embed"

// EmbeddedFS exposes built-in YAML scenario packs compiled into the static Ancalagon binary.
//
//go:embed *.yaml
var EmbeddedFS embed.FS
