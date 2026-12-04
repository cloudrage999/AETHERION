// Package examples embeds the example blueprints shipped with AETHERION.
package examples

import "embed"

// FS holds every example blueprint (*.yaml).
//
//go:embed *.yaml
var FS embed.FS
