// Package catalogdata embeds the master capability catalog so the API can serve it.
package catalogdata

import _ "embed"

// YAML is the raw catalog/capabilities.yaml.
//
//go:embed capabilities.yaml
var YAML []byte

// Verification is the generated catalog/verification.json: what each capability's tests exercise.
//
//go:embed verification.json
var Verification []byte
