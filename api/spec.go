// Package apispec embeds AETHERION's public contracts: the OpenAPI document and the
// versioned JSON Schemas of every domain event (CAP-KRN-008).
package apispec

import "embed"

// Events holds api/events/<type>.v<N>.json.
//
//go:embed events/*.json
var Events embed.FS

// OpenAPI is the HTTP contract.
//
//go:embed openapi.yaml
var OpenAPI []byte
