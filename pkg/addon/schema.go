package addon

import (
	_ "embed"
)

//go:embed schema.json
var JSONSchema []byte

// Schema returns the embedded JSON Schema draft-07 specification for v1 Addon manifests.
func Schema() []byte {
	return JSONSchema
}
