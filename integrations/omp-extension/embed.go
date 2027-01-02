package ompextension

import (
	"bytes"
	_ "embed"
)

// IndexTS contains the embedded Oh My Pi (omp) native llmmesh extension source.
//
//go:embed index.ts
var IndexTS []byte

const (
	clientKindOMPMarker = `const CLIENT_KIND: "omp" | "pi" = "omp";`
	clientKindPiMarker  = `const CLIENT_KIND: "omp" | "pi" = "pi";`
)

// PiIndexTS returns the embedded Pi coding agent extension source, strictly
// scoped to pi-extension.json, ~/.pi/agent, and pi_registry_cache.json.
func PiIndexTS() []byte {
	if !bytes.Contains(IndexTS, []byte(clientKindOMPMarker)) {
		panic("ompextension: missing CLIENT_KIND marker in embedded index.ts")
	}
	return bytes.Replace(IndexTS, []byte(clientKindOMPMarker), []byte(clientKindPiMarker), 1)
}
