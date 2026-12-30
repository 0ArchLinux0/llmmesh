package ompextension

import _ "embed"

// IndexTS contains the embedded Oh My Pi (omp) native llmmesh extension source.
//
//go:embed index.ts
var IndexTS []byte
