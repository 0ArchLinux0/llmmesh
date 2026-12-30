package web

import _ "embed"

// IndexHTML contains the complete offline-capable single-file dark-mode dashboard UI.
// Zero external CDNs, zero external fonts, zero build toolchain required.
//
//go:embed index.html
var IndexHTML []byte
