package netif

import _ "embed"

// The Wintun driver for this kind of processor. See wintun/README.md.
//
//go:embed wintun/arm64/wintun.dll
var wintunDLL []byte
