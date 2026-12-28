package netif

import _ "embed"

// The Wintun driver for this kind of processor. See wintun/README.md.
//
//go:embed wintun/amd64/wintun.dll
var wintunDLL []byte
