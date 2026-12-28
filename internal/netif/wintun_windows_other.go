//go:build windows && !amd64 && !arm64

package netif

// There is no Wintun driver in this program for other kinds of processor.
var wintunDLL []byte
