# Wintun

`amd64/wintun.dll` and `arm64/wintun.dll` are the unmodified driver files from
`wintun-0.14.1.zip`, downloaded from https://www.wintun.net/builds/ (SHA-256 of
the archive: `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`).
Wintun is made by WireGuard LLC and makes the network interface on Windows.

They are here under the "Prebuilt Binaries License" in `LICENSE.txt`: the
files may be distributed alongside software that uses them only through the
API of `wintun.h`, which is what `golang.zx2c4.com/wintun` does. Do not change
them. To update, replace both from a newer archive from the same place and
correct the checksums in `../wintun_test.go`, which fails if either file is
not the published one.
