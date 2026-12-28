package mobile

import "golang.zx2c4.com/wireguard/tun"

// open makes a tunnel device of the file descriptor Android's VpnService
// hands out. Android is Linux to Go, so this is also built there.
var open = func(fd int) (tun.Device, error) {
	d, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	return d, err
}
