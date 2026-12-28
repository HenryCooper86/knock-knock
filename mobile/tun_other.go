//go:build !linux && !darwin

package mobile

import (
	"errors"

	"golang.zx2c4.com/wireguard/tun"
)

var open = func(int) (tun.Device, error) {
	return nil, errors.New("this system has no tunnel that an app can be given")
}
