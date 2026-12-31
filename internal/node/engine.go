package node

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

const keepalive = 25

// engine drives a userspace WireGuard device.
type engine struct{ dev *device.Device }

type peerStats struct {
	Handshake time.Time
	Rx, Tx    int64
}

func newEngine(t tun.Device, bind conn.Bind, private []byte, port int) (*engine, error) {
	lg := &device.Logger{
		Verbosef: func(f string, a ...any) { slog.Debug(fmt.Sprintf("wireguard: "+f, a...)) },
		Errorf:   func(f string, a ...any) { slog.Warn(fmt.Sprintf("wireguard: "+f, a...)) },
	}
	e := &engine{device.NewDevice(t, bind, lg)}
	// The bind chooses paths itself, so WireGuard must not move a peer's endpoint.
	e.dev.DisableSomeRoamingForBrokenMobileSemantics()
	if err := e.dev.IpcSet("private_key=" + hex.EncodeToString(private) + "\n"); err != nil {
		e.dev.Close()
		return nil, err
	}
	// Either step can be the one that binds the port, because the interface's
	// own "up" event also starts the device.
	listen := func(port int) error {
		if err := e.dev.IpcSet("listen_port=" + strconv.Itoa(port) + "\n"); err != nil {
			return err
		}
		return e.dev.Up()
	}
	err := listen(port)
	if err != nil && port != 0 {
		slog.Warn("WireGuard port is unavailable; choosing another", "port", port, "err", err)
		err = listen(0)
	}
	if err != nil {
		e.dev.Close()
		return nil, fmt.Errorf("starting WireGuard: %w", err)
	}
	return e, nil
}

func (e *engine) close() { e.dev.Close() }

func peerLine(k trust.Key) string { return "public_key=" + hex.EncodeToString(k[:]) + "\n" }

// add allows a peer to use exactly one overlay address, and to forward for nets.
func (e *engine) add(k trust.Key, ip netip.Addr, nets []netip.Prefix, endpoint string) error {
	s := peerLine(k) + "endpoint=" + endpoint + "\nreplace_allowed_ips=true\nallowed_ip=" + ip.String() + "/32\n"
	for _, n := range nets {
		s += "allowed_ip=" + n.String() + "\n"
	}
	return e.dev.IpcSet(s)
}

func (e *engine) remove(k trust.Key) error { return e.dev.IpcSet(peerLine(k) + "remove=true\n") }

// kick starts a handshake. Turning keepalive off and on again makes WireGuard
// send immediately.
func (e *engine) kick(k trust.Key) error {
	return e.dev.IpcSet(peerLine(k) + "update_only=true\npersistent_keepalive_interval=0\n" +
		peerLine(k) + "update_only=true\npersistent_keepalive_interval=" + strconv.Itoa(keepalive) + "\n")
}

func (e *engine) stats() (port int, peers map[trust.Key]peerStats, err error) {
	raw, err := e.dev.IpcGet()
	if err != nil {
		return 0, nil, err
	}
	peers = map[trust.Key]peerStats{}
	var cur trust.Key
	var p peerStats
	var sec int64
	for sc := bufio.NewScanner(strings.NewReader(raw)); sc.Scan(); {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "listen_port":
			port, _ = strconv.Atoi(v)
		case "public_key":
			b, err := hex.DecodeString(v)
			if err != nil || len(b) != 32 {
				return 0, nil, fmt.Errorf("unexpected WireGuard state")
			}
			cur, p = trust.Key(b), peerStats{}
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
			if sec > 0 {
				p.Handshake = time.Unix(sec, 0)
			}
		case "rx_bytes":
			p.Rx, _ = strconv.ParseInt(v, 10, 64)
		case "tx_bytes":
			p.Tx, _ = strconv.ParseInt(v, 10, 64)
		}
		if !cur.IsZero() {
			peers[cur] = p
		}
	}
	return port, peers, nil
}
