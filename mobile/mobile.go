// Package mobile is what a phone app calls: join a network, run the device,
// ask how it is doing. It is made to be bound with gomobile, so every value
// that crosses is a string, a number or an interface of such methods; lists
// and records travel as JSON.
//
// A phone is a device like any other. It verifies the signed log and enforces
// the rules itself, with the same code as a computer. What differs is in
// internal/phone: the app builds the tunnel, and names are answered inside it.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/tun"

	"knock-knock/internal/link"
	"knock-knock/internal/node"
	"knock-knock/internal/phone"
	"knock-knock/internal/trust"
	"knock-knock/internal/version"
)

// Host is the app's side of a running device.
type Host interface {
	// Establish builds the tunnel that config describes, replacing the one
	// before, and returns its file descriptor, which the caller then owns.
	// config is a phone.Config as JSON: address, routes, dns, search, mtu,
	// and on an iPhone the domains whose questions go to dns.
	//
	// An iPhone keeps the tunnel's file and does not say which it is. Its
	// app returns a negative number, and the file is looked for here.
	Establish(config string) (int, error)
}

// Asker is told the code that an admin has to enter to let this device in.
type Asker interface {
	Code(code string)
}

// Version is the version of knock in this app.
func Version() string { return version.Knock }

// DeviceName makes a name that a device may have from any text, such as the
// phone's model. It returns "phone" if nothing usable is left.
func DeviceName(text string) string {
	s := strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(text), "-"), "-")
	s = strings.TrimRight(s[:min(len(s), 63)], "-")
	if !trust.ValidName(s) {
		return "phone"
	}
	return s
}

// enrolled is what Enrolled and Join return, as JSON.
type enrolled struct {
	Name    string     `json:"name"`
	IP      netip.Addr `json:"ip"`
	Network string     `json:"network"`
}

func describe(dir node.Dir) (enrolled, error) {
	id, err := dir.LoadIdentity()
	if err != nil {
		return enrolled{}, err
	}
	l, err := dir.LoadLog(id.Network)
	if err != nil {
		return enrolled{}, err
	}
	d, ok := l.Device(id.ID())
	if !ok {
		return enrolled{}, node.ErrRevoked
	}
	return enrolled{d.Name, d.IP, l.Name()}, nil
}

func toJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// Enrolled says which network this device is in, as JSON with name, ip and
// network. It returns an empty string if the device has not joined one, or
// did not finish joining.
func Enrolled(dir string) string {
	e, err := describe(node.Dir(dir))
	if err != nil {
		return ""
	}
	return toJSON(e)
}

// LinkInfo says what a link is before it is used, as JSON: its kind
// ("invite" lets this device in at once, "join" needs an admin's approval),
// and the servers it leads to. A link that is none, or that is for something
// a phone does not do, is an error that says so.
func LinkInfo(text string) (string, error) {
	l, err := link.Parse(strings.TrimSpace(text))
	if err != nil {
		return "", err
	}
	var servers []string
	for _, s := range l.Servers {
		servers = append(servers, s.Addr)
	}
	switch l.Kind {
	case link.Invite, link.Join:
		return toJSON(map[string]any{"kind": l.Kind, "servers": servers}), nil
	case link.Claim:
		return "", errors.New("this link creates a network, which is done on a computer; ask for a link to join one")
	}
	return "", errors.New("this link is not for joining a network")
}

var joining struct {
	sync.Mutex
	cancel context.CancelFunc
}

// Join enrolls this device with a link from an admin and returns what
// Enrolled returns. It waits until an admin lets the device in, if the link
// needs that: asker is then told the code to give the admin. CancelJoin ends
// the wait; joining again later with the same link carries on.
func Join(dir, text, name string, asker Asker) (string, error) {
	if _, err := LinkInfo(text); err != nil {
		return "", err
	}
	l, err := link.Parse(strings.TrimSpace(text))
	if err != nil {
		return "", err
	}
	if !trust.ValidName(name) {
		return "", errors.New("device names use a-z, 0-9 and hyphens, up to 63 characters")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	joining.Lock()
	if joining.cancel != nil {
		joining.Unlock()
		return "", errors.New("this device is already joining a network")
	}
	joining.cancel = cancel
	joining.Unlock()
	defer func() {
		joining.Lock()
		joining.cancel = nil
		joining.Unlock()
	}()
	// A join that was given up leaves that network's keys behind, and on a
	// phone nobody can delete a folder. A link to another network starts
	// over; one to the same network carries on with the same code.
	if id, err := node.Dir(dir).LoadIdentity(); err == nil && id.Network != l.Network {
		if _, err := node.Dir(dir).LoadLog(id.Network); errors.Is(err, fs.ErrNotExist) {
			if err := Forget(dir); err != nil {
				return "", err
			}
		}
	}
	// Nobody signs in here yet, so an admin approves by the code.
	d, err := node.Join(ctx, node.Dir(dir), l, name, -1, nil, func(code string) {
		if asker != nil {
			asker.Code(code)
		}
	})
	if err != nil {
		if ctx.Err() != nil {
			return "", errors.New("stopped waiting")
		}
		return "", err
	}
	e, err := describe(node.Dir(dir))
	if err != nil {
		return "", fmt.Errorf("joined as %s, but the saved state cannot be read: %w", d.Name, err)
	}
	return toJSON(e), nil
}

// CancelJoin stops a Join that is waiting.
func CancelJoin() {
	joining.Lock()
	defer joining.Unlock()
	if joining.cancel != nil {
		joining.cancel()
	}
}

// Forget deletes this device's keys and what it knows of its network. The
// network still lists the device until an admin removes it. It fails while a
// session runs.
func Forget(dir string) error {
	unlock, err := node.Dir(dir).Lock()
	if err != nil {
		if _, gone := os.Stat(dir); os.IsNotExist(gone) {
			return nil
		}
		return err
	}
	// The lock is a file in the folder, and some systems do not delete a
	// file that is open. So everything else goes while the lock is held,
	// and the lock and the folder after it.
	entries, err := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() == lockName {
			continue
		}
		if rerr := os.RemoveAll(filepath.Join(dir, e.Name())); rerr != nil && err == nil {
			err = rerr
		}
	}
	unlock()
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// lockName is the file node.Dir.Lock holds.
const lockName = "lock"

// Session is a running device.
type Session struct {
	agent  *node.Agent
	sys    *phone.System
	cancel context.CancelFunc
	done   chan struct{}
	err    error

	mu        sync.Mutex
	addresses []netip.Prefix
	resolvers []netip.Addr
}

// host turns the app's file descriptor into a tunnel device.
type host struct{ app Host }

func (h host) Establish(c phone.Config) (tun.Device, error) {
	fd, err := h.app.Establish(toJSON(c))
	if err != nil {
		return nil, err
	}
	return open(fd)
}

// Start runs the device whose state is in dir. system and release say what
// the phone runs, as in "android" and "16". addresses and resolvers are as
// for SetNetwork. Stop must be called when the session is no longer wanted,
// also after it ended by itself.
func Start(dir string, app Host, system, release, addresses, resolvers string) (*Session, error) {
	if app == nil {
		return nil, errors.New("nothing to build the tunnel with")
	}
	e, err := describe(node.Dir(dir))
	if errors.Is(err, node.ErrRevoked) {
		return nil, err
	} else if err != nil {
		return nil, errors.New("this device has not joined a network")
	}
	unlock, err := node.Dir(dir).Lock()
	if err != nil {
		return nil, err
	}
	s := &Session{done: make(chan struct{})}
	a, err := s.start(dir, app, system, release, addresses, resolvers, e)
	if err != nil {
		unlock()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.agent, s.cancel = a, cancel
	go func() {
		defer close(s.done)
		defer unlock()
		defer a.Close()
		s.err = a.Run(ctx)
	}()
	return s, nil
}

func (s *Session) start(dir string, app Host, system, release, addresses, resolvers string, e enrolled) (*node.Agent, error) {
	// The log may have changed since describe read it, but not the device's
	// address, the network's range or its name.
	id, err := node.Dir(dir).LoadIdentity()
	if err != nil {
		return nil, err
	}
	l, err := node.Dir(dir).LoadLog(id.Network)
	if err != nil {
		return nil, err
	}
	sys, tn := phone.New(host{app}, e.IP, l.Prefix(), e.Network)
	// An iPhone sends DNS only the questions for the domains it was told,
	// and asks its own servers the rest without this program.
	// It also keeps this program's own sockets out of the tunnel.
	if runtime.GOOS == "ios" {
		sys.PerDomain, sys.Bind = true, bind
	}
	s.sys = sys
	s.SetNetwork(addresses, resolvers)
	a, err := node.NewAgent(node.Options{
		Dir: node.Dir(dir), Tun: tn, System: sys, Names: true, DNS: true, NoForwarder: true,
		Platform: &trust.Report{System: system, Release: release},
		Local: func() []netip.Prefix {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.addresses
		},
		Resolvers: func() []netip.Addr {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.resolvers
		},
	})
	if err != nil {
		tn.Close()
		return nil, err
	}
	if err := sys.Start(); err != nil {
		a.Close()
		return nil, fmt.Errorf("building the tunnel: %w", err)
	}
	return a, nil
}

// SetNetwork says what the phone's network looks like now: the addresses of
// its interfaces with their prefix lengths, as in "192.168.1.7/24", and the
// DNS servers it was given, each list separated by commas or spaces. The
// tunnel's own address and DNS server are left out. Call it whenever the
// phone changes network; what cannot be read is skipped.
func (s *Session) SetNetwork(addresses, resolvers string) {
	var addrs []netip.Prefix
	for _, f := range fields(addresses) {
		if p, err := netip.ParsePrefix(f); err == nil {
			addrs = append(addrs, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()))
		}
	}
	var res []netip.Addr
	for _, f := range fields(resolvers) {
		if ip, err := netip.ParseAddr(f); err == nil {
			res = append(res, ip.Unmap())
		}
	}
	s.mu.Lock()
	s.addresses, s.resolvers = addrs, res
	s.mu.Unlock()
	s.sys.SetResolvers(res)
}

// LocalAddresses lists the addresses of this phone's own interfaces with
// their prefix lengths, separated by commas, as SetNetwork takes them. It
// leaves out tunnels and addresses that only work on one link. Tunnels are
// known by their names: a phone's mobile data has two ends like a tunnel,
// and its addresses count. Android does not let an app ask this way, and
// its app asks Android instead.
func LocalAddresses() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var out []string
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || isTunnel(i.Name) {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || p.Addr().IsLinkLocalUnicast() || p.Addr().IsLoopback() {
				continue
			}
			out = append(out, netip.PrefixFrom(p.Addr().Unmap().WithZone(""), p.Bits()).String())
		}
	}
	return strings.Join(out, ",")
}

// isTunnel reports whether an interface of this name is a tunnel, this
// program's own or another's.
func isTunnel(name string) bool {
	for _, p := range []string{"utun", "ipsec", "ppp", "tun", "tap", "gif", "stf", "wg"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func fields(s string) []string {
	return strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == ' ' })
}

// Status is what 'knock status --json' prints on a computer. If the device
// cannot say, the result has only an "error".
func (s *Session) Status() string {
	st, err := s.agent.Status()
	if err != nil {
		return toJSON(map[string]string{"error": err.Error()})
	}
	return toJSON(st)
}

// Ended waits until the session has ended and returns the reason if it ended by
// itself: the device was removed, or the tunnel was taken away.
func (s *Session) Ended() string {
	<-s.done
	if s.err != nil {
		return s.err.Error()
	}
	return ""
}

// Stop ends the session and closes the tunnel.
func (s *Session) Stop() {
	s.sys.Stopping()
	s.cancel()
	<-s.done
}
