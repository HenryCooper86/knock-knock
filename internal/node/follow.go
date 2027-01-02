package node

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// A network that lost its servers goes on with a new one, which has a key that
// no device knows. A device that meets such a key asks who says that the server
// belongs to the network, and follows it only if an owner signed that, in a
// history that goes on from the one the device has.

// fileMoved holds a server that a person named with a link. The running device
// asks it when the servers it knows do not answer.
const fileMoved = "moved.json"

// ErrOtherHistory means that the new server does not know a change that this
// device has. Somebody signed the list of servers on top of an older copy.
var ErrOtherHistory = errors.New("the network's new server has another history than this device, so this device cannot follow it; the server was brought back from a copy without the newest changes. Remove this device and add it again")

// ErrNotIntroduced means that a server did not show that an owner signed for it.
// Anybody can answer like that, so it is not worth more than the error before.
var ErrNotIntroduced = errors.New("the server does not show that it belongs to this network")

// Successor returns the network's history from the server at, if that shows that
// it takes the place of those in known. If its key is zero, whoever answers is
// asked. Nothing else changes: not known, and nothing on disk.
func Successor(ctx context.Context, key ed25519.PrivateKey, known *trust.Log, at trust.Server) (*trust.Log, error) {
	said, at, err := api.Introduction(ctx, at, known.ID())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotIntroduced, err)
	}
	if slices.Contains(known.Servers(), at) {
		return nil, fmt.Errorf("%w: it is one that this device knows", ErrNotIntroduced)
	}
	list, err := known.Introduces(said.Genesis, said.Servers, at)
	if errors.Is(err, trust.ErrKnown) {
		return nil, err
	} else if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotIntroduced, err)
	}
	c, err := api.NewClient(key, list...)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	next, err := trust.Load(known.ID(), known.Since(0)) // Update would extend known itself
	if err != nil {
		return nil, err
	}
	if next, err = Update(ctx, c, known.ID(), next); errors.Is(err, trust.ErrConflict) {
		return nil, ErrOtherHistory
	} else if err != nil {
		return nil, err
	}
	if !next.Contains(trust.EntryHash(said.Servers)) {
		return nil, errors.New("the server showed a list of servers that is not in the network's history")
	}
	return next, nil
}

// follow is for when no server that this device knows could be used, because of
// failed. It returns nil if the device knows better ones now, and otherwise
// what a person should hear.
func (a *Agent) follow(ctx context.Context, failed error) error {
	var ask []trust.Server
	named, ok := a.named()
	if _, known := a.log.WasServer(named.Key); ok && known {
		a.forget(named) // the device heard of it from another server
	} else if ok {
		ask = append(ask, named)
	}
	if errors.Is(failed, transport.ErrOtherKey) {
		for _, s := range *a.servers.Load() {
			ask = append(ask, trust.Server{Addr: s.Addr})
		}
	}
	var reason error
	for _, s := range ask {
		// Only this loop adds to the log, so it stays as it is meanwhile.
		next, err := Successor(ctx, a.id.Key(), a.log, s)
		if errors.Is(err, trust.ErrKnown) && s == named {
			a.forget(named)
		}
		if err != nil {
			slog.Debug("not a new server of this network", "addr", s.Addr, "err", err)
			if reason == nil && !errors.Is(err, ErrNotIntroduced) {
				reason = fmt.Errorf("%s: %w", s.Addr, err)
			}
			continue
		}
		if err := a.apply(api.SyncResponse{Entries: next.Since(a.log.Len())}); err != nil {
			return err
		}
		a.forget(named)
		slog.Warn("the network has other servers now, and an owner signed for them", "addr", s.Addr)
		return nil
	}
	return cmp.Or(reason, failed)
}

// named returns the server that a person named with a link, if any.
func (a *Agent) named() (s trust.Server, ok bool) {
	return s, a.opt.Dir.Load(fileMoved, &s) == nil && trust.ValidAddr(s.Addr) && !s.Key.IsZero()
}

// forget deletes that server, unless a person named another one meanwhile.
func (a *Agent) forget(s trust.Server) {
	if now, ok := a.named(); ok && now == s {
		os.Remove(filepath.Join(string(a.opt.Dir), fileMoved))
	}
}

// Follow is for a link to the network that this device is in already. If the
// link names a server that is new to the device, and that server shows that it
// belongs to the network, the running device will change over to it. If there is
// nothing new in the link it returns false, and Join says the rest. An error
// that is ErrEnrolled means that the device stays as it is.
func Follow(ctx context.Context, dir Dir, l link.Link) (bool, error) {
	id, err := dir.LoadIdentity()
	if missing(err) || err == nil && id.Network != l.Network {
		return false, nil
	} else if err != nil {
		return false, err
	}
	known, err := dir.LoadLog(id.Network)
	if missing(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	for _, s := range l.Servers {
		same := func(x trust.Server) bool { return x.Key == s.Key }
		if _, was := known.WasServer(s.Key); was || slices.ContainsFunc(id.servers(), same) {
			return false, nil
		}
	}
	var errs []error
	for _, s := range l.Servers {
		_, err := Successor(ctx, id.Key(), known, s)
		if err == nil {
			return true, dir.Save(fileMoved, s)
		}
		errs = append(errs, fmt.Errorf("%s: %w", s.Addr, err))
	}
	return false, fmt.Errorf("%w. It cannot change over to the server in the link: %w", ErrEnrolled, errors.Join(errs...))
}
