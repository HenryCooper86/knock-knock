package node

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// ErrEnrolled means that this device joined its network before.
var ErrEnrolled = errors.New("this device is already enrolled; run 'knk up'")

// SignInFunc has a person sign in and returns a statement that includes nonce.
type SignInFunc func(ctx context.Context, s trust.SignIn, nonce string) (string, error)

// Join enrolls this device. It is safe to rerun after an interruption: the same
// keys are reused, so a used-up invite is not needed twice. waiting is called
// with the fingerprint if an admin has to approve. Meanwhile signIn may show who
// is asking; if it is nil or fails, only the fingerprint does.
func Join(ctx context.Context, dir Dir, l link.Link, name string, operator int, signIn SignInFunc, waiting func(string)) (trust.Device, error) {
	var none trust.Device
	unlock, err := dir.Lock()
	if err != nil {
		return none, err
	}
	defer unlock()
	id, err := dir.LoadIdentity()
	switch {
	case missing(err):
		id = NewIdentity()
		id.Network, id.Name, id.Operator = l.Network, name, operator
		id.setServers(l.Servers)
		if err := dir.Save(fileIdentity, id); err != nil {
			return none, err
		}
	case err != nil:
		return none, err
	case id.Network != l.Network:
		return none, fmt.Errorf("this device already belongs to another network; remove %s to start over", string(dir))
	default:
		_, err := dir.LoadLog(id.Network)
		if err == nil {
			return none, ErrEnrolled
		}
		if !missing(err) {
			return none, err
		}
		// Enrollment did not finish. Take the new link's details and carry on.
		id.Name, id.Operator = name, operator
		id.setServers(l.Servers)
		if err := dir.Save(fileIdentity, id); err != nil {
			return none, err
		}
	}

	self, err := api.NewClient(id.Key(), id.servers()...)
	if err != nil {
		return none, err
	}
	defer self.Close()
	if d, err := finish(ctx, dir, id, self); errors.Is(err, transport.ErrOtherKey) {
		// A device that is in the network could ask who the server is; see
		// follow.go. This one has no history to hold the answer against, so
		// whoever has the key of a server or an owner that was removed could
		// catch it. The link is all it has.
		return none, fmt.Errorf("%w. If the network has a new server, ask an admin for a new link", err)
	} else if err == nil || !api.IsStatus(err, http.StatusForbidden) {
		return d, err
	}

	req, err := id.joinRequest()
	if err != nil {
		return none, err
	}
	if l.Kind == link.Invite {
		if err := useInvite(ctx, id, ed25519.NewKeyFromSeed(l.Secret[:]), req); err != nil {
			return none, err
		}
		return finish(ctx, dir, id, self)
	}

	token := ""
	if err := self.RequestJoin(ctx, req, token); err != nil {
		return none, err
	}
	waiting(trust.JoinFingerprint(req))
	refresh := time.Now()

	// Nobody has to sign in: the admin can use the code meanwhile.
	signedIn := make(chan string, 1)
	if signIn != nil && l.SignIn != (trust.Hash{}) {
		sctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		defer func() { stop(); <-done }()
		go func() {
			defer close(done)
			s, err := self.SignIn(sctx, l.SignIn)
			if err == nil {
				var t string
				if t, err = signIn(sctx, s, trust.JoinNonce(req)); err == nil {
					signedIn <- t
				}
			}
			if err != nil && sctx.Err() == nil {
				slog.Warn("not signed in; the code still works", "err", err)
			}
		}()
	}
	for {
		select {
		case <-ctx.Done():
			return none, ctx.Err()
		case token = <-signedIn:
			refresh = time.Time{} // ask again, now with a name
		case <-time.After(2 * time.Second):
		}
		d, err := finish(ctx, dir, id, self)
		if err == nil {
			return d, nil
		}
		if !api.Unclear(err) && !api.IsStatus(err, http.StatusForbidden) {
			return none, err
		}
		// Requests expire on the server and are lost if it restarts.
		if time.Since(refresh) > time.Minute {
			if self.RequestJoin(ctx, req, token) == nil {
				refresh = time.Now()
			}
		}
	}
}

// finish downloads and verifies the log, and succeeds if this device is in it.
func finish(ctx context.Context, dir Dir, id Identity, c *api.Client) (trust.Device, error) {
	l, err := Update(ctx, c, id.Network, nil)
	if err != nil {
		return trust.Device{}, err
	}
	d, ok := l.Device(id.ID())
	if !ok {
		return d, errors.New("server sent a log that does not include this device")
	}
	return d, dir.SaveLog(l)
}

func useInvite(ctx context.Context, id Identity, invite ed25519.PrivateKey, req trust.Signed) error {
	c, err := api.NewClient(invite, id.servers()...)
	if err != nil {
		return err
	}
	defer c.Close()
	return Submit(ctx, c, id.Network, nil, func(l *trust.Log) (trust.Signed, error) {
		return l.SignDevice(invite, req)
	})
}

// resendFor is how long Send keeps asking what became of an entry. Choosing
// another active server takes a few seconds.
const resendFor = 20 * time.Second

// Submit signs an entry on top of the server's current log and appends it,
// signing again if someone else got there first. A non-nil known log is
// extended in place, so the server cannot roll it back. It is for a device that
// uses an invite; an admin's computer also remembers what it signed.
func Submit(ctx context.Context, c *api.Client, network trust.Hash, known *trust.Log, sign func(*trust.Log) (trust.Signed, error)) error {
	for range 10 {
		var err error
		if known, err = Update(ctx, c, network, known); err != nil {
			return err
		}
		e, err := sign(known)
		if err != nil {
			return err
		}
		if err = Send(ctx, c.Submit, e); err == nil {
			return known.Append(e)
		}
		if api.Unclear(err) {
			return fmt.Errorf("it is not clear whether this change was made, so check before you repeat it: %w", err)
		}
		if !api.IsStatus(err, http.StatusConflict) {
			return err
		}
	}
	return errors.New("the network is changing too quickly; try again")
}

// Send sends an entry with submit until there is a clear answer, for a while.
// Without one the entry may or may not be in the log. Sending the same one
// again settles that; signing another could do it twice.
func Send(ctx context.Context, submit func(context.Context, trust.Signed) error, e trust.Signed) error {
	err := submit(ctx, e)
	for start, wait := time.Now(), 250*time.Millisecond; api.Unclear(err) && time.Since(start) < resendFor && sleep(ctx, wait); wait = min(2*wait, 2*time.Second) {
		err = submit(ctx, e)
	}
	return err
}

// Update brings known up to date with the server, verifying every entry.
func Update(ctx context.Context, c *api.Client, network trust.Hash, known *trust.Log) (*trust.Log, error) {
	n := 0
	if known != nil {
		n = known.Len()
	}
	err := c.Log(ctx, n, func(page []trust.Signed) (err error) {
		if known == nil {
			known, err = trust.Load(network, page[:1])
			page = page[1:]
		}
		for _, e := range page {
			if err == nil {
				err = known.Append(e)
			}
		}
		if err != nil {
			return fmt.Errorf("server sent an invalid %w", err)
		}
		return nil
	})
	if err == nil && known == nil {
		err = errors.New("server sent an empty log")
	}
	if err == nil {
		err = useServers(c, known)
	}
	return known, err
}

// useServers makes c use the servers an admin listed, if any.
func useServers(c *api.Client, l *trust.Log) error {
	if list := l.Servers(); len(list) > 0 {
		return c.SetServers(list)
	}
	return nil
}
