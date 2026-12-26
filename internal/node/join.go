package node

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"time"

	"knock-knock/internal/api"
	"knock-knock/internal/link"
	"knock-knock/internal/trust"
)

// Join enrolls this device. It is safe to rerun after an interruption: the same
// keys are reused, so a used-up invite is not needed twice. waiting is called
// with the fingerprint if an admin has to approve.
func Join(ctx context.Context, dir Dir, l link.Link, name string, operator int, waiting func(string)) (trust.Device, error) {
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
		id.Server, id.ServerKey, id.Network, id.Name, id.Operator = l.Addr, l.Server, l.Network, name, operator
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
			return none, errors.New("this device is already enrolled; run 'knock up'")
		}
		if !missing(err) {
			return none, err
		}
		// Enrollment did not finish. Take the new link's details and carry on.
		id.Server, id.ServerKey, id.Name, id.Operator = l.Addr, l.Server, name, operator
		if err := dir.Save(fileIdentity, id); err != nil {
			return none, err
		}
	}

	self, err := api.NewClient(id.Server, id.ServerKey, id.Key())
	if err != nil {
		return none, err
	}
	defer self.Close()
	if d, err := finish(ctx, dir, id, self); err == nil || !api.IsStatus(err, http.StatusForbidden) {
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

	if err := self.RequestJoin(ctx, req); err != nil {
		return none, err
	}
	waiting(trust.JoinFingerprint(req))
	refresh := time.Now()
	for {
		select {
		case <-ctx.Done():
			return none, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		d, err := finish(ctx, dir, id, self)
		if err == nil {
			return d, nil
		}
		var reply *api.Error
		if errors.As(err, &reply) && reply.Status != http.StatusForbidden {
			return none, err
		}
		// Requests expire on the server and are lost if it restarts.
		if time.Since(refresh) > time.Minute {
			if self.RequestJoin(ctx, req) == nil {
				refresh = time.Now()
			}
		}
	}
}

// finish downloads and verifies the log, and succeeds if this device is in it.
func finish(ctx context.Context, dir Dir, id Identity, c *api.Client) (trust.Device, error) {
	entries, err := c.Log(ctx, 0)
	if err != nil {
		return trust.Device{}, err
	}
	l, err := trust.Load(id.Network, entries)
	if err != nil {
		return trust.Device{}, fmt.Errorf("server sent a log that fails verification: %w", err)
	}
	d, ok := l.Device(id.ID())
	if !ok {
		return d, errors.New("server sent a log that does not include this device")
	}
	return d, dir.SaveLog(l)
}

func useInvite(ctx context.Context, id Identity, invite ed25519.PrivateKey, req trust.Signed) error {
	c, err := api.NewClient(id.Server, id.ServerKey, invite)
	if err != nil {
		return err
	}
	defer c.Close()
	return Submit(ctx, c, id.Network, nil, func(l *trust.Log) (trust.Signed, error) {
		return l.SignDevice(invite, req)
	})
}

// Submit signs an entry on top of the server's current log and appends it,
// signing again if someone else got there first. A non-nil known log is
// extended in place, so the server cannot roll it back.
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
		err = c.Submit(ctx, e)
		if err == nil {
			return known.Append(e)
		}
		if !api.IsStatus(err, http.StatusConflict) {
			return err
		}
	}
	return errors.New("the network is changing too quickly; try again")
}

// Update brings known up to date with the server, verifying every entry.
func Update(ctx context.Context, c *api.Client, network trust.Hash, known *trust.Log) (*trust.Log, error) {
	n := 0
	if known != nil {
		n = known.Len()
	}
	entries, err := c.Log(ctx, n)
	if err != nil {
		return known, err
	}
	if known == nil {
		return trust.Load(network, entries)
	}
	for _, e := range entries {
		if err := known.Append(e); err != nil {
			return known, fmt.Errorf("server sent an invalid %w", err)
		}
	}
	return known, nil
}
