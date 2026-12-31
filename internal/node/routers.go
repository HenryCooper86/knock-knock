package node

import (
	"log/slog"
	"slices"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/path"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// Several devices can lead to one network. An admin signs them in an order,
// and each device that uses the network decides for itself which to send
// through: the first that it can reach and that says it forwards. Nobody
// tells it which, so a server that lies or is down changes nothing.
const (
	// steadyFor is how long a device must have answered before traffic
	// moves back to it from one further down the order. Every move cuts
	// what is open through the network, so one that comes and goes is left
	// alone until it stays.
	steadyFor = 10 * time.Second
	// settleFor is how long a device must have answered before traffic
	// moves to it while one that would be used rather than it is only
	// silent: at the start, and after this device was cut off from all of
	// them. It gives that one the time to answer as well, so that neither
	// begins with a move. One that said it stops, or that it does not
	// forward, is not waited for.
	settleFor = 3 * time.Second
)

// standing is what this device knows about one that leads to a network.
type standing struct {
	up     bool        // it can be reached and says it forwards
	since  time.Time   // since when that is so, or not so
	answer path.Answer // what it last said, if it runs a knock that answers
	spoke  bool        // it has answered since this device began to ask
	old    bool        // it says it runs a knock from before the question and has never answered, so WireGuard is all there is to go by
}

// saidNo reports whether the device itself said that it does not lead to
// the network now, which is more than not hearing from it.
func (s standing) saidNo() bool {
	return !s.up && (s.answer == path.Idle || s.answer == path.Left)
}

// choose returns which of the devices that lead to a network to send through.
// routers are those that can be used at all, in the order an admin signed;
// current is the one in use, if any.
func choose(routers []trust.Key, current trust.Key, of func(trust.Key) standing, now time.Time) trust.Key {
	if len(routers) == 0 {
		return trust.Key{}
	}
	if !slices.Contains(routers, current) {
		current = trust.Key{}
	}
	// The one in use stays while it answers. One before it in the order
	// takes over once it has stayed, and one after it when it is gone.
	for _, k := range routers {
		if s := of(k); s.up && (k == current || now.Sub(s.since) >= steadyFor) {
			return k
		}
	}
	// None has answered for long. One that answers is better than one that
	// does not, once those that would be used rather than it, the one in
	// use and those before it in the order, have had a moment to answer
	// too. Those that said no have answered.
	wait := !current.IsZero() && !of(current).saidNo()
	for _, k := range routers {
		s := of(k)
		if s.up && (!wait || now.Sub(s.since) >= settleFor) {
			return k
		}
		wait = wait || !s.up && !s.saidNo()
	}
	if !current.IsZero() {
		return current
	}
	return routers[0]
}

// usable returns the devices that can lead to x now, in their order.
func (a *Agent) usable(x trust.Route) (out []trust.Key) {
	for _, k := range x.Routers() {
		if d, ok := a.log.Device(k); ok && !d.Expired(time.Now()) {
			out = append(out, k)
		}
	}
	return
}

// standingOf returns what is known of a device that leads to a network.
func (a *Agent) standingOf(k trust.Key) standing {
	if p := a.peers[k]; p != nil && p.watched {
		return p.lead
	}
	return standing{}
}

// repick decides again which device each shared network is reached through,
// and reports whether any changed. Callers hold a.mu.
func (a *Agent) repick(now time.Time) (changed bool) {
	seen := map[string]bool{}
	for _, x := range a.log.Routes() {
		if len(x.Also) == 0 || x.Through(a.id.ID()) {
			continue
		}
		seen[x.Name] = true
		was := a.via[x.Name]
		k := choose(a.usable(x), was, a.standingOf, now)
		if k == was {
			continue
		}
		changed = true
		if k.IsZero() {
			delete(a.via, x.Name)
			continue
		}
		a.via[x.Name] = k
		// Only a move that a person could notice is worth a line.
		if p, q := a.peers[was], a.peers[k]; p != nil && q != nil && p.watched && q.watched {
			slog.Warn("a network is now reached through another device", "network", x.Name, "through", q.device.Name, "before", p.device.Name, "why", a.whyNot(was))
		}
	}
	for name := range a.via {
		if !seen[name] {
			delete(a.via, name)
			changed = true
		}
	}
	return
}

// whyNot says why a device that leads to a network is not the one in use.
func (a *Agent) whyNot(k trust.Key) string {
	d, ok := a.log.Device(k)
	s := a.standingOf(k)
	switch {
	case !ok:
		return "it was removed"
	case d.Expired(time.Now()):
		return "it has expired"
	case s.up:
		return "ready"
	case s.answer == path.Idle:
		return "it is on, but not forwarding"
	case s.answer == path.Left:
		return "it was stopped"
	}
	return "it does not answer"
}

// watch asks the devices in want whether they forward, and stops asking the
// rest. Callers hold a.mu.
func (a *Agent) watch(want map[trust.Key]bool, now time.Time) {
	for id, p := range a.peers {
		on := want[id] && p.linked
		if on == p.watched {
			continue
		}
		p.watched, p.lead = on, standing{since: now}
		a.bind.Watch(id, on)
	}
}

// listen notes what the watched devices say now. alive tells whether
// WireGuard has a session with one, which is all that is known of a device
// that runs a knock from before the question. Callers hold a.mu.
func (a *Agent) listen(alive func(*peer) bool, now time.Time) {
	for id, p := range a.peers {
		if !p.watched {
			continue
		}
		s := &p.lead
		s.answer = a.bind.Asked(id)
		s.spoke = s.spoke || s.answer != path.Silent
		// What a device runs is known from its own signed word only. One
		// that has said nothing is not taken for old, and one that answers
		// is not old whatever an earlier word of its says: a server that
		// holds back its newer word cannot make it count as there.
		s.old = !s.spoke && p.signed.Payload != nil && !trust.AtLeast(p.announced.Report.Knock, trust.SeveralRoutersSince)
		up := s.answer == path.Ready
		if s.old {
			up = alive(p)
		}
		if up != s.up {
			s.up, s.since = up, now
		}
	}
}
