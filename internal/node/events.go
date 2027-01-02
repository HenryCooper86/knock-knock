package node

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/flow"
	"github.com/HenryCooper86/knock-knock/internal/stream"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// Changes gives the signed changes of the log this device verified, in
// words, for sending to a log system. It never tells of an entry that this
// device did not check itself, nor of one that is still being saved.
func (a *Agent) Changes(from, max int) ([]stream.Event, int, error) {
	a.mu.Lock()
	n, network := a.told.entries, a.log.Name()
	var entries []trust.Signed
	if from < n && max > 0 {
		entries = a.log.Since(0)[:n]
	}
	a.mu.Unlock()
	if entries == nil {
		return nil, n, nil
	}
	// Each entry is described with the names in force when it was made, so
	// the log is read from its start.
	history, err := trust.History(a.id.Network, entries)
	if err != nil {
		return nil, n, err
	}
	out := make([]stream.Event, 0, min(max, n-from))
	for _, e := range history[from:min(n, from+max)] {
		seq, hash := e.Seq, e.Hash.String()
		// The name is in the id, so that a store which keeps one of each id
		// keeps what each device says: two devices that were shown different
		// histories then show as two hashes for one number.
		out = append(out, stream.Event{ID: "chg-" + hash[:min(len(hash), 24)] + "-" + a.self.Name, Time: e.Time, Kind: stream.Change, Action: e.Kind, Severity: "info",
			Text: e.Text, Network: network, Reporter: a.self.Name, Seq: &seq, Hash: hash, By: e.By, About: e.About, Applied: e.Applied})
	}
	return out, n, nil
}

// Members lists the devices of the network this device verified, for its
// workflows. One that has expired is still listed: it can be renewed.
func (a *Agent) Members() []flow.Member {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []flow.Member
	for _, d := range a.log.Devices() {
		out = append(out, flow.Member{Name: d.Name, Groups: d.Groups, Expires: d.Expires, Guest: d.Guest != nil})
	}
	return out
}

// Here names the network and this device.
func (a *Agent) Here() (network, device string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.log.Name(), a.self.Name
}

// How long something must last before it is worth an alarm. A server that is
// slow for a moment is not hiding anything.
var (
	behindAlarm = 2 * time.Minute
	serverAlarm = 5 * time.Minute
	watchEvery  = 10 * time.Second
)

type blockID struct {
	in                   bool
	peer, route, service string
}

// watcher turns what a device's status says, one look after another, into
// events: what was refused since the last look, who came and went, and the
// signs that this device is not told everything.
type watcher struct {
	seen     bool
	blocks   map[blockID]int
	up       map[string]bool
	forked   map[string]bool
	ahead    map[string]time.Time // since when a peer has had more of the log
	behind   map[string]bool      // an alarm was sent for it
	down     time.Time            // since when no server answers
	downSaid bool
	expired  bool
	unmet    string
	via      map[string]string // the device each network is reached through
}

func (w *watcher) observe(s Status, now time.Time) []stream.Event {
	var out []stream.Event
	say := func(kind, action, severity, text string, more func(*stream.Event)) {
		e := stream.Event{ID: stream.NewID(), Time: now, Kind: kind, Action: action, Severity: severity, Text: text, Network: s.Network, Reporter: s.Name}
		if more != nil {
			more(&e)
		}
		out = append(out, e)
	}
	first := !w.seen
	w.seen = true

	// What was refused since the last look. What was refused before the
	// first look is old news.
	blocks := map[blockID]int{}
	for _, b := range s.Blocked {
		k := blockID{b.Inbound, b.Peer, b.Route, b.Service}
		blocks[k] = b.Count
		n := b.Count - w.blocks[k]
		if n < 0 { // the count started again
			n = b.Count
		}
		if first || n == 0 {
			continue
		}
		text := fmt.Sprintf("Refused %s from %s", b.Service, b.Peer)
		if b.Route != "" {
			text += " to the network " + b.Route
		}
		if !b.Inbound {
			text = fmt.Sprintf("Did not send %s to %s", b.Service, b.Peer)
		}
		if n > 1 {
			text += fmt.Sprintf(", %d times", n)
		}
		say(stream.Refused, map[bool]string{true: "inbound", false: "outbound"}[b.Inbound], "warning", text+": no rule allows it", func(e *stream.Event) {
			in := b.Inbound
			e.Peer, e.Route, e.Service, e.Inbound, e.Count = b.Peer, b.Route, b.Service, &in, n
		})
	}
	w.blocks = blocks

	up, forked, ahead := map[string]bool{}, map[string]bool{}, map[string]time.Time{}
	for _, p := range s.Peers {
		if p.Linked {
			up[p.Name] = p.Connected
			if !first && p.Connected != w.up[p.Name] {
				text, action := p.Name+" is no longer connected to this device", "left"
				if p.Connected {
					text, action = fmt.Sprintf("%s connected to this device (%s)", p.Name, map[string]string{"direct": "directly", "relay": "through a server"}[p.Path]), "connected"
					text = strings.Replace(text, " ()", "", 1)
				}
				say(stream.Device, action, "info", text, func(e *stream.Event) { e.Peer, e.Path = p.Name, p.Path })
			}
		}
		if p.Forked {
			forked[p.Name] = true
			if !w.forked[p.Name] {
				say(stream.Alarm, "forked", "critical", fmt.Sprintf("The history that %s signed contradicts the one this device was given. A server may be showing devices different histories.", p.Name), func(e *stream.Event) { e.Peer = p.Name })
			}
		}
		if p.Ahead {
			since, ok := w.ahead[p.Name]
			if !ok {
				since = now
			}
			ahead[p.Name] = since
			if now.Sub(since) >= behindAlarm && !w.behind[p.Name] {
				w.behind[p.Name] = true
				say(stream.Alarm, "behind", "warning", fmt.Sprintf("%s has had changes for %s that this device was not given. A server may be holding something back, such as a removal.", p.Name, now.Sub(since).Round(time.Second)), func(e *stream.Event) { e.Peer = p.Name })
			}
		} else if w.behind[p.Name] {
			delete(w.behind, p.Name)
			say(stream.Alarm, "caught_up", "info", fmt.Sprintf("This device now has the changes that %s had.", p.Name), func(e *stream.Event) { e.Peer = p.Name })
		}
	}
	if w.behind == nil {
		w.behind = map[string]bool{}
	}
	w.up, w.forked, w.ahead = up, forked, ahead

	switch {
	case s.ServerError == "":
		if w.downSaid {
			say(stream.Alarm, "server_back", "info", "This device is in step with a server again.", nil)
		}
		w.down, w.downSaid = time.Time{}, false
	case w.down.IsZero():
		w.down = now
	case now.Sub(w.down) >= serverAlarm && !w.downSaid:
		w.downSaid = true
		say(stream.Alarm, "server_down", "warning", fmt.Sprintf("This device has not been in step with a server for %s: %s. It goes on with the rules it has.", now.Sub(w.down).Round(time.Second), s.ServerError), nil)
	}

	// A network that several devices lead to is now reached through another.
	via := map[string]string{}
	for _, r := range s.Routes {
		if r.Serve || r.Via == "" {
			continue
		}
		via[r.Name] = r.Via
		was, ok := w.via[r.Name]
		if first || !ok || was == r.Via {
			continue
		}
		why := "is not one of them any more"
		for _, x := range r.Routers {
			if x.Name == was {
				why = map[string]string{"ready": "comes after it in the order"}[x.State]
				if why == "" {
					why = x.State
				}
			}
		}
		say(stream.Device, "network_moved", "warning", fmt.Sprintf("The network %s is now reached through %s. Before it was %s: %s. What was open through it has to be opened again.", r.Name, r.Via, was, strings.TrimPrefix(why, "it ")), func(e *stream.Event) { e.Route, e.Peer = r.Name, r.Via })
	}
	w.via = via

	expired := !s.Expires.IsZero() && !s.Expires.After(now)
	if expired && !w.expired {
		say(stream.Alarm, "expired", "warning", "This device has expired. It can open nothing until an admin renews it.", nil)
	}
	w.expired = expired
	unmet := strings.Join(s.Unmet, "; ")
	if unmet != "" && unmet != w.unmet {
		say(stream.Alarm, "unmet", "warning", "This device does not run what the rules require, so it can open nothing: "+unmet, nil)
	}
	w.unmet = unmet
	return out
}

// watchLoop looks at this device's status while there is somewhere to send
// what it shows.
func (a *Agent) watchLoop(ctx context.Context) error {
	var w watcher
	for sleep(ctx, watchEvery) {
		if len(a.streams.Status()) == 0 && !a.flows.Active() {
			w = watcher{} // nobody listens; start again when somebody does
			continue
		}
		s, err := a.Status()
		if err != nil {
			continue
		}
		events := w.observe(s, time.Now())
		a.streams.Add(events...)
		a.flows.Add(events...)
	}
	return nil
}
