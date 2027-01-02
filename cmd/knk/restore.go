package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// A network that lost its servers goes on with a new one, which gets the whole
// history from here. An owner signs a list of servers with the new one alone, on
// top of that history. Two things must not happen. If a device knows a change
// that is not in this history, there are two entries for one position, and that
// device can never follow. And if an old server lives on, or another new one,
// there are two networks. So this looks for both before it signs, and a person
// decides about what it cannot see.

// restoreFile holds what this computer signed to bring the network back, from
// before it is sent until the new server says that it has it. Like unsentFile,
// it makes sure that this computer signs one entry for each position.
const restoreFile = "restore.json"

type comeback struct {
	Server trust.Server `json:"server"`
	// Tried are the new servers before this one. One that was cut off while it
	// got the history may have the network.
	Tried []trust.Server `json:"tried,omitempty"`
	// Entries go on from the saved log: what a newer copy had, a change that was
	// never confirmed, and the list of servers. The saved log itself gets them
	// only when a server has them, so that giving up leaves nothing behind.
	Entries []trust.Signed `json:"entries"`

	now []trust.Server // the network's, by the history it was compared with
}

func (c comeback) servers() []trust.Server { return append(slices.Clone(c.Tried), c.Server) }

// id tells this one from any other.
func (c comeback) id() trust.Hash {
	if len(c.Entries) == 0 {
		return trust.Hash{}
	}
	return trust.EntryHash(c.Entries[len(c.Entries)-1])
}

// lost is for when the network went on without that server.
func (c comeback) lost() string {
	return c.left() + " Then run 'knk retry --give-up' to end this message."
}

// left is lost without what to do in a terminal.
func (c comeback) left() string {
	out := c.out()
	names := make([]string, len(out))
	for i, x := range out {
		names[i] = x.Addr
		if slices.ContainsFunc(c.now, func(y trust.Server) bool { return y.Addr == x.Addr }) {
			names[i] += " (not the one that is there now)"
		}
	}
	if len(out) == 1 {
		return fmt.Sprintf("This computer began to bring the network back on the server at %s, and the network went on without it. If that server has the network too, there are two of it, so switch it off.", names[0])
	}
	return fmt.Sprintf("This computer began to bring the network back on the servers at %s, and the network went on without them. If one of them has the network too, there are two of it, so switch them off.", strings.Join(names, " and "))
}

// out are the servers that were tried and are not the network's now. Nobody is
// to switch off the one that it went on with.
func (c comeback) out() []trust.Server {
	return slices.DeleteFunc(c.servers(), func(x trust.Server) bool { return withKey(c.now, x.Key) })
}

// worded is an error that the dashboard says in words of its own, because what
// to do about it is something else there.
type worded struct {
	error
	page string
}

func (w *worded) Unwrap() error { return w.error }

// unrestored means that bringing the network back began and did not finish.
type unrestored struct{ addr string }

func (u unrestored) Error() string {
	return fmt.Sprintf("this computer began to bring the network back on the server at %s, and does not know whether that server has it. Until that is settled it signs nothing else.\nTo finish, run 'knk server restore -' again with the same claim link, or with the one of another new server if that one is lost as well. If the network has a server that works and you want to stay with it, run 'knk retry --give-up'", u.addr)
}

// noServer adds to the error of a server what can be done about it. It means
// that no server of the network could be asked.
type noServer struct {
	err    error
	advice string
}

func (n *noServer) Error() string { return n.err.Error() + "\n\n" + n.advice }
func (n *noServer) Unwrap() error { return n.err }

// withoutServer is for an admin's computer that knows the network and has no
// server to ask. Any other error stays as it is.
func withoutServer(err error) error {
	switch {
	case !api.Silent(err):
		return err
	case errors.Is(err, transport.ErrOtherKey):
		return &noServer{err, "Another server is there now. If an owner brought the network back on it, run 'knk server follow': it says who signed for it, and asks before it changes anything.\nIf you set up that server yourself and it has no network yet, run 'knk server restore -' with its claim link."}
	}
	return &noServer{err, "Devices that are connected stay connected meanwhile. If no server will come back, a new one can take over the network: start one, and run 'knk server restore -' with its claim link."}
}

// restoring returns what this computer signed to bring the network back, and
// what became of it by the history l. ok is false if there is nothing.
func (s *session) restoring(l *trust.Log) (c comeback, fate trust.Fate, ok bool, err error) {
	if err := s.dir.Load(restoreFile, &c); errors.Is(err, fs.ErrNotExist) {
		return comeback{}, 0, false, nil
	} else if err != nil {
		return comeback{}, 0, false, err
	}
	if len(c.Entries) == 0 {
		return comeback{}, 0, false, nil
	}
	// It may be from a key that was here before this one.
	if by, _, err := trust.EntrySigner(c.Entries[len(c.Entries)-1]); err != nil || by != trust.PublicKey(s.key) {
		return comeback{}, 0, false, err
	}
	for _, e := range c.Entries {
		if fate = l.FateOf(e); fate != trust.Made {
			break
		}
	}
	if c.now = l.Servers(); fate == trust.Lost && len(c.out()) == 0 {
		fate = trust.Made // on all of them
	}
	return c, fate, true, nil
}

// noRestore is an error while a restore is not settled. Callers hold the log
// lock.
func (s *session) noRestore() error {
	c, fate, ok, err := s.restoring(s.log)
	if err != nil || !ok {
		return err
	}
	switch fate {
	case trust.Open:
		return unrestored{c.Server.Addr}
	case trust.Lost: // a person has to switch off a server, so this stays until they say so
		fmt.Fprintln(os.Stderr, c.lost())
		return nil
	case trust.Made:
		if err := s.merge(); err != nil { // the log is what shows that it is settled
			return err
		}
		return s.remove(restoreFile)
	}
	return errForked
}

// newest returns the longest history that this computer can read, and where it
// is from. Each is checked from the first entry on. If two contradict each
// other, a person has to say which is false. With anyway that is the device's.
func (s *session) newest(file *saving, anyway bool) (*trust.Log, string, error) {
	type copied struct {
		log  *trust.Log
		from string
	}
	var all []copied
	if s.log != nil {
		all = append(all, copied{s.log, "the copy of this admin's computer"})
	}
	if file != nil {
		l, err := file.log(s.Network)
		if err != nil {
			return nil, "", err
		}
		all = append(all, copied{l, file.from})
	}
	apart := func(a, b *trust.Log) bool {
		return a.Conflicts(uint64(b.Len()), b.Head()) || b.Conflicts(uint64(a.Len()), a.Head())
	}
	if len(all) == 2 && apart(all[0].log, all[1].log) {
		return nil, "", fmt.Errorf("%s and %s contradict each other, so somebody has signed or shown a false history. Nothing was changed. Compare them with the copy of another device. If the one of this admin's computer is false, move %s away and run this again", all[0].from, all[1].from, filepath.Join(string(s.dir), adminLog))
	}
	if l, err := stateDir().LoadLog(s.Network); err == nil {
		here := copied{l, deviceHere}
		i := slices.IndexFunc(all, func(c copied) bool { return apart(c.log, l) })
		if i >= 0 && !anyway {
			other := ""
			if s.log != nil {
				other = fmt.Sprintf(" If the one of this admin's computer is false, move %s away and run this again.", filepath.Join(string(s.dir), adminLog))
			}
			return nil, "", fmt.Errorf("%s and %s contradict each other, so somebody has signed or shown a false history. Nothing was changed. Compare them with the copy of another device. If the one of the device here is false, add --anyway; that device has to join again.%s", all[i].from, here.from, other)
		} else if i < 0 {
			all = append(all, here)
		}
	}
	if len(all) == 0 {
		return nil, "", errors.New("this computer has no copy of the network's history. Save one on any device with 'sudo knk history save history.json', bring the file here, and add: --from history.json")
	}
	best := all[0]
	for _, c := range all[1:] {
		if c.log.Len() > best.log.Len() {
			best = c
		}
	}
	return best.log, best.from, nil
}

// returning is what a restore will send, before the list of servers is signed.
type returning struct {
	best *trust.Log // the newest copy
	next *trust.Log // with what this computer signed before and is still open
	// tried are new servers from before, which may have the network.
	tried []trust.Server
	// change was signed here and never confirmed, and goes in. dropped cannot,
	// because something else is in its place.
	change, dropped string
	// more is what an earlier try had and best has not, in words.
	more []string
}

// plan finds what has to go on top of best, so that this computer signs nothing
// in a place for which it has signed something already.
func (s *session) plan(best *trust.Log) (r returning, err error) {
	r.best = best
	if r.next, err = trust.Load(s.Network, best.Since(0)); err != nil {
		return r, err
	}
	c, fate, ok, err := s.restoring(best)
	if err != nil {
		return r, err
	}
	if ok {
		r.tried = c.servers()
		if fate == trust.Apart {
			return r, errForked
		}
	}
	for _, e := range c.Entries {
		if fate == trust.Open && !r.next.Contains(trust.EntryHash(e)) {
			if err := r.next.Append(e); err != nil {
				return r, fmt.Errorf("what this computer signed before cannot be used any more: %w", err)
			}
		}
	}
	e, _, holds, err := s.unsent()
	if err != nil {
		return r, err
	}
	events, err := trust.History(s.Network, r.next.Since(0))
	if err != nil {
		return r, err
	}
	for _, x := range events[best.Len():] {
		if x.Kind != "servers" && (!holds || x.Hash != trust.EntryHash(e)) {
			r.more = append(r.more, x.Text)
		}
	}
	if !holds {
		return r, nil
	}
	h := trust.EntryHash(e)
	switch in := r.next.Contains(h); {
	case best.Contains(h):
	case in:
		r.change = best.InWords(e)
	case r.next.FateOf(e) == trust.Open:
		r.change = best.InWords(e)
		err = r.next.Append(e)
	case r.next.FateOf(e) == trust.Lost:
		r.dropped = best.InWords(e)
	default:
		err = errForked
	}
	return r, err
}

func (r returning) same(x returning) bool {
	return r.next.Head() == x.next.Head() && slices.Equal(r.tried, x.tried)
}

func withKey(list []trust.Server, k trust.Key) bool {
	return slices.ContainsFunc(list, func(x trust.Server) bool { return x.Key == k })
}

func addresses(list []trust.Server) string {
	var out []string
	for _, x := range list {
		out = append(out, x.Addr)
	}
	return strings.Join(out, ", ")
}

// others are the servers that could have the network, apart from the target:
// those of the newest copy, and the new ones that were tried before.
func (s *session) others(r returning, target trust.Server) (listed, tried []trust.Server) {
	listed = r.best.Servers()
	if len(listed) == 0 {
		listed = []trust.Server{{Addr: s.Server, Key: s.ServerKey}}
	}
	is := func(x trust.Server) bool { return x.Key == target.Key }
	listed = slices.DeleteFunc(slices.Clone(listed), is)
	tried = slices.DeleteFunc(slices.Clone(r.tried), func(x trust.Server) bool { return is(x) || withKey(listed, x.Key) })
	return listed, tried
}

// doubt is a reason not to bring the network back like this.
type doubt struct {
	at   []trust.Server // servers that have the network, or may have it
	says string
	// What to do about it, in a terminal and in the dashboard.
	knk, page string
	link      string // of a server that the network has now
	newer     bool   // a newer copy would settle it, and with here, the device on this computer has it
	here      bool
}

func (x doubt) String() string { return x.says + x.knk }

func sayings(list []doubt) (out []string) {
	for _, x := range list {
		out = append(out, x.String())
	}
	return out
}

// rivals asks each server that has the network, or may have it, and says what
// to do about it before another one gets it.
func (s *session) rivals(ctx context.Context, r returning, target trust.Server) (found []doubt) {
	listed, tried := s.others(r, target)
	all := slices.Concat(listed, tried)
	type answer struct {
		same  bool // it is that server
		doubt      // it is another, and the network is there
	}
	said := make([]answer, len(all))
	done := make(chan struct{})
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for i, x := range all {
		go func() {
			defer func() { done <- struct{}{} }()
			// Only who has the key of a server can answer for it, and who has
			// that has the data.
			k, err := transport.KeyAt(ctx, x.Addr)
			if err != nil || k == target.Key {
				return
			}
			if k == x.Key {
				said[i].same = true
				return
			}
			next, err := node.Successor(ctx, s.key, r.best, trust.Server{Addr: x.Addr, Key: k})
			follow := func(list ...trust.Server) {
				said[i].link = link.Link{Kind: link.Join, Servers: list, Network: s.Network}.String()
				said[i].knk = " To use it on this computer, run:\n\n    knk server follow " + said[i].link
			}
			away := new(trust.Elsewhere)
			switch {
			case err == nil:
				by, at, _ := trust.EntrySigner(next.ServersEntry())
				who, _ := next.Admin(by)
				said[i].says = fmt.Sprintf("The network is back already, on a new server at %s. %s signed for it on %s.", x.Addr, cmp.Or(who.Name, "An owner"), day(at))
				follow(next.Servers()...)
			case errors.As(err, &away) && away.Old:
				said[i].says = fmt.Sprintf("Another server is at %s now, and has this network or had it: an owner signed for it under the address %s, but not on top of the newest copy here. Ask the other owners what it is. If it runs for this network, switch it off before you go on.", x.Addr, away.Addr)
			case errors.As(err, &away):
				said[i].says = fmt.Sprintf("Another server is at %s now, and an owner signed for it under the address %s. So the network is back already, or was there before.", x.Addr, away.Addr)
				follow(away.Server)
			case errors.Is(err, trust.ErrKnown) || errors.Is(err, node.ErrOtherHistory):
				said[i].says = fmt.Sprintf("Another server is at %s now, and has this network with another history than the newest copy here. Ask the other owners who set it up. Only one of the two can stay, so switch that one off before you go on.", x.Addr)
			case !errors.Is(err, node.ErrNotIntroduced):
				said[i].says = fmt.Sprintf("Another server is at %s now, and an owner signed for it. This computer could not read its history (%v). Ask the other owners who set it up.", x.Addr, err)
			}
		}()
	}
	for range all {
		<-done
	}
	var up []trust.Server
	for i, x := range all {
		switch {
		case said[i].says != "":
			said[i].at = all[i : i+1]
			found = append(found, said[i].doubt)
		case said[i].same && i < len(listed):
			up = append(up, x)
		case said[i].same:
			found = append(found, doubt{at: all[i : i+1], says: fmt.Sprintf("%s still answers. Bringing the network back there began on this computer and did not finish, so it may have the network.", x.Addr),
				knk:  " To finish it there, run this with the claim link of that server. Otherwise switch it off.",
				page: "To finish it there, start again and paste the claim link of that server. Otherwise switch it off."})
		}
	}
	switch {
	case len(up) == 0:
	case len(listed) == 1:
		const untrusted = " If you do not trust it any more, switch it off first. If you cannot, have its name lead to the new server, and start knk again on each device, since one that is connected stays with the old server."
		found = append(found, doubt{at: up, says: fmt.Sprintf("%s still answers, so it is not lost.", up[0].Addr),
			knk:  fmt.Sprintf(" To replace it, run 'knk server add -' with the claim link of the new one, and then 'knk server remove %s'.", up[0].Addr) + untrusted,
			page: "To replace it, close this, add the new server to the one you have, and then remove the old one." + untrusted})
	case s.works(ctx, up, r.best):
		found = append(found, doubt{at: up, says: fmt.Sprintf("%s still answers, and the network works with what is left, so nothing is lost.", addresses(up)),
			knk:  " 'knk server list' says how the servers are, and 'knk server remove' takes out one that is gone.",
			page: "Close this, and remove the server that is gone from the list."})
	default:
		found = append(found, doubt{at: up, says: fmt.Sprintf("%s still answers and has the network's data. If the other servers are lost for good, one that is left can go on alone, and that loses less: see 'knock-server --take-over' in the guide, under \"Survive the loss of a server\".", addresses(up))})
	}
	return found
}

// works reports whether these servers are enough to go on. How many that takes
// depends on more than the list, so they are asked.
func (s *session) works(ctx context.Context, up []trust.Server, best *trust.Log) bool {
	c, err := api.NewClient(s.key, up...)
	if err != nil {
		return false
	}
	defer c.Close()
	err = c.Log(ctx, best.Len(), func([]trust.Signed) error { return nil })
	return !api.Silent(err) && !api.IsStatus(err, http.StatusNotFound)
}

const howToSave = "\n    " + sudo + "knk history save history.json            # on that device\n" +
	"    knk server restore - --from history.json      # here, with the file\n"

const deviceHere = "the device on this computer"

// unlike says which devices know something else than what will be sent, as far
// as the device on this computer has heard. known is false if there is none
// that could say.
func (s *session) unlike(r returning) (found []doubt, known bool) {
	st, err := node.ReadStatus(statusSocket)
	if err != nil || st.ID != s.Network {
		return nil, false
	}
	var more, other []string
	look := func(name string, n uint64, head trust.Hash) {
		switch {
		case n > uint64(r.next.Len()):
			more = append(more, name)
		case n > 0 && r.next.Conflicts(n, head):
			other = append(other, name)
		}
	}
	look(deviceHere, uint64(st.Entries), st.Head)
	for _, p := range st.Peers {
		look(p.Name, p.Entries, p.Head)
	}
	if len(more) > 0 {
		found = append(found, doubt{says: fmt.Sprintf("These know changes that are not in the newest copy here, by what they said: %s. The copy has %s. Without those changes, every device that has them would have to join again.", strings.Join(more, ", "), upTo(r.best)),
			knk:  " Get them first:\n" + howToSave,
			page: "Get them first, from one of them.", newer: true, here: more[0] == deviceHere})
	}
	if len(other) > 0 {
		found = append(found, doubt{says: fmt.Sprintf("These know another change in the place of one in this copy, by what they said: %s. So they were shown another history than this one, and would have to join again. Compare it with the copy of another device before you go on.", strings.Join(other, ", "))})
	}
	return found, true
}

var errMeanwhile = errors.New("something changed while this waited, so nothing was signed. Run it again")

// intent is what bringing the network back would do, once everything that this
// computer can find out was found out. A person decides about it, and nothing
// else is done.
type intent struct {
	returning
	target trust.Server
	code   trust.Key
	from   string // where the newest copy is from
	// listed and tried are the servers that are no longer part of the network.
	listed, tried  []trust.Server
	rivals, unlike []doubt
	// known says that a device on this computer could say what it knows.
	known bool
}

func (in *intent) doubts() []doubt { return slices.Concat(in.rivals, in.unlike) }

// heard says what the device on this computer knows, unless that is a doubt.
func (in *intent) heard() string {
	switch {
	case !in.known:
		return "No running device of this network on this computer could say whether that is the newest copy."
	case len(in.unlike) == 0:
		return "The device on this computer has heard of nothing newer. It may have been off or away as well."
	}
	return ""
}

// same says that the new server has the address of an old one, so that devices
// find it by themselves.
func (in *intent) same() bool {
	return slices.ContainsFunc(in.listed, func(x trust.Server) bool { return x.Addr == in.target.Addr })
}

// consider finds out what it takes to bring the network back on the server of
// this claim link, and signs nothing. If that server has the network already,
// this computer uses it, and back is how that went.
func (s *session) consider(ctx context.Context, l link.Link, file *saving, anyway bool) (in *intent, back *arrival, err error) {
	target := l.Servers[0]
	best, from, err := s.newest(file, anyway)
	if err != nil {
		return nil, nil, err
	}
	if s.log == nil { // the first entry is what the network's ID stands for
		if s.log, err = trust.Load(s.Network, best.Since(0)[:1]); err != nil {
			return nil, nil, err
		}
	}
	r, err := s.plan(best)
	if err != nil {
		return nil, nil, err
	}
	// It may have been sent all of it before, and the answer was lost.
	if withKey(r.tried, target.Key) || withKey(best.Servers(), target.Key) {
		if all := s.has(ctx, target, best); all != nil {
			back, err := s.arrived(ctx, all, r, target)
			return nil, back, err
		}
		if withKey(best.Servers(), target.Key) {
			return nil, nil, errInUse
		}
	}
	if err := s.mayRestore(best); err != nil {
		return nil, nil, err
	}
	last := r.next.Since(r.next.Len() - 1)[0]
	if _, at, _ := trust.EntrySigner(last); time.Until(at) > trust.MaxClockSkew {
		return nil, nil, fmt.Errorf("the last change in this copy is dated %s, which is still to come: %s. A new server refuses that, so nothing was changed. If the clock of this computer is right, somebody gave that change a false date, and the copy may be false. Use the copy of another device, or wait until then", day(at), r.next.InWords(last))
	}
	in = &intent{returning: r, target: target, code: l.Secret, from: from, rivals: s.rivals(ctx, r, target)}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	in.unlike, in.known = s.unlike(r)
	in.listed, in.tried = s.others(r, target)
	return in, nil, nil
}

var errInUse = errors.New("this server is part of the network already, so there is nothing to bring back on it; see 'knk server list'")

// bringBack does what a person agreed to. If they took their time, it looks
// first whether all is still as they were told.
func (s *session) bringBack(ctx context.Context, in *intent, asked bool) (*arrival, error) {
	notes, err := s.restore(ctx, in.target, in.code, in.returning, func() bool {
		if !asked {
			return true
		}
		now, _ := s.unlike(in.returning)
		return slices.Equal(sayings(now), sayings(in.unlike)) && slices.Equal(sayings(s.rivals(ctx, in.returning, in.target)), sayings(in.rivals))
	})
	if err != nil {
		return nil, err
	}
	return &arrival{began: true, at: in.target, same: in.same(), notes: notes}, nil
}

func restoreCommand(ctx context.Context, l link.Link, from string, yes, anyway bool) error {
	file, err := readSaving(from)
	if err != nil {
		return err
	}
	s, err := load()
	if err != nil {
		return err
	}
	defer s.client.Close()
	in, back, err := s.consider(ctx, l, file, anyway)
	if back != nil {
		s.say(back)
	}
	if in == nil {
		return err
	}
	if problems := strings.Join(sayings(in.doubts()), "\n\n"); problems != "" && !anyway {
		return fmt.Errorf("nothing was changed.\n\n%s\n\nIf you know all that and want to go on, add --anyway", problems)
	} else if problems != "" {
		fmt.Printf("In spite of this:\n\n%s\n\n", problems)
	}

	fmt.Printf("This brings back %q on the server at %s, from %s:\n%s.\n", in.best.Name(), in.target.Addr, in.from, upTo(in.best))
	if len(in.more) > 0 {
		fmt.Printf("\nThis goes in as well, from when this computer began before: %s.\n", strings.Join(in.more, "; "))
	}
	if in.change != "" {
		fmt.Printf("\nA change that you signed and no server confirmed is made with it: %s.\nIf you do not want it, stop here and run 'knk retry --give-up' first.\n", in.change)
	}
	if in.dropped != "" {
		fmt.Printf("\nA change that you signed was not made, because another came first: %s.\nRepeat it afterwards if you still want it.\n", in.dropped)
	}
	for _, x := range slices.Concat(in.listed, in.tried) {
		if x.Addr == in.target.Addr {
			fmt.Printf("\nThe new server takes the place of the one that had the address %s before. If that one still runs somewhere, switch it off.\n", x.Addr)
		} else {
			fmt.Printf("\n%s is no longer part of the network. If it still runs and only cannot be reached from here, switch it off first, or there will be two networks.\n", x.Addr)
		}
	}
	fmt.Println()
	if said := in.heard(); said != "" {
		fmt.Println(said)
	}
	fmt.Printf("If anybody joined or changed something after that, save the history on a device first:\n%s\nA device that knows something newer cannot follow the new server, and has to join again.\n\n", howToSave)
	if !yes {
		if err := confirm("Go on?"); err != nil {
			return err
		}
	}
	if back, err = s.bringBack(ctx, in, !yes); err != nil {
		return err
	}
	s.say(back)
	return nil
}

// mayRestore says who can, if this computer's key cannot change the servers.
func (s *session) mayRestore(l *trust.Log) error {
	me, ok := l.Admin(trust.PublicKey(s.key))
	if ok && me.Role == trust.Owner && l.Founding(me.Key) {
		return nil
	}
	var who []string
	for _, a := range l.Admins() {
		if a.Role == trust.Owner && l.Founding(a.Key) {
			who = append(who, a.Name)
		}
	}
	if len(who) == 0 {
		return errors.New("no key of this network may change the servers any more: only one from the day it was created can, and they were all removed")
	}
	return fmt.Errorf("this computer's admin key may not change the servers. Only a key from the day the network was created can: %s. The recovery kit that 'knk create' made holds such a key", strings.Join(who, ", "))
}

// has returns the network's history from the target, if that has the network
// and everything in known, and is its server now.
func (s *session) has(ctx context.Context, target trust.Server, known *trust.Log) *trust.Log {
	c, err := api.NewClient(s.key, target)
	if err != nil {
		return nil
	}
	defer c.Close()
	all, err := trust.Load(s.Network, known.Since(0))
	if err == nil {
		all, err = node.Update(ctx, c, s.Network, all)
	}
	if err != nil || !withKey(all.Servers(), target.Key) {
		return nil
	}
	return all
}

// arrival is how it went on the new server, which has the network now.
type arrival struct {
	at    trust.Server
	began bool // it was brought back there from this computer
	had   bool // it had everything before this command
	same  bool // it has the address of an old one
	notes []string
	lost  *comeback      // one from before, that the network went on without
	also  []trust.Server // others that answer, and have the network or may have it
}

// say prints it. The notes are about what was signed before.
func (s *session) say(b *arrival) {
	for _, x := range b.notes {
		fmt.Fprintln(os.Stderr, x)
	}
	if b.lost != nil {
		fmt.Fprintln(os.Stderr, b.lost.lost())
	}
	if b.had && b.began {
		fmt.Println("The server had everything already.")
	}
	if b.began {
		s.restored(b.at, b.same)
	}
	for _, x := range b.also {
		fmt.Printf("\nBut %s answers as well, and has the network or may have it. Switch it off now, or there are two networks.\n", x.Addr)
	}
}

// arrived is for a server that has the network already. It is too late to ask
// whether another one has it too, but not to say so.
func (s *session) arrived(ctx context.Context, all *trust.Log, r returning, target trust.Server) (*arrival, error) {
	b := &arrival{at: target, began: withKey(r.tried, target.Key), had: true}
	var rivals []doubt
	if b.began {
		rivals = s.rivals(ctx, r, target)
	}
	unlock, err := s.dir.LockLog(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	b.same = slices.ContainsFunc(s.servers(), func(x trust.Server) bool { return x.Addr == target.Addr })
	if b.notes, err = s.adopt(all); err != nil {
		return nil, err
	}
	for _, both := range rivals {
		for _, x := range both.at {
			if !slices.ContainsFunc(s.servers(), func(y trust.Server) bool { return y.Addr == x.Addr || y.Key == x.Key }) {
				b.also = append(b.also, x)
			}
		}
	}
	// This may not have been the last one that was tried.
	if c, fate, ok, err := s.restoring(s.log); err != nil {
		return b, err
	} else if ok && fate == trust.Open {
		return b, unrestored{c.Server.Addr}
	} else if ok {
		b.lost = &c
	}
	if !b.began {
		return b, errInUse
	}
	return b, nil
}

// adopt makes all, which a server has, the log of this computer, and forgets
// what that settles. The notes say what that was. Callers hold the log lock.
func (s *session) adopt(all *trust.Log) (notes []string, err error) {
	// The log first: it is what shows that the rest is settled.
	s.log = all
	if err := s.merge(); err != nil {
		return nil, err
	}
	if e, fate, holds, err := s.unsent(); err != nil {
		return nil, err
	} else if holds && fate != trust.Open {
		if fate == trust.Lost {
			notes = append(notes, fmt.Sprintf("An earlier change was not made, because another came first: %s.", s.log.InWords(e)))
		} else if fate == trust.Made {
			notes = append(notes, fmt.Sprintf("An earlier change is made now: %s.", s.log.InWords(e)))
		}
		if err := s.forget(); err != nil {
			return notes, err
		}
	}
	// What was signed for another server is not settled by this one.
	if _, fate, ok, err := s.restoring(s.log); err != nil {
		return notes, err
	} else if !ok || fate == trust.Made {
		if err := s.remove(restoreFile); err != nil {
			return notes, err
		}
	}
	return notes, s.client.SetServers(s.servers())
}

// restore signs and sends. still says, once nothing else can sign here, whether
// the other servers are as the person was told.
func (s *session) restore(ctx context.Context, target trust.Server, code trust.Key, r returning, still func() bool) (notes []string, err error) {
	c, err := api.NewClient(s.key, target)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	// Everything that can be wrong with the server, before anything is signed.
	if err := c.CanRestore(ctx, code, r.best.Since(0)[0]); err != nil {
		return nil, cannotRestore(target, err)
	}
	if err := c.CheckClock(); err != nil {
		return nil, err
	}
	unlock, err := s.dir.LockLog(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Another command, or the dashboard, may have signed something meanwhile.
	if err := s.merge(); err != nil {
		return nil, err
	}
	if now, err := s.plan(r.best); err != nil {
		return nil, err
	} else if s.log.Len() > r.best.Len() || r.best.Conflicts(uint64(s.log.Len()), s.log.Head()) || !now.same(r) || !still() {
		return nil, errMeanwhile
	} else if ctx.Err() != nil {
		return nil, ctx.Err() // and then nobody could be asked again
	}
	all, back, err := s.signRestore(r, target)
	if err != nil {
		return nil, err
	}
	if err := s.dir.Save(restoreFile, back); err != nil {
		return nil, err
	}
	if err := c.Restore(ctx, code, all); err != nil {
		return nil, &cutOff{cannotRestore(target, err)}
	}
	return s.adopt(all)
}

// cutOff means that the history was signed and sent, and that the server did not
// say that it has it.
type cutOff struct{ err error }

func (c *cutOff) Error() string {
	return c.err.Error() + "\n\nIt is not clear whether the server has the network now. Run the same command again with the same claim link: that is safe"
}
func (c *cutOff) Unwrap() error { return c.err }

// signRestore adds the list of servers, with the target alone, if that is not
// what the history ends with already.
func (s *session) signRestore(r returning, target trust.Server) (*trust.Log, comeback, error) {
	all, err := trust.Load(s.Network, r.next.Since(0))
	if err != nil {
		return nil, comeback{}, err
	}
	if list := all.Servers(); len(list) != 1 || list[0] != target || trust.EntryHash(all.ServersEntry()) != all.Head() {
		e, err := all.SignServers(s.key, []trust.Server{target})
		if err != nil {
			return nil, comeback{}, err
		}
		if err := all.Append(e); err != nil {
			return nil, comeback{}, err
		}
	}
	tried := slices.DeleteFunc(slices.Clone(r.tried), func(x trust.Server) bool { return x.Key == target.Key })
	return all, comeback{Server: target, Tried: tried, Entries: all.Since(s.log.Len())}, nil
}

func cannotRestore(at trust.Server, err error) error {
	switch {
	case api.IsStatus(err, http.StatusNotFound):
		return fmt.Errorf("the server at %s runs a knock from before 0.9.0, which cannot do this. Update it there with 'sudo knock-server update' and try again", at.Addr)
	case api.IsStatus(err, http.StatusConflict):
		return fmt.Errorf("the server at %s has a network already, so it cannot take over this one. Start it with empty data to get a new claim link", at.Addr)
	}
	return fmt.Errorf("the server at %s: %w", at.Addr, err)
}

// restored says what is left to do.
func (s *session) restored(at trust.Server, same bool) {
	fmt.Printf("\n%q is back, on %s.\n\n", s.log.Name(), at.Addr)
	if same {
		fmt.Printf("Devices change over by themselves within a minute, because the address is the same.\n")
	} else {
		fmt.Printf("The address is new, so run this once on each device, also on this computer if it is one. It joins nothing again, and only says where the server is now:\n\n    %sknk join %s\n\n", sudo, s.link(link.Join, trust.Key{}))
	}
	fmt.Printf(`A device with a knock from before 0.9.0 has to be updated first: 'knk update' there needs no server.

Links and invites from before lead to the old server. Make new ones with 'knk link' and 'knk invite', and cancel the
old invites that 'knk invites' shows with 'knk revoke-invite'.
Keep your recovery kit. It names the old server, so to use it you now need the history from a device as well:
'knk recover - --from FILE'. Other admins run 'knk server follow' on their computers, with the link from 'knk link'.
This is the only server now. Add two more with 'knk server add -', so that any one of them can fail.
`)
}

// An admin's computer whose servers were replaced by somebody else does not
// follow by itself, as devices do. An admin signs changes on top of what the new
// server says, so here a person looks at who signed for it.

// offer is a list of servers that an owner signed, with the history that it is in.
type offer struct {
	next *trust.Log
	by   string // who signed: a name, or else a key
	who  string // and whom to ask about it
	at   time.Time
}

// ask returns the servers to ask who signed for them: those of a link that this
// computer does not know, or else whoever is where its own servers were. If
// those are still there, fine says so, and there is nothing to ask.
func (s *session) ask(ctx context.Context, raw string) (ask []trust.Server, fine bool, err error) {
	if raw != "" {
		l, err := link.Parse(raw)
		if err != nil {
			return nil, false, err
		}
		if l.Network != s.Network {
			return nil, false, errors.New("this is not a link of the network that this computer manages")
		}
		for _, x := range l.Servers {
			if !withKey(s.servers(), x.Key) {
				ask = append(ask, x)
			}
		}
	}
	// A link goes first: the old server may be there and say that all is well.
	if len(ask) > 0 {
		return ask, false, nil
	}
	if err := s.update(ctx); err == nil {
		return nil, true, nil
	} else if !api.Silent(err) {
		return nil, false, err
	}
	for _, x := range s.servers() {
		ask = append(ask, trust.Server{Addr: x.Addr}) // whoever is there now
	}
	return ask, false, nil
}

// successor asks these servers, and returns what the first one shows that is
// good. This computer does not use it yet.
func (s *session) successor(ctx context.Context, ask []trust.Server) (*offer, error) {
	var errs []error
	for _, x := range ask {
		next, err := node.Successor(ctx, s.key, s.log, x)
		if errors.Is(err, trust.ErrKnown) || errors.Is(err, node.ErrOtherHistory) {
			said := fmt.Sprintf("the server there has this network without a change that this computer knows, the last of which is: %s. Ask who brought it back. If it is to stay like that, this computer has to become an admin's again: move %s away first, and then ", s.log.InWords(s.log.Since(s.log.Len() - 1)[0]), s.dir)
			err = &worded{errors.New(said + "run 'knk admin new' or 'knk recover'"), said + "open this page again: it offers to help manage a network, and to take over with a recovery kit"}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", x.Addr, err))
			continue
		}
		by, at, err := trust.EntrySigner(next.ServersEntry())
		if err != nil {
			return nil, err
		}
		who, ok := s.log.Admin(by)
		if !ok {
			who, _ = next.Admin(by)
		}
		return &offer{next, cmp.Or(who.Name, by.String()), cmp.Or(who.Name, "an owner"), at}, nil
	}
	return nil, errors.Join(errs...)
}

// use makes the servers of o those of this computer.
func (s *session) use(ctx context.Context, o *offer) error {
	unlock, err := s.dir.LockLog(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	s.log = o.next
	return s.merge()
}

func followCommand(ctx context.Context, args []string, yes bool) error {
	s, err := load()
	if err != nil {
		return err
	}
	defer s.client.Close()
	if s.log == nil {
		return errors.New("this computer has no copy of the network's history, so it cannot check a new server")
	}
	raw := ""
	if len(args) > 0 {
		if raw, err = readSecret(args[0]); err != nil {
			return err
		}
	}
	const how = "give this the link that an owner got from 'knk link': knk server follow <link>"
	ask, fine, err := s.ask(ctx, raw)
	if err != nil && raw == "" {
		return fmt.Errorf("%w\n\nIf the network was brought back on another server, %s", err, how)
	} else if err != nil {
		return err
	}
	if fine {
		fmt.Printf("This computer uses the network's servers, and they answer: %s.\n", addresses(s.servers()))
		if len(args) == 0 {
			fmt.Println("If the network was brought back on another one, " + how)
		}
		return nil
	}
	o, err := s.successor(ctx, ask)
	if err != nil {
		return err
	}
	fmt.Printf("%s signed on %s that the servers of %q are now: %s.\nBefore: %s.\n", o.by, day(o.at), o.next.Name(), addresses(o.next.Servers()), addresses(s.servers()))
	if !yes {
		if err := confirm("If you did not expect this, ask " + o.who + " first. Use them?"); err != nil {
			return err
		}
	}
	if err := s.use(ctx, o); err != nil {
		return err
	}
	fmt.Println("This computer uses them from now on.")
	return nil
}
