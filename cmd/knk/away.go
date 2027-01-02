package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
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

// This is what the dashboard does while no server answers. It goes on showing
// the network, from this computer's own copy of the history, and can bring the
// network back on a new server, or use the one that another owner brought it
// back on. Both are as in restore.go, in two steps: one looks and signs nothing,
// and a person says yes to exactly what that found.

// fromHere are actions that ask no server of the network first. They go by this
// computer's copy of the history, or need none: the canvas is a file here.
var fromHere = []string{"activity", "rewind", "plan", "plan-save", "plan-try", "restore-check", "restore", "follow-check", "follow", "here-moved"}

// evenAway are actions that ask, and go on without an answer.
var evenAway = []string{"state", "access", "explain", "change-retry"}

// session opens what an action of the page needs.
func (d *dash) session(ctx context.Context, path string) (*session, error) {
	if slices.Contains(fromHere, path) {
		s, err := load()
		if err != nil || s.log != nil {
			return s, err
		}
		s.client.Close()
	}
	s, err := open(ctx)
	// What is given up need not be sent, so a server that says no has no say.
	if err == nil || ctx.Err() != nil || !slices.Contains(evenAway, path) || path != "change-retry" && !errors.As(err, new(*noServer)) {
		return s, err
	}
	here, lerr := load()
	if lerr != nil {
		return nil, err
	}
	if here.log == nil {
		here.client.Close()
		return nil, err
	}
	here.away = err
	return here, nil
}

// webAway says why the page shows only what this computer knows.
type webAway struct {
	Problem string    `json:"problem"`
	Since   time.Time `json:"since"` // when this program first noticed
	// Other means that another server is where one of the network's was, and
	// Waiting are servers that are there and cannot go on: they are too few.
	Other   bool     `json:"other,omitempty"`
	Waiting []string `json:"waiting,omitempty"`
}

// notice keeps since when no server of s answers. It is nil if one does.
func (d *dash) notice(s *session) *webAway {
	err := s.away
	d.mu.Lock()
	defer d.mu.Unlock()
	if err == nil {
		d.away = time.Time{}
		return nil
	}
	if d.away.IsZero() {
		d.away = time.Now()
	}
	why := err
	if none := new(noServer); errors.As(err, &none) {
		why = none.err // without the advice for a terminal
	}
	out := &webAway{why.Error(), d.away, errors.Is(err, transport.ErrOtherKey), api.Waiting(err)}
	if list := s.servers(); len(list) == 1 && api.IsStatus(err, http.StatusServiceUnavailable) {
		out.Waiting = []string{list[0].Addr} // it has just started
	}
	return out
}

// inPage says in the page's words what a command says in a terminal's.
func inPage(err error) string {
	var open unrestored
	none, half, other := new(noServer), new(cutOff), new(worded)
	switch {
	case errors.As(err, &none) && len(api.Waiting(err)) > 0:
		return "Too few of the network's servers answer, so nothing was changed, and nothing can be until more than half of them run. See Servers."
	case errors.As(err, &none) && api.IsStatus(err, http.StatusServiceUnavailable):
		return "The server is not ready, so nothing was changed, and nothing can be until it is. See Servers."
	case errors.As(err, &none):
		return "No server of this network answers, so nothing was changed, and nothing can be until one does. See Servers. The last try: " + none.err.Error() + "."
	case errors.As(err, &other):
		return strings.ReplaceAll(err.Error(), other.Error(), other.page)
	case errors.As(err, &half):
		return "T" + strings.TrimPrefix(half.err.Error(), "t") + ". It is not clear whether the server has the network now. Look again: that is safe."
	case errors.As(err, &open):
		return fmt.Sprintf("Bringing the network back on the server at %s is not finished, and nothing else is signed until that is settled. See Needs attention.", open.addr)
	case errors.Is(err, errMeanwhile):
		return "Something changed while this waited, so nothing was signed. Look again."
	case errors.Is(err, errInUse):
		return "This server is part of the network already, so there is nothing to bring back on it."
	}
	return err.Error()
}

// decision is what the page showed and nobody has said yes to yet. The page
// names it by an ID, so that a yes is never for something else. The claim code
// in it is why it stays in this program.
type decision struct {
	id     string
	intent *intent
	claim  link.Link
	file   *saving // the copy that was added to what this computer has
	offer  *offer
}

func (d *dash) decide(x decision) string {
	x.id = rand.Text()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asking = x
	return x.id
}

var errLookAgain = errors.New("this page is not up to date; close this and look again")

func (d *dash) decided(id string) (decision, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id == "" || id != d.asking.id {
		return decision{}, errLookAgain
	}
	return d.asking, nil
}

// webIntent is what bringing the network back would do.
type webIntent struct {
	ID      string   `json:"id,omitempty"`
	Network string   `json:"network"`
	Addr    string   `json:"addr"`
	From    string   `json:"from"`
	UpTo    string   `json:"up_to"`
	More    []string `json:"more"`              // from an earlier try, and goes in as well
	Change  string   `json:"change,omitempty"`  // signed and not confirmed, and made with it
	Dropped string   `json:"dropped,omitempty"` // signed, and another one came first
	// Old are the servers that are no longer part of the network, and Same says
	// that the new one has the address of one of them.
	Old    []string   `json:"old"`
	Same   bool       `json:"same"`
	Heard  string     `json:"heard,omitempty"` // what the device on this computer knows
	Doubts []webDoubt `json:"doubts"`
	// Back is set if the server had everything already, so nothing is left to do.
	Back *webBack `json:"back,omitempty"`
}

type webDoubt struct {
	Text  string `json:"text"`
	Do    string `json:"do,omitempty"`
	Link  string `json:"link,omitempty"`  // of a server that the network has now
	Newer bool   `json:"newer,omitempty"` // a newer copy would settle it
	Here  bool   `json:"here,omitempty"`  // and the device on this computer has one
}

// webBack is how it went.
type webBack struct {
	Network string   `json:"network"`
	Addr    string   `json:"addr"`
	Same    bool     `json:"same"`
	Link    string   `json:"link"` // for a device that does not find the new server by itself
	Notes   []string `json:"notes"`
	Also    []string `json:"also"` // servers that answer as well, and have to be switched off
	// Here means that this computer runs a device of this network.
	Here bool `json:"here"`
}

func (s *session) webBack(b *arrival) *webBack {
	out := &webBack{Network: s.log.Name(), Addr: b.at.Addr, Same: b.same, Link: s.link(link.Join, trust.Key{}).String(), Notes: append([]string{}, b.notes...), Also: []string{}}
	for _, x := range b.also {
		out.Also = append(out.Also, x.Addr)
	}
	if b.lost != nil {
		out.Notes = append(out.Notes, b.lost.left()+" Then press \u201cIt is off\u201d under Needs attention.")
	}
	st, err := node.ReadStatus(statusSocket)
	out.Here = err == nil && st.ID == s.Network
	return out
}

// restoreCheck looks, and signs nothing. The claim link is a secret until it is
// used, so a window asks for it, and the page names it with "again" after that.
func (d *dash) restoreCheck(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Again   string // an earlier answer's ID, to look once more, also with another copy
		History string // what 'knk history save' wrote on a device
		Here    bool   // use the copy of the device on this computer
	}](body)
	if err != nil {
		return nil, err
	}
	var l link.Link
	var file *saving
	if in.Again != "" {
		was, err := d.decided(in.Again)
		if err != nil {
			return nil, err
		}
		if was.intent == nil {
			return nil, errLookAgain
		}
		l, file = was.claim, was.file
	} else {
		raw, err := askWindow(ctx, "Paste the claim link that the new knock-server printed when it first started.", "Look", true)
		if err != nil {
			return nil, instead(err, "knk server restore -")
		}
		if l, err = link.Parse(strings.TrimSpace(raw)); err != nil {
			return nil, err
		}
		if l.Kind != link.Claim {
			return nil, errors.New("this is not a claim link; a new server prints one when it first starts")
		}
	}
	switch {
	case in.Here:
		if file, err = historyOfDevice(ctx); err != nil {
			return nil, err
		}
	case in.History != "":
		file = &saving{"the file you chose", []byte(in.History)}
	}
	got, back, err := s.consider(ctx, l, file, false)
	if back != nil && back.began {
		// It is back, whatever else there is to say.
		d.decide(decision{})
		out := webIntent{Network: s.log.Name(), Addr: back.at.Addr, More: []string{}, Old: []string{}, Doubts: []webDoubt{}, Back: s.webBack(back)}
		if err != nil {
			out.Back.Notes = append(out.Back.Notes, inPage(err))
		}
		return out, nil
	}
	if back != nil && err != nil {
		// What became of an earlier change is said once, and that is now.
		return nil, errors.New(strings.Join(append(s.webBack(back).Notes, inPage(err)), " "))
	}
	if err != nil {
		return nil, err
	}
	out := webIntent{Network: got.best.Name(), Addr: got.target.Addr, From: got.from, UpTo: upTo(got.best), More: append([]string{}, got.more...), Change: got.change, Dropped: got.dropped, Old: []string{}, Same: got.same(), Heard: got.heard(), Doubts: []webDoubt{}}
	for _, x := range slices.Concat(got.listed, got.tried) {
		out.Old = append(out.Old, x.Addr)
	}
	for _, x := range got.doubts() {
		out.Doubts = append(out.Doubts, webDoubt{x.says, x.page, x.link, x.newer, x.here})
	}
	out.ID = d.decide(decision{intent: got, claim: l, file: file})
	return out, nil
}

// historyOfDevice reads the copy of the device on this computer, which only the
// administrator can.
func historyOfDevice(ctx context.Context) (*saving, error) {
	scratch, err := scratchDir("knock-history-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratch)
	file := filepath.Join(scratch, "history.json")
	if err := asRoot(ctx, "knock wants to read this computer's copy of the network's history.", "history", "save", "--page", file); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(file)
	return &saving{deviceHere, b}, err
}

// restoreHere does what restoreCheck showed.
func (d *dash) restoreHere(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		ID     string
		Anyway bool // in spite of the doubts that were shown
	}](body)
	if err != nil {
		return nil, err
	}
	x, err := d.decided(in.ID)
	if err != nil {
		return nil, err
	}
	if x.intent == nil {
		return nil, errLookAgain
	}
	if len(x.intent.doubts()) > 0 && !in.Anyway {
		return nil, errors.New("nothing was changed, because of what is said above")
	}
	back, err := s.bringBack(ctx, x.intent, true)
	if err != nil {
		return nil, err
	}
	d.decide(decision{})
	return s.webBack(back), nil
}

// webOffer is a list of servers that an owner signed.
type webOffer struct {
	ID      string    `json:"id,omitempty"`
	Network string    `json:"network"`
	By      string    `json:"by,omitempty"`
	Who     string    `json:"who,omitempty"` // whom to ask about it
	At      time.Time `json:"at,omitzero"`
	Servers []string  `json:"servers"`
	Before  []string  `json:"before"`
	Fine    bool      `json:"fine"` // the servers that this computer knows answer
}

// followCheck finds out who signed for a new server. Without a link it asks
// whoever is where the old one was.
func (d *dash) followCheck(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Link string }](body)
	if err != nil {
		return nil, err
	}
	raw := ""
	if words := strings.Fields(in.Link); len(words) > 0 {
		raw = words[len(words)-1] // people paste the whole command they were sent
	}
	ask, fine, err := s.ask(ctx, raw)
	if err != nil {
		return nil, err
	}
	out := webOffer{Network: s.log.Name(), Servers: []string{}, Before: strings.Split(addresses(s.servers()), ", "), Fine: fine}
	if fine {
		return out, nil
	}
	o, err := s.successor(ctx, ask)
	if err != nil {
		return nil, err
	}
	out.By, out.Who, out.At, out.Servers = o.by, o.who, o.at, strings.Split(addresses(o.next.Servers()), ", ")
	out.ID = d.decide(decision{offer: o})
	return out, nil
}

func (d *dash) followHere(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ ID string }](body)
	if err != nil {
		return nil, err
	}
	x, err := d.decided(in.ID)
	if err != nil {
		return nil, err
	}
	if x.offer == nil {
		return nil, errLookAgain
	}
	return struct{}{}, s.use(ctx, x.offer)
}

// movedHere tells the device on this computer where the network's servers are.
func (d *dash) movedHere(_ context.Context, s *session, body []byte) (any, error) {
	if _, err := read[struct{}](body); err != nil {
		return nil, err
	}
	return struct{}{}, d.elevate("knock wants to tell this computer where the network's server is now.", "", "join", s.link(link.Join, trust.Key{}).String())
}
