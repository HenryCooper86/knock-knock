package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/oidc"
	"github.com/HenryCooper86/knock-knock/internal/policy"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

//go:embed web
var webFiles embed.FS

// The dashboard runs on the admin's computer rather than the server. A page
// served by the server could be changed to steal the admin key.
func dashboard(ctx context.Context, fset *flag.FlagSet) func([]string) error {
	return dashboardAt(ctx, fset, "overview")
}

// canvas is the dashboard, opened where a network is drawn.
func canvas(ctx context.Context, fset *flag.FlagSet) func([]string) error {
	return dashboardAt(ctx, fset, "canvas")
}

// notYet reports whether err only says that no network was made here so far.
// Then there is nothing to manage, but a network can be planned.
func notYet(err error) bool {
	return errors.As(err, new(noNetwork)) || errors.As(err, new(notAdded)) || errors.Is(err, errUnfinished) || errors.As(err, new(unreachable))
}

func dashboardAt(ctx context.Context, fset *flag.FlagSet, start string) func([]string) error {
	port := fset.Int("port", 0, "local port (default: any free one)")
	noOpen := fset.Bool("no-open", false, "print the address instead of opening a browser")
	idle := fset.Duration("idle", 0, "stop by itself when no page has asked for this long, as the shortcut does (default: never)")
	return func([]string) error {
		// Whatever state this computer is in, the page says so and offers
		// what to do about it. Nothing here needs the terminal again.
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
		if err != nil {
			return err
		}
		ctx, quit := context.WithCancel(ctx)
		defer quit()
		d := &dash{host: ln.Addr().String(), token: rand.Text(), start: start, ctx: ctx, stop: quit, terminal: askPassphrase}
		// The passphrase of a locked key is asked for in a window, when the
		// page first needs the key.
		askPassphrase = d.askPhrase
		srv := &http.Server{Handler: d.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
		stop := context.AfterFunc(ctx, func() { srv.Close() })
		defer stop()
		if *idle > 0 {
			d.asked.Store(time.Now().UnixNano())
			go func() {
				for sleepFor(ctx, *idle/10) {
					if time.Since(time.Unix(0, d.asked.Load())) > *idle {
						quit()
					}
				}
			}()
		}
		url := fmt.Sprintf("http://%s/#%s", d.host, d.token)
		// One that a shortcut started has nobody reading what it prints, and
		// what it prints may be kept in a log that others can read.
		if *idle == 0 || *noOpen {
			fmt.Printf("Dashboard: %s\nOpen this address yourself if no page appears. Anyone who has it can manage the network while this runs.\nPress Ctrl+C to stop.\n", url)
		}
		if !*noOpen {
			dir, err := adminDir()
			if err != nil {
				return err
			}
			// On a computer that has no network yet, the folder is new too.
			if err := os.MkdirAll(string(dir), 0o700); err != nil {
				return err
			}
			remove, err := showPage(string(dir), url, -1)
			if err != nil {
				return err
			}
			defer remove()
		}
		err = srv.Serve(ln)
		// Something may still hold a file with a key in it for the
		// administrator's side. It ends with the dashboard, and deletes the
		// file; that is worth a moment's wait.
		quit()
		tidy := make(chan struct{})
		go func() { d.work.Wait(); close(tidy) }()
		select {
		case <-tidy:
		case <-time.After(5 * time.Second):
		}
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

type dash struct {
	host  string // the only address requests may be for
	token string
	start string // the section a new page opens on

	ctx      context.Context // ends with the dashboard
	work     sync.WaitGroup  // what must finish before the program ends
	stop     func()
	terminal func(prompt string) (string, error) // asks where no window can
	held     atomic.Bool                         // someone closed the passphrase window
	asked    atomic.Int64                        // when a page last asked for anything

	mu       sync.Mutex     // also held to read or write the plan
	verifier *oidc.Verifier // keeps the provider's keys
	trying   connecting     // connecting this computer
	asking   decision       // what a person was shown last, and has not answered
	away     time.Time      // since when no server answers
}

// sleepFor waits, and reports whether ctx is still going.
func sleepFor(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// provider returns the verifier for the network's current settings.
func (d *dash) provider(l *trust.Log) *oidc.Verifier {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c, _ := l.SignIn(); !d.verifier.For(c) {
		d.verifier = oidc.NewVerifier(c)
	}
	return d.verifier
}

type action func(ctx context.Context, s *session, body []byte) (any, error)

func (d *dash) handler() http.Handler {
	mux := http.NewServeMux()
	web, _ := fs.Sub(webFiles, "web")
	mux.Handle("GET /", http.FileServerFS(web))
	for path, a := range map[string]action{
		"network-create": startNetwork, "network-recover": takeOver, "admin-new": becomeAdmin, "admin-forget": forgetKey, "unlock": d.unlock, "quit": d.quit, "shortcut": makeShortcut,
		"here": d.here, "here-connect": d.connectHere, "here-run": d.runHere, "logs-add": d.addLogsHere, "logs-remove": d.removeLogsHere,
		"server-add": addServerHere, "server-remove": removeServerHere, "sign-in": setSignIn, "key-lock": lockHere,
		"state": d.state, "access": deviceAccess, "explain": explainAccess, "activity": activity, "rewind": rewind,
		"approve": approveCode, "approve-person": d.approvePerson, "revoke": revokeDevice, "revoke-person": revokePerson, "groups": changeGroups, "expiry": changeExpiry,
		"invite": newInvite, "revoke-invite": cancelInvite, "share": shareDevice, "qr": linkQR,
		"workflows": d.workflowsHere, "workflows-save": d.saveWorkflows, "channel-add": d.addChannel, "workflow-do": d.workflowDo, "prepared-dismiss": dismissPrepared,
		"route-add": routeAdd, "route-through": routeThrough, "route-remove": routeRemove, "relay-set": relaySet, "dns-set": dnsSet, "dns-remove": dnsRemove,
		"policy-check": checkPolicy, "policy-apply": applyPolicy,
		"admin-set": setAdmin, "admin-remove": removeAdmin, "two-person": setTwoPerson, "kit-make": makeKit,
		"proposal-check": checkProposal, "proposal-sign": signProposal, "proposal-reject": rejectProposal, "change-retry": retryChange,
		"restore-check": d.restoreCheck, "restore": d.restoreHere, "follow-check": d.followCheck, "follow": d.followHere, "here-moved": d.movedHere,
		"groups-check": checkGroupChange, "plan": d.planGet, "plan-save": d.planSave, "plan-try": planTry,
	} {
		mux.HandleFunc("POST /api/"+path, func(w http.ResponseWriter, r *http.Request) { d.serve(w, r, path, a) })
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Checking Host stops other websites from reaching the dashboard by
		// pointing their own name at this computer.
		if r.Host != d.host {
			http.Error(w, "wrong address", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// What the canvas needs works before there is a network, and so does
// connecting this computer. These get no session then.
var beforeNetwork = []string{"state", "plan", "plan-save", "plan-try", "here-connect"}

// These never open the admin key: they are for a computer that has none, or
// they look after the dashboard itself.
var withoutKey = []string{"network-create", "network-recover", "admin-new", "admin-forget", "unlock", "quit", "shortcut", "here", "here-run", "logs-add", "logs-remove", "qr", "workflows", "workflows-save", "channel-add", "workflow-do", "prepared-dismiss"}

// serve runs a for the page.
func (d *dash) serve(w http.ResponseWriter, r *http.Request, path string, a action) {
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	// A header, unlike a cookie, is never sent by other sites or to other
	// programs on this computer.
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(got), []byte(d.token)) != 1 {
		reply(http.StatusUnauthorized, map[string]string{"error": "This page is out of date. Open knock again, or the address shown where 'knk dashboard' is running."})
		return
	}
	d.asked.Store(time.Now().UnixNano())
	var body json.RawMessage
	most := int64(512 << 10)
	if path == "restore-check" || path == "network-recover" {
		most = 64 << 20 // a whole history may be in it
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, most)).Decode(&body); err != nil {
		said := "malformed request"
		if errors.As(err, new(*http.MaxBytesError)) {
			said = "that is too large. A file with a network's history is much smaller"
		}
		reply(http.StatusBadRequest, map[string]string{"error": said})
		return
	}
	var s *session
	var err error
	if !slices.Contains(withoutKey, path) {
		s, err = d.session(r.Context(), path)
	}
	// The key is locked, and whoever sits here has not opened it. Three
	// wrong tries count as that too, or the window would come back at once.
	locked := func(err error) bool {
		if errors.Is(err, errPhrase) {
			d.held.Store(true)
		}
		if errors.Is(err, errLocked) || errors.Is(err, errPhrase) {
			reply(http.StatusLocked, map[string]any{"error": err.Error(), "locked": true})
			return true
		}
		return false
	}
	if locked(err) {
		return
	}
	var cause error
	if slices.Contains(beforeNetwork, path) && notYet(err) {
		cause, err = err, nil
	}
	if err == nil {
		if s != nil {
			defer s.client.Close()
		}
		var out any
		if path == "state" && s == nil {
			out, err = d.planning(cause)
		} else {
			out, err = a(r.Context(), s, body)
		}
		if err == nil {
			reply(http.StatusOK, out)
			return
		}
		if path == "unlock" && locked(err) {
			return
		}
		// Not a failure, but not what was asked for either: the page must not
		// say that the change was made.
		if w := new(waiting); errors.As(err, &w) {
			reply(http.StatusAccepted, map[string]string{"proposed": "This needs a second admin, so it is proposed and nothing has changed yet. Another admin can approve it under Admins."})
			return
		}
	}
	reply(http.StatusUnprocessableEntity, map[string]string{"error": inPage(err)})
}

func read[T any](body []byte) (v T, err error) {
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil {
		err = errors.New("malformed request")
	}
	return
}

type (
	webDevice struct {
		ID     string    `json:"id"`
		Name   string    `json:"name"`
		IP     string    `json:"ip"`
		Owner  string    `json:"owner,omitempty"`
		Groups []string  `json:"groups"`
		Added  time.Time `json:"added"`
		// Guest says all a device from outside may do, such as "tcp/22 on nas",
		// and GuestOf names the device it may do it on.
		Guest   string `json:"guest,omitempty"`
		GuestOf string `json:"guest_of,omitempty"`
		// Key is the WireGuard key, and Endpoints are the addresses the device
		// last said it can be reached at.
		Key       string   `json:"key"`
		Endpoints []string `json:"endpoints"`
		// Expires is when the device stops being a member unless it is renewed.
		Expires time.Time `json:"expires,omitzero"`
		Expired bool      `json:"expired"`
		// Relay means an admin made it a relay: the others may send through it.
		Relay bool `json:"relay,omitempty"`
		// Seen is when a device that is not online last signed an announcement.
		// The server can hide one but not invent one.
		Seen   time.Time `json:"seen,omitzero"`
		Online bool      `json:"online"`
		Behind bool      `json:"behind"` // has not received the latest change
		Ahead  bool      `json:"ahead"`  // has a change that this computer was not given
		Forked bool      `json:"forked"` // was given a different history
		// System, Release and Knock are what the device last said it runs. It
		// is the device's own word. Unmet is what the rules require of it that
		// this lacks, in words: with any, the others let it open nothing.
		System  string   `json:"system,omitempty"`
		Release string   `json:"release,omitempty"`
		Knock   string   `json:"knock,omitempty"`
		Unmet   []string `json:"unmet,omitempty"`
	}
	// webWaiting leaves out the code, because it must come from the device.
	webWaiting struct {
		ID    string `json:"id"` // of this exact request
		Name  string `json:"name"`
		Email string `json:"email,omitempty"` // proven by the provider
		// Offered are the groups the provider has this person in. The admin
		// chooses among them: none is given to the device by itself.
		Offered []string `json:"offered,omitempty"`
		Problem string   `json:"problem,omitempty"` // why a sign-in does not count
	}
	webRoute struct {
		Name   string `json:"name"`
		Prefix string `json:"prefix"`
		Via    string `json:"via"`
		Exit   bool   `json:"exit"` // internet traffic can leave through the device
		// Also are more devices that lead to it, in the order they are tried.
		Also []string `json:"also,omitempty"`
	}
	webDNS struct {
		Domain  string   `json:"domain"`
		Servers []string `json:"servers"`
	}
	webInvite struct {
		ID      string    `json:"id"`
		Used    int       `json:"used"`
		Uses    int       `json:"uses"`
		Expires time.Time `json:"expires"`
		Groups  []string  `json:"groups"`
		Guest   string    `json:"guest,omitempty"` // what the guest it admits may do
		GuestOf string    `json:"guest_of,omitempty"`
		// DevicesExpire is when the devices it admits expire.
		DevicesExpire time.Time `json:"devices_expire,omitzero"`
	}
	webAccess struct {
		From  string `json:"from"`
		To    string `json:"to"`
		Allow string `json:"allow"`
	}
	webChange struct {
		From   string `json:"from"`
		To     string `json:"to"`
		Gains  string `json:"gains"`
		Loses  string `json:"loses"`
		Result string `json:"result"`
	}
)

type webServer struct {
	Addr    string `json:"addr"`
	State   string `json:"state"`
	Working bool   `json:"working"`
	Knock   string `json:"knock,omitempty"`
	Old     bool   `json:"old,omitempty"`     // another server or this computer has a newer one
	ByHand  bool   `json:"by_hand,omitempty"` // it is from before servers could update
}

type (
	webAdmin struct {
		Key      string   `json:"key"`
		Name     string   `json:"name"`
		Role     string   `json:"role"`
		Groups   []string `json:"groups"`
		Me       bool     `json:"me"`
		Founding bool     `json:"founding"` // may change the servers
	}
	// webProposal is a change that waits for a second admin.
	webProposal struct {
		ID      string    `json:"id"`
		By      string    `json:"by"`
		At      time.Time `json:"at"`
		Lapses  time.Time `json:"lapses"`
		Kind    string    `json:"kind"`
		Text    string    `json:"text"`
		Mine    bool      `json:"mine"`
		CanSign bool      `json:"can_sign"`
	}
)

func setAdmin(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Key, Name, Role string
		Groups          []string
	}](body)
	if err != nil {
		return nil, err
	}
	k, err := trust.ParseKey(strings.TrimSpace(in.Key))
	if err != nil {
		return nil, errors.New("that is not an admin key; the new admin gets one from 'knk admin new'")
	}
	a := trust.Admin{Key: k, Name: in.Name, Role: in.Role, Groups: in.Groups}
	return struct{}{}, s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignSetAdmin(s.key, a) })
}

func removeAdmin(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Key trust.Key }](body)
	if err != nil {
		return nil, err
	}
	return struct{}{}, s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRemoveAdmin(s.key, in.Key) })
}

func setTwoPerson(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Kinds []string }](body)
	if err != nil {
		return nil, err
	}
	return struct{}{}, s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignTwoPerson(s.key, in.Kinds) })
}

// proposalPreview is what the second admin sees before signing. The ID covers
// the proposal and the state of the network it would change.
type proposalPreview struct {
	ID      string      `json:"id"`
	Text    string      `json:"text"`
	By      string      `json:"by"`
	Rules   string      `json:"rules,omitempty"` // the whole new rules, if it replaces them
	Changes []webChange `json:"changes"`
	Notes   []string    `json:"notes"`
}

func previewProposal(s *session, id string) (proposalPreview, trust.Proposal, error) {
	p, err := findProposal(s.log, id)
	if err != nil {
		return proposalPreview{}, p, errors.New("this change is no longer waiting; look again")
	}
	cs, err := s.effect(p)
	if err != nil {
		return proposalPreview{}, p, err
	}
	by, _ := s.log.Admin(p.By)
	v := proposalPreview{Text: s.log.Describe(p), By: by.Name, Changes: webChanges(cs), Notes: []string{}}
	if p.Policy != nil {
		v.Rules = policy.Format(p.Policy, s.log.Devices(), s.log.Routes())
		// The second admin is the one whose signature makes it happen.
		v.Notes = append(v.Notes, tooOld(p.Policy, s.log.Policy(), s.log.Devices(), s.said)...)
	}
	if p.SetRoute != nil {
		v.Notes = append(v.Notes, routerNotes(s.log, *p.SetRoute, s.said)...)
	}
	if p.SetRelay != nil {
		if d, ok := s.log.Device(p.SetRelay.Device); ok {
			v.Notes = append(v.Notes, relayMeans(d.Name, p.SetRelay.On)...)
		}
		v.Notes = append(v.Notes, relayNotes(s.log, s.said)...)
	}
	v.ID = digest(p.ID, s.log.Head(), v)
	return v, p, nil
}

func checkProposal(_ context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ ID string }](body)
	if err != nil {
		return nil, err
	}
	v, _, err := previewProposal(s, in.ID)
	return v, err
}

// signProposal is the second signature. It is given only for exactly what the
// page showed.
func signProposal(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ ID, Confirmed string }](body)
	if err != nil {
		return nil, err
	}
	changed := errors.New("the network changed since you looked at this; look again")
	v, p, err := previewProposal(s, in.ID)
	if err != nil {
		return nil, err
	}
	if v.ID != in.Confirmed {
		return nil, changed
	}
	head := s.log.Head()
	return v.Changes, s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
		if l.Head() != head {
			return trust.Signed{}, changed
		}
		return l.SignApprove(s.key, p.ID)
	})
}

func rejectProposal(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ ID string }](body)
	if err != nil {
		return nil, err
	}
	p, err := findProposal(s.log, in.ID)
	if err != nil {
		return nil, errors.New("this change is no longer waiting; look again")
	}
	return struct{}{}, s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignReject(s.key, p.ID) })
}

// webUnsent is a change that this computer signed and no server confirmed.
type webUnsent struct {
	ID   string    `json:"id"`
	Text string    `json:"text"`
	At   time.Time `json:"at"`
	// Lost says that another change took its place, so it can never be made.
	Lost bool `json:"lost"`
}

// webRestoring is a new server that the network was to be brought back on,
// where it is not known whether that server has it.
type webRestoring struct {
	ID   string `json:"id"`
	Addr string `json:"addr"`
	// Lost says that the network went on without it, and Says what that means.
	Lost bool   `json:"lost"`
	Says string `json:"says,omitempty"`
}

func retryChange(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		// ID is what the page showed, so that nothing else is given up.
		ID     trust.Hash `json:"id"`
		GiveUp bool       `json:"give_up"`
	}](body)
	if err != nil {
		return nil, err
	}
	if s.away != nil && !in.GiveUp {
		return nil, s.away
	}
	said, err := s.retry(ctx, in.GiveUp, in.ID)
	return struct {
		Said string `json:"said"`
	}{said}, err
}

// webEvent is one signed change to the network.
type webEvent struct {
	Seq   int       `json:"seq"`
	Time  time.Time `json:"time"`
	Hash  string    `json:"hash"`
	Kind  string    `json:"kind"`
	About string    `json:"about,omitempty"`
	Text  string    `json:"text"`
	By    string    `json:"by"`
}

// activity lists every change ever made, newest first. It comes from the log
// this computer verified, not from anything the server says happened.
func activity(_ context.Context, s *session, _ []byte) (any, error) {
	events, err := trust.History(s.Network, s.log.Since(0))
	if err != nil {
		return nil, err
	}
	out := make([]webEvent, 0, len(events))
	for _, e := range slices.Backward(events) {
		out = append(out, webEvent{e.Seq, e.Time, e.Hash.String(), e.Kind, e.About, e.Text, e.By})
	}
	return out, nil
}

// webPast is the network as it was right after one of its changes.
type webPast struct {
	Seq     int         `json:"seq"`
	Time    time.Time   `json:"time"`
	Text    string      `json:"text"`
	By      string      `json:"by"`
	Rules   int         `json:"rules"`
	Devices []webThen   `json:"devices"`
	Routes  []webRoute  `json:"routes"`
	Access  []webAccess `json:"access"` // null if there were too many devices
}

// webThen is a device as the log knew it then. Whether it was online is not
// in the log, so nobody can say.
type webThen struct {
	Name    string   `json:"name"`
	IP      string   `json:"ip"`
	Groups  []string `json:"groups"`
	Guest   string   `json:"guest,omitempty"`
	Expired bool     `json:"expired"`
}

// rewind shows who could open what right after a change, by replaying the
// signed log up to it. It is the rules alone: what devices said they ran
// that day is not kept, so requirements are left out.
func rewind(_ context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Seq int }](body)
	if err != nil {
		return nil, err
	}
	all := s.log.Since(0)
	if in.Seq < 0 || in.Seq >= len(all) {
		return nil, errors.New("there is no such change")
	}
	then, err := trust.Load(s.Network, all[:in.Seq+1])
	if err != nil {
		return nil, err
	}
	events, err := trust.History(s.Network, all[:in.Seq+1])
	if err != nil {
		return nil, err
	}
	e := events[len(events)-1]
	out := webPast{Seq: e.Seq, Time: e.Time, Text: e.Text, By: e.By, Devices: []webThen{}, Routes: []webRoute{}}
	if p := then.Policy(); p != nil {
		out.Rules = len(p.Rules)
	}
	v := policy.ViewOf(then)
	v.At = e.Time
	for _, x := range then.Devices() {
		out.Devices = append(out.Devices, webThen{x.Name, x.IP.String(), x.Groups, guestText(then, x.Guest), x.Expired(e.Time)})
	}
	for _, r := range then.Routes() {
		out.Routes = append(out.Routes, webRouteOf(then, r))
	}
	if len(out.Devices) <= gridMax {
		out.Access = []webAccess{}
		for _, from := range then.Devices() {
			out.Access = append(out.Access, accessFrom(v, from)...)
		}
	}
	return out, nil
}

// onlineFor is a little over the time between two announcements.
const onlineFor = 150 * time.Second

// gridMax is the most devices for which all access is listed at once.
const gridMax = 30

// webState is everything the page shows.
type webState struct {
	// Planning says that no network was made on this computer yet. Only the
	// canvas works then, and Problem says what stands in the way, if anything.
	Planning bool   `json:"planning"`
	Problem  string `json:"problem,omitempty"`
	Start    string `json:"start"` // the section a new page opens on
	// Unknown is this computer's admin key while no owner has added it to
	// the network: the public half, to pass on.
	Unknown string `json:"unknown,omitempty"`
	// Stops says that the page can end the dashboard, and Shortcut where
	// a shortcut that starts it would go, if this system can have one.
	Stops    bool   `json:"stops"`
	Shortcut string `json:"shortcut,omitempty"`
	KeyFile  string `json:"key_file"` // where this computer's admin key is
	// Away is set while no server answers. Everything else is then what this
	// computer knew last, and who is online is not known.
	Away *webAway `json:"away,omitempty"`

	Network   string            `json:"network"`
	ID        string            `json:"id"`      // of the network: the hash of its first entry
	Entries   int               `json:"entries"` // signed changes so far
	Head      string            `json:"head"`
	Admin     string            `json:"admin"`  // this computer's admin key, public half
	Advice    string            `json:"advice"` // what the servers can survive
	Me        webAdmin          `json:"me"`
	Admins    []webAdmin        `json:"admins"`
	TwoPerson []string          `json:"two_person"` // kinds of change that need two admins
	Kinds     []string          `json:"kinds"`      // every kind there is
	Proposals []webProposal     `json:"proposals"`
	Range     string            `json:"range"`
	Servers   []webServer       `json:"servers"`
	JoinLink  string            `json:"join_link"`
	Devices   []webDevice       `json:"devices"`
	Routes    []webRoute        `json:"routes"`
	DNS       []webDNS          `json:"dns"`
	Invites   []webInvite       `json:"invites"`
	Waiting   []webWaiting      `json:"waiting"`
	SignIn    string            `json:"sign_in,omitempty"`
	ByCode    bool              `json:"sign_in_by_code,omitempty"` // people may also sign in on another device
	Policy    string            `json:"policy"`
	Rules     int               `json:"rules"`
	Checks    []webCheck        `json:"checks"`
	Kit       webKit            `json:"kit"`
	Unsent    *webUnsent        `json:"unsent,omitempty"`
	Restoring *webRestoring     `json:"restoring,omitempty"`
	Templates []policy.Template `json:"templates"`
	Access    []webAccess       `json:"access"` // null if there are too many devices
}

// planning is the state of a network that exists only as a drawing. cause is
// why there is none to manage.
func (d *dash) planning(cause error) (any, error) {
	out := webState{Planning: true, Start: "start", Stops: d.stop != nil, Shortcut: shortcutPath(), Me: webAdmin{Name: "you", Role: "owner", Groups: []string{}}, Admins: []webAdmin{}, TwoPerson: []string{}, Kinds: trust.Kinds, Proposals: []webProposal{},
		Servers: []webServer{}, Devices: []webDevice{}, Routes: []webRoute{}, DNS: []webDNS{}, Invites: []webInvite{}, Waiting: []webWaiting{}, Policy: policy.Example, Checks: []webCheck{}, Templates: policy.Templates, Access: []webAccess{}}
	dir, err := adminDir()
	if err != nil {
		return nil, err
	}
	if d.start == "canvas" {
		out.Start = "canvas"
	}
	var late notAdded
	var away unreachable
	switch {
	case errors.As(cause, &late):
		out.Unknown = late.key.String()
	case errors.As(cause, &away):
		// A key without a network, and nobody to ask what became of it.
		out.Problem = fmt.Sprintf("This computer has an admin key for a network that was never finished, and its server at %s does not answer. Check the address and that TCP port is open, then start the network again with the same claim link. Or start over below.", away.addr)
	case errors.Is(cause, errUnfinished):
		// A key without a network: creating one was interrupted.
		out.Problem = "Creating the network did not finish. Do it again with the same claim link."
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p, err := loadPlan(dir)
	out.Network = p.Name
	return out, err
}

func (d *dash) state(ctx context.Context, s *session, _ []byte) (any, error) {
	if s == nil {
		return d.planning(nil)
	}
	out := webState{
		Stops: d.stop != nil, Shortcut: shortcutPath(), KeyFile: filepath.Join(string(s.dir), adminFile),
		Start: d.start, Network: s.log.Name(), ID: s.Network.String(), Admin: trust.PublicKey(s.key).String(), Range: s.log.Prefix().String(), JoinLink: s.link(link.Join, trust.Key{}).String(),
		Servers: []webServer{}, Devices: []webDevice{}, Routes: []webRoute{}, DNS: []webDNS{}, Invites: []webInvite{}, Waiting: []webWaiting{}, Policy: policy.Example,
	}
	if c, _ := s.log.SignIn(); c.Issuer != "" {
		out.SignIn, out.ByCode = c.Issuer, c.ByCode
	}
	mine := trust.PublicKey(s.key)
	out.TwoPerson, out.Kinds, out.Proposals = append([]string{}, s.log.TwoPerson()...), trust.Kinds, []webProposal{}
	for _, a := range s.log.Admins() {
		w := webAdmin{a.Key.String(), a.Name, a.Role, append([]string{}, a.Groups...), a.Key == mine, s.log.Founding(a.Key)}
		if out.Admins = append(out.Admins, w); w.Me {
			out.Me = w
		}
	}
	for _, p := range s.log.Proposals() {
		if p.Expired(time.Now()) {
			continue
		}
		by, _ := s.log.Admin(p.By)
		out.Proposals = append(out.Proposals, webProposal{proposalID(p.ID), by.Name, p.At, p.At.Add(7 * 24 * time.Hour), p.Kind(), s.log.Describe(p), p.By == mine, s.log.MayApprove(mine, p) == nil})
	}
	if out.Away = d.notice(s); out.Away != nil {
		for _, x := range s.servers() {
			w := webServer{Addr: x.Addr, State: "no answer"}
			if slices.Contains(out.Away.Waiting, x.Addr) {
				w.State = "not ready"
			}
			out.Servers = append(out.Servers, w)
		}
	} else if list, err := s.serverStates(ctx); err != nil {
		return nil, err
	} else if most := newestOf(list); len(s.log.Servers()) == 0 {
		one := webServer{s.Server, "active", true, silent, false, true}
		if len(list) == 1 && list[0].Knock != "" {
			one.Knock, one.Old, one.ByHand = list[0].Knock, olderThan(list[0], most), false
		}
		out.Servers = []webServer{one}
		out.Advice = advice(1, 1, 1)
	} else {
		voters, current, leaving := 0, 0, 0
		for _, x := range list {
			switch {
			case x.Leaving:
				leaving++
			case x.Voter && x.Current:
				voters, current = voters+1, current+1
			case x.Voter:
				voters++
			}
		}
		out.Advice = strings.ReplaceAll(advice(len(list)-leaving, voters, current), "\n", " ")
		for _, x := range list {
			out.Servers = append(out.Servers, webServer{x.Addr, serverState(x), x.Online, knockOf(list, x), olderThan(x, most), isSilent(list, x)})
		}
	}
	var seen map[trust.Key]trust.Announcement
	var reqs []api.JoinBody
	if s.away == nil {
		var err error
		if seen, err = s.hear(ctx); err != nil {
			return nil, err
		}
		if reqs, err = s.client.Pending(ctx); err != nil {
			return nil, err
		}
	}
	// A device with more entries has a change that came after this log was
	// fetched, or one that the server is hiding from this computer.
	ahead := func(x trust.Device) bool { return seen[x.Identity].Entries > uint64(s.log.Len()) }
	if slices.ContainsFunc(s.log.Devices(), ahead) {
		if err := s.update(ctx); err != nil {
			return nil, err
		}
	}
	for _, x := range s.log.Devices() {
		w := webDevice{ID: x.Identity.String(), Name: x.Name, IP: x.IP.String(), Owner: x.Owner, Groups: x.Groups, Added: x.Added, Key: x.WireGuard.String(), Endpoints: []string{}, Expires: x.Expires, Expired: x.Expired(time.Now()), Guest: guestText(s.log, x.Guest), GuestOf: guestOf(s.log, x.Guest)}
		if a, ok := seen[x.Identity]; ok {
			for _, e := range a.Endpoints {
				w.Endpoints = append(w.Endpoints, e.String())
			}
			if at := time.UnixMilli(a.Time); time.Since(at) < onlineFor {
				w.Online = true
			} else {
				w.Seen = at
			}
			w.Ahead = ahead(x)
			w.Behind = a.Entries < uint64(s.log.Len())
			w.Forked = s.log.Conflicts(a.Entries, a.Head)
			w.System, w.Release, w.Knock = a.Report.System, a.Report.Release, a.Report.Knock
		}
		w.Relay = s.log.IsRelay(x.Identity)
		if s.away == nil {
			w.Unmet = policy.Unmet(s.log.Policy(), x, seen[x.Identity].Report)
		}
		out.Devices = append(out.Devices, w)
	}
	for _, r := range s.log.Routes() {
		out.Routes = append(out.Routes, webRouteOf(s.log, r))
	}
	for _, d := range s.log.DNS() {
		w := webDNS{Domain: d.Domain}
		for _, ip := range d.Servers {
			w.Servers = append(w.Servers, ip.String())
		}
		out.DNS = append(out.DNS, w)
	}
	for _, i := range s.log.Invites() {
		if i.Live(time.Now()) {
			w := webInvite{ID: inviteID(i.Key), Used: i.Used, Uses: i.Uses, Expires: time.Unix(i.Expires, 0), Groups: i.Groups, Guest: guestText(s.log, i.Guest), GuestOf: guestOf(s.log, i.Guest)}
			if i.DevicesExpire != 0 {
				w.DevicesExpire = time.Unix(i.DevicesExpire, 0)
			}
			out.Invites = append(out.Invites, w)
		}
	}
	soon, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	var checks []func() (oidc.Person, string)
	for _, r := range reqs {
		j, err := trust.OpenJoin(r.Entry, s.Network)
		if err != nil {
			continue
		}
		out.Waiting = append(out.Waiting, webWaiting{ID: trust.JoinNonce(r.Entry), Name: j.Name})
		checks = append(checks, d.whoSoon(soon, s.log, r))
	}
	for i, answer := range checks {
		p, problem := answer()
		out.Waiting[i].Email, out.Waiting[i].Offered, out.Waiting[i].Problem = p.Email, p.Groups, problem
	}
	slices.SortFunc(out.Waiting, func(a, b webWaiting) int { return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID)) })
	if p := s.log.Policy(); p != nil && len(p.Rules)+len(p.Off)+len(p.Checks)+len(p.Needs) > 0 {
		out.Rules, out.Policy = len(p.Rules), policy.Format(p, s.log.Devices(), s.log.Routes())
	}
	out.Checks, out.Templates = webChecks(policy.Checks(withInvites(policy.ViewOf(s.log), s.log))), policy.Templates
	out.Kit.File, out.Kit.Locked = kitHere(s.dir), s.Sealed != nil
	if a, ok := s.log.Admin(s.Recovery); ok {
		out.Kit.Admin = a.Name
	}
	// What was made after all is settled, and the next change clears it. While
	// bringing the network back is open, it comes first, and may hold the change.
	c, back, ok, err := s.restoring(s.log)
	if err != nil {
		return nil, err
	} else if ok && back != trust.Made {
		out.Restoring = &webRestoring{ID: c.id().String(), Addr: c.Server.Addr, Lost: back == trust.Lost}
		if back == trust.Lost {
			out.Restoring.Says = c.left()
		}
	}
	if ok && back == trust.Open {
		// The change cannot be settled before it.
	} else if e, fate, ok, err := s.unsent(); err != nil {
		return nil, err
	} else if ok && fate != trust.Made {
		_, at, _ := trust.EntrySigner(e)
		out.Unsent = &webUnsent{trust.EntryHash(e).String(), s.log.InWords(e), at, fate == trust.Lost}
	}
	out.Entries, out.Head = s.log.Len(), s.log.Head().String()
	if len(out.Devices) <= gridMax {
		out.Access = []webAccess{}
		v := s.viewOf(s.log)
		for _, from := range s.log.Devices() {
			out.Access = append(out.Access, accessFrom(v, from)...)
		}
	}
	return out, nil
}

// whoSoon starts who, and returns a function that waits for the answer until ctx
// ends, so that a slow provider does not hold up the page. The check itself goes
// on, so its answer is there the next time.
func (d *dash) whoSoon(ctx context.Context, l *trust.Log, r api.JoinBody) func() (who oidc.Person, problem string) {
	type answer struct {
		who     oidc.Person
		problem string
	}
	got := make(chan answer, 1)
	v := d.provider(l)
	go func() {
		p, err := who(context.WithoutCancel(ctx), v, l, r)
		if err != nil {
			got <- answer{problem: err.Error()}
			return
		}
		got <- answer{who: p}
	}()
	return func() (oidc.Person, string) {
		select {
		case a := <-got:
			return a.who, a.problem
		case <-ctx.Done():
		}
		select { // an answer may have come while waiting for another device
		case a := <-got:
			return a.who, a.problem
		default:
			return oidc.Person{}, "the sign-in provider has not answered yet"
		}
	}
}

func accessFrom(v policy.View, from trust.Device) (out []webAccess) {
	for _, to := range v.Targets() {
		if from.Identity == to.Identity || to.Route.Through(from.Identity) {
			continue
		}
		if a := v.Open(from, to); !a.Empty() {
			out = append(out, webAccess{from.Name, to.Name(), a.String()})
		}
	}
	return
}

// deviceAccess lists what one device may open, and what may be opened on it.
func deviceAccess(_ context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Device string }](body)
	if err != nil {
		return nil, err
	}
	d, err := findDevice(s.log, in.Device)
	if err != nil {
		return nil, err
	}
	v := s.viewOf(s.log)
	out := append([]webAccess{}, accessFrom(v, d)...)
	for _, from := range s.log.Devices() {
		if a := v.Open(from, policy.Target{Device: d}); from.Identity != d.Identity && !a.Empty() {
			out = append(out, webAccess{from.Name, d.Name, a.String()})
		}
	}
	return out, nil
}

func explainAccess(_ context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ From, To, Service string }](body)
	if err != nil {
		return nil, err
	}
	// With a service, the answer is about that one alone: "can laptop open tcp/22 on nas?"
	var service *trust.Access
	if in.Service != "" {
		a, err := trust.ParseAccess(in.Service)
		if err != nil {
			return nil, err
		}
		service = &a
	}
	from, err := findDevice(s.log, in.From)
	if err != nil {
		return nil, err
	}
	to, err := findTarget(s.log, in.To)
	if err != nil {
		return nil, err
	}
	type rule struct {
		Number int    `json:"number"`
		Text   string `json:"text"`
	}
	rules := []rule{}
	allowed, why := policy.Explain(s.log.Policy(), from, to, service)
	for _, r := range why {
		rules = append(rules, rule{r.Number, policy.FormatRule(r.Rule, s.log.Devices())})
	}
	// A rule can allow it and the device still be refused, for what it runs.
	unmet := append([]string{}, policy.Unmet(s.log.Policy(), from, s.said[from.Identity])...)
	out := map[string]any{"allow": s.viewOf(s.log).Open(from, to).String(), "rules": rules}
	if s.away != nil { // nobody can say what it runs now
		out["unsure"], unmet = !policy.Fit(s.log.Policy(), from, trust.Report{}), []string{}
	}
	out["unmet"], out["allowed"] = unmet, allowed && len(unmet) == 0
	return out, nil
}

func approveCode(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Code    string
		Groups  []string
		Expires string
	}](body)
	if err != nil {
		return nil, err
	}
	end, err := parseWhen(in.Expires)
	if err != nil {
		return nil, err
	}
	d, note, err := s.approve(ctx, in.Code, in.Groups, end)
	return map[string]string{"name": d.Name, "ip": d.IP.String(), "note": note}, err
}

// approvePerson admits a device without its code. The provider's statement ties
// the email address to this device's key, so the server cannot have swapped it.
func (d *dash) approvePerson(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		ID      string // the request that was shown, not only its device
		Email   string
		Groups  []string
		Expires string
	}](body)
	if err != nil {
		return nil, err
	}
	end, err := parseWhen(in.Expires)
	if err != nil {
		return nil, err
	}
	reqs, err := s.client.Pending(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range reqs {
		if trust.JoinNonce(r.Entry) != in.ID {
			continue
		}
		p, err := who(ctx, d.provider(s.log), s.log, r)
		if err != nil {
			return nil, err
		}
		if email := p.Email; email == "" || email != in.Email {
			return nil, errors.New("this device's owner has changed; look again")
		}
		x, err := s.admit(ctx, r.Entry, p.Email, in.Groups, end)
		return map[string]string{"name": x.Name, "ip": x.IP.String()}, err
	}
	return nil, errors.New("this device is no longer waiting, or asks for something else now; look again")
}

// revokePerson removes every device one person signed in with, when that
// person leaves. The page names the devices it showed, and nothing is removed
// unless those are exactly the ones the person has now.
func revokePerson(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Owner string
		IDs   []trust.Key `json:"ids"`
	}](body)
	if err != nil {
		return nil, err
	}
	if in.Owner == "" {
		return nil, errors.New("say whose devices to remove")
	}
	var theirs []trust.Device
	for _, x := range s.log.Devices() {
		if x.Owner == in.Owner {
			theirs = append(theirs, x)
		}
	}
	same := len(theirs) == len(in.IDs)
	for _, x := range theirs {
		same = same && slices.Contains(in.IDs, x.Identity)
	}
	if len(theirs) == 0 {
		return nil, fmt.Errorf("%s has no devices here", in.Owner)
	}
	if !same {
		return nil, fmt.Errorf("the devices of %s have changed since the page showed them: look again", in.Owner)
	}
	// Where removing a device takes two admins, each removal is proposed. One
	// that already waits is not proposed again, and none is left out: someone
	// who is told "it is proposed" must be able to rely on that for all of them.
	waits := map[trust.Key]bool{}
	for _, p := range s.log.Proposals() {
		if p.RevokeDevice != nil && !p.Expired(time.Now()) && s.log.NeedsTwo(p.Kind()) {
			waits[*p.RevokeDevice] = true
		}
	}
	before := s.viewOf(s.log)
	var proposed *waiting
	for i, x := range theirs {
		if waits[x.Identity] {
			continue
		}
		err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(s.key, x.Identity) })
		if w := new(waiting); errors.As(err, &w) {
			proposed = w
			continue
		}
		if err != nil {
			if i > 0 {
				return nil, fmt.Errorf("stopped at %s, device %d of %d, so look at what is left: %w", x.Name, i+1, len(theirs), err)
			}
			return nil, err
		}
	}
	if proposed != nil {
		return nil, proposed
	}
	if len(waits) > 0 {
		return nil, fmt.Errorf("removing the devices of %s is proposed already and waits for a second admin, under Admins", in.Owner)
	}
	return webChanges(policy.Diff(before, s.viewOf(s.log))), nil
}

func revokeDevice(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ ID trust.Key }](body)
	if err != nil {
		return nil, err
	}
	before := s.viewOf(s.log)
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(s.key, in.ID) }); err != nil {
		return nil, err
	}
	return webChanges(policy.Diff(before, s.viewOf(s.log))), nil
}

func changeGroups(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		ID     trust.Key
		Groups []string
		// Confirmed is the preview that was shown, if one was: then exactly
		// that is signed, or nothing.
		Confirmed string
	}](body)
	if err != nil {
		return nil, err
	}
	changed := errors.New("the network changed since you looked at this; look again")
	head := s.log.Head()
	if in.Confirmed != "" {
		if now, err := previewGroups(s, in.ID, in.Groups); err != nil {
			return nil, err
		} else if now.ID != in.Confirmed {
			return nil, changed
		}
	}
	before := s.viewOf(s.log)
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
		if in.Confirmed != "" && l.Head() != head {
			return trust.Signed{}, changed
		}
		return l.SignSetGroups(s.key, in.ID, in.Groups)
	}); err != nil {
		return nil, err
	}
	return webChanges(policy.Diff(before, s.viewOf(s.log))), nil
}

// changeExpiry sets when a device stops being a member, or renews one.
func changeExpiry(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		ID   trust.Key
		When string
	}](body)
	if err != nil {
		return nil, err
	}
	when, err := parseWhen(in.When)
	if err != nil {
		return nil, err
	}
	before := s.viewOf(s.log)
	if err := s.setExpiry(ctx, in.ID, when); err != nil {
		return nil, err
	}
	return webChanges(policy.Diff(before, s.viewOf(s.log))), nil
}

func newInvite(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Uses, Hours int
		Groups      []string
		Devices     string // when its devices expire
	}](body)
	if err != nil {
		return nil, err
	}
	end, err := parseWhen(in.Devices)
	if err != nil {
		return nil, err
	}
	if in.Hours < 1 || in.Hours > 24*365 {
		return nil, errors.New("an invite can last from 1 hour to 1 year")
	}
	l, until, err := s.invite(ctx, in.Uses, time.Duration(in.Hours)*time.Hour, end, in.Groups)
	// The id is how the list of invites names this one. It is not a secret.
	id := inviteID(trust.PublicKey(ed25519.NewKeyFromSeed(l.Secret[:])))
	return map[string]any{"link": l.String(), "until": until, "id": id}, err
}

// shareDevice makes the link for a guest of one device.
func shareDevice(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		ID       string // of the device to share
		Services []string
		Until    string
	}](body)
	if err != nil {
		return nil, err
	}
	k, err := trust.ParseKey(in.ID)
	if err != nil {
		return nil, errors.New("no such device")
	}
	to, ok := s.log.Device(k)
	if !ok {
		return nil, errors.New("no such device")
	}
	var allow []trust.Access
	for _, w := range in.Services {
		a, err := trust.ParseAccess(strings.TrimSpace(w))
		if err != nil {
			return nil, err
		}
		allow = append(allow, a)
	}
	until, err := parseWhen(in.Until)
	if err != nil {
		return nil, err
	}
	if until.IsZero() {
		return nil, errors.New("a guest cannot stay for ever; say how long")
	}
	l, use, err := s.share(ctx, to, allow, until)
	return map[string]any{"link": l.String(), "until": use, "expires": until}, err
}

func cancelInvite(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ ID string }](body)
	if err != nil {
		return nil, err
	}
	return struct{}{}, s.revokeInvite(ctx, in.ID)
}

// routePreview is what existing rules would do with a new route, or with
// other devices leading to one.
type routePreview struct {
	ID      string      `json:"id"`
	Rules   []string    `json:"rules"`
	Changes []webChange `json:"changes"`
	// Notes say what else to know first, such as devices that run a knock
	// too old to read the change.
	Notes []string `json:"notes,omitempty"`
	// Through is the order the devices would be tried in.
	Through []string `json:"through,omitempty"`
}

func webRouteOf(l *trust.Log, r trust.Route) webRoute {
	names := routerNames(l, r)
	return webRoute{Name: r.Name, Prefix: formatPrefix(r.Prefix), Via: names[0], Exit: r.Exit(), Also: names[1:]}
}

// routeAdd answers with the access that existing rules would give, and adds the
// route only if there is none or the page has confirmed exactly that.
func routeAdd(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Name, Prefix, Via string
		// Also is the device to use when the first cannot be reached, if
		// any. More are added from the network's own row.
		Also      string
		Confirmed string
	}](body)
	if err != nil {
		return nil, err
	}
	p, err := parsePrefix(in.Prefix)
	if err != nil {
		return nil, err
	}
	devices := []string{in.Via}
	if in.Also != "" {
		devices = append(devices, in.Also)
	}
	r, err := through(s.log, trust.Route{Name: in.Name, Prefix: p}, devices)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(s.log.Routes(), func(x trust.Route) bool { return x.Name == in.Name }) {
		return nil, fmt.Errorf("there is already a network named %s", in.Name)
	}
	cs, err := s.routeGrants(r)
	if err != nil {
		return nil, err
	}
	now := routePreview{Rules: rulesNaming(s.log, in.Name), Changes: webChanges(cs), Notes: routerNotes(s.log, r, s.said)}
	now.ID = digest(r, now)
	if len(now.Rules)+len(now.Changes)+len(now.Notes) > 0 && now.ID != in.Confirmed {
		return map[string]any{"confirm": now}, nil
	}
	return struct{}{}, s.addRoute(ctx, r)
}

// routeThrough changes which devices lead to a network, and their order. It
// answers first with what that changes, and applies it only once the page
// has confirmed exactly that.
func routeThrough(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Name      string
		Devices   []string
		Confirmed string
	}](body)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(s.log.Routes(), func(x trust.Route) bool { return x.Name == in.Name })
	switch {
	case at < 0:
		return nil, fmt.Errorf("there is no network named %s", in.Name)
	case len(in.Devices) == 0:
		return nil, errors.New("choose at least one device")
	case s.log.Routes()[at].Exit():
		return nil, errors.New("an exit has one device. For a second way out, add a second exit")
	}
	r, err := through(s.log, s.log.Routes()[at], in.Devices)
	if err != nil {
		return nil, err
	}
	cs, err := s.routeGrants(r)
	if err != nil {
		return nil, err
	}
	now := routePreview{Rules: []string{}, Changes: webChanges(cs), Notes: routerNotes(s.log, r, s.said), Through: routerNames(s.log, r)}
	now.ID = digest(r, now)
	if now.ID != in.Confirmed {
		return map[string]any{"confirm": now}, nil
	}
	return struct{}{}, s.addRoute(ctx, r)
}

func dnsSet(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Domain, Servers string }](body)
	if err != nil {
		return nil, err
	}
	d, err := parseDNS(in.Domain, []string{in.Servers})
	if err != nil {
		return nil, err
	}
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignSetDNS(s.key, d) }); err != nil {
		return nil, err
	}
	return map[string]string{"advice": dnsAdvice(s.log, d)}, nil
}

func dnsRemove(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Domain string }](body)
	if err != nil {
		return nil, err
	}
	return struct{}{}, s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRemoveDNS(s.key, in.Domain) })
}

func routeRemove(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Name string }](body)
	if err != nil {
		return nil, err
	}
	before := s.viewOf(s.log)
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRemoveRoute(s.key, in.Name) }); err != nil {
		return nil, err
	}
	return webChanges(policy.Diff(before, s.viewOf(s.log))), nil
}

func webChanges(cs []policy.Change) []webChange {
	out := []webChange{}
	text := func(s policy.Set) string {
		if s.Empty() {
			return ""
		}
		return s.String()
	}
	for _, c := range cs {
		out = append(out, webChange{c.From.Name, c.To.Name(), text(c.Gained), text(c.Lost), c.Now.String()})
	}
	return out
}

// digest names everything in vs, so that the page can confirm exactly what it
// showed without sending it all back.
func digest(vs ...any) string {
	b, err := json.Marshal(vs)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// policyPreview is what an admin sees before applying a policy. The ID also
// covers the text and the state of the network it was compared with.
type policyPreview struct {
	ID      string      `json:"id"`
	Notes   []string    `json:"notes"`
	Changes []webChange `json:"changes"`
	Checks  []webCheck  `json:"checks"`
	// Unfit names the devices that would not meet a requirement of these
	// rules, by what each last said it runs, and so could open nothing.
	Unfit []webUnfit `json:"unfit"`
}

type webUnfit struct {
	Name  string   `json:"name"`
	Unmet []string `json:"unmet"`
}

// webKit says where this computer's recovery kit stands. The kit itself is a
// file: its key never goes to the page.
type webKit struct {
	Admin string `json:"admin,omitempty"` // the admin whose key the last kit made here holds
	File  string `json:"file,omitempty"`  // set while that file is still on this computer
	// Locked says that this computer's own admin key needs a passphrase.
	Locked bool `json:"locked"`
}

func makeKit(ctx context.Context, s *session, body []byte) (any, error) {
	if _, err := read[struct{}](body); err != nil {
		return nil, err
	}
	path, err := s.makeKit(ctx)
	var wait *waiting
	if err != nil && !errors.As(err, &wait) {
		return nil, err
	}
	return struct {
		File    string `json:"file"`
		Waiting bool   `json:"waiting"`
	}{path, wait != nil}, nil
}

// webCheck is one check in the rules and whether it holds.
type webCheck struct {
	Text string `json:"text"`
	OK   bool   `json:"ok"`
	Why  string `json:"why,omitempty"`
}

func webChecks(rs []policy.Result) []webCheck {
	out := []webCheck{}
	for _, r := range rs {
		out = append(out, webCheck{r.Text, r.OK, r.Why})
	}
	return out
}

// tooOld warns before a change that older programs could not read: the
// devices that said they run one, and, the first time, the servers, which do
// not say what they run.
func tooOld(p, now *trust.Policy, devices []trust.Device, said map[trust.Key]trust.Report) (notes []string) {
	if len(p.Off) == 0 {
		return nil
	}
	if now == nil || len(now.Off) == 0 {
		notes = append(notes, fmt.Sprintf("A rule that is turned off needs knock %s or newer on every server and device. Update the servers first: an older one refuses this change.", policy.OffSince))
	}
	if old := policy.TooOld(p, devices, said); len(old) > 0 {
		runs := "run"
		if len(old) == 1 {
			runs = "runs"
		}
		notes = append(notes, fmt.Sprintf("%s %s an older knock. Until it is updated it will not take this change or any after it, and keeps the rules it has now. To be safe, delete the rule instead of turning it off.", strings.Join(old, ", "), runs))
	}
	return
}

func preview(s *session, text string) (policyPreview, trust.Policy, error) {
	p, notes, err := policy.Parse(text, s.log.Devices(), s.log.Routes())
	if err != nil {
		return policyPreview{}, p, err
	}
	before := s.viewOf(s.log)
	after := before
	after.Policy = &p
	v := policyPreview{Notes: append([]string{}, notes...), Changes: webChanges(policy.Diff(before, after)), Checks: webChecks(policy.Checks(withInvites(after, s.log))), Unfit: []webUnfit{}}
	v.Notes = append(v.Notes, tooOld(&p, before.Policy, after.Devices, s.said)...)
	for _, d := range after.Devices {
		if u := policy.Unmet(&p, d, s.said[d.Identity]); len(u) > 0 {
			v.Unfit = append(v.Unfit, webUnfit{d.Name, u})
		}
	}
	v.ID = digest(text, s.log.Head(), v)
	return v, p, nil
}

func checkPolicy(_ context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Text string }](body)
	if err != nil {
		return nil, err
	}
	v, _, err := preview(s, in.Text)
	return v, err
}

func applyPolicy(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Text, ID string }](body)
	if err != nil {
		return nil, err
	}
	changed := errors.New("the network changed since you previewed this; preview it again")
	head := s.log.Head()
	now, p, err := preview(s, in.Text)
	if err != nil {
		return nil, err
	}
	if now.ID != in.ID {
		return nil, changed
	}
	for _, c := range now.Checks {
		if !c.OK {
			return nil, fmt.Errorf("a check does not hold: %s (%s). Change the rules or the check", c.Why, c.Text)
		}
	}
	return struct{}{}, s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
		if l.Head() != head {
			return trust.Signed{}, changed
		}
		return l.SignPolicy(s.key, p)
	})
}
