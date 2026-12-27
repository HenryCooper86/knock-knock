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
	"slices"
	"strings"
	"sync"
	"time"

	"knock-knock/internal/api"
	"knock-knock/internal/link"
	"knock-knock/internal/oidc"
	"knock-knock/internal/policy"
	"knock-knock/internal/trust"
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
	return errors.As(err, new(noNetwork)) || errors.Is(err, errUnfinished)
}

func dashboardAt(ctx context.Context, fset *flag.FlagSet, start string) func([]string) error {
	port := fset.Int("port", 0, "local port (default: any free one)")
	noOpen := fset.Bool("no-open", false, "print the address instead of opening a browser")
	return func([]string) error {
		if s, err := open(ctx); notYet(err) {
			fmt.Print("No network was created on this computer yet. The page opens on the canvas, where you can\ndraw one first and then build it step by step.\n\n")
		} else if err != nil {
			return err
		} else {
			s.client.Close()
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
		if err != nil {
			return err
		}
		d := &dash{host: ln.Addr().String(), token: rand.Text(), start: start}
		srv := &http.Server{Handler: d.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
		stop := context.AfterFunc(ctx, func() { srv.Close() })
		defer stop()
		url := fmt.Sprintf("http://%s/#%s", d.host, d.token)
		fmt.Printf("Dashboard: %s\nOpen this address yourself if no page appears. Anyone who has it can manage the network while this runs.\nPress Ctrl+C to stop.\n", url)
		if !*noOpen {
			dir, err := adminDir()
			if err != nil {
				return err
			}
			remove, err := showPage(string(dir), url, -1)
			if err != nil {
				return err
			}
			defer remove()
		}
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

type dash struct {
	host  string // the only address requests may be for
	token string
	start string // the section a new page opens on

	mu       sync.Mutex     // also held to read or write the plan
	verifier *oidc.Verifier // keeps the provider's keys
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
		"state": d.state, "access": deviceAccess, "explain": explainAccess, "activity": activity,
		"approve": approveCode, "approve-person": d.approvePerson, "revoke": revokeDevice, "groups": changeGroups, "expiry": changeExpiry,
		"invite": newInvite, "revoke-invite": cancelInvite, "share": shareDevice,
		"route-add": routeAdd, "route-remove": routeRemove, "dns-set": dnsSet, "dns-remove": dnsRemove,
		"policy-check": checkPolicy, "policy-apply": applyPolicy,
		"admin-set": setAdmin, "admin-remove": removeAdmin, "two-person": setTwoPerson, "kit-make": makeKit,
		"proposal-check": checkProposal, "proposal-sign": signProposal, "proposal-reject": rejectProposal,
		"groups-check": checkGroupChange, "plan": d.planGet, "plan-save": d.planSave, "plan-try": planTry,
	} {
		// What the canvas needs works before there is a network.
		planning := slices.Contains([]string{"state", "plan", "plan-save", "plan-try"}, path)
		mux.HandleFunc("POST /api/"+path, func(w http.ResponseWriter, r *http.Request) { d.serve(w, r, a, planning) })
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Checking Host stops other websites from reaching the dashboard by
		// pointing their own name at this computer.
		if r.Host != d.host {
			http.Error(w, "wrong address", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// serve runs a for the page. With planning, a also runs while no network was
// made on this computer, and then gets no session.
func (d *dash) serve(w http.ResponseWriter, r *http.Request, a action, planning bool) {
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	// A header, unlike a cookie, is never sent by other sites or to other
	// programs on this computer.
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(got), []byte(d.token)) != 1 {
		reply(http.StatusUnauthorized, map[string]string{"error": "This page is out of date. Open the address shown where 'knock dashboard' is running."})
		return
	}
	var body json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&body); err != nil {
		reply(http.StatusBadRequest, map[string]string{"error": "malformed request"})
		return
	}
	s, err := open(r.Context())
	if planning && notYet(err) {
		s, err = nil, nil
	}
	if err == nil {
		if s != nil {
			defer s.client.Close()
		}
		var out any
		if out, err = a(r.Context(), s, body); err == nil {
			reply(http.StatusOK, out)
			return
		}
		// Not a failure, but not what was asked for either: the page must not
		// say that the change was made.
		if w := new(waiting); errors.As(err, &w) {
			reply(http.StatusAccepted, map[string]string{"proposed": "This needs a second admin, so it is proposed and nothing has changed yet. Another admin can approve it under Admins."})
			return
		}
	}
	reply(http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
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
		ID      string `json:"id"` // of this exact request
		Name    string `json:"name"`
		Email   string `json:"email,omitempty"`   // proven by the provider
		Problem string `json:"problem,omitempty"` // why a sign-in does not count
	}
	webRoute struct {
		Name   string `json:"name"`
		Prefix string `json:"prefix"`
		Via    string `json:"via"`
		Exit   bool   `json:"exit"` // internet traffic can leave through the device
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
		return nil, errors.New("that is not an admin key; the new admin gets one from 'knock admin new'")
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
	v := proposalPreview{Text: s.log.Describe(p), By: by.Name, Changes: webChanges(cs)}
	if p.Policy != nil {
		v.Rules = policy.Format(p.Policy, s.log.Devices(), s.log.Routes())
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
	Policy    string            `json:"policy"`
	Rules     int               `json:"rules"`
	Checks    []webCheck        `json:"checks"`
	Kit       webKit            `json:"kit"`
	Templates []policy.Template `json:"templates"`
	Access    []webAccess       `json:"access"` // null if there are too many devices
}

// planning is the state of a network that exists only as a drawing.
func (d *dash) planning() (any, error) {
	out := webState{Planning: true, Start: "canvas", Me: webAdmin{Name: "you", Role: "owner", Groups: []string{}}, Admins: []webAdmin{}, TwoPerson: []string{}, Kinds: trust.Kinds, Proposals: []webProposal{},
		Servers: []webServer{}, Devices: []webDevice{}, Routes: []webRoute{}, DNS: []webDNS{}, Invites: []webInvite{}, Waiting: []webWaiting{}, Policy: policy.Example, Checks: []webCheck{}, Templates: policy.Templates, Access: []webAccess{}}
	dir, err := adminDir()
	if err != nil {
		return nil, err
	}
	// A key without a network: 'knock create' was interrupted.
	if dir.Load(adminFile, new(adminState)) == nil {
		out.Problem = errUnfinished.Error()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p, err := loadPlan(dir)
	out.Network = p.Name
	return out, err
}

func (d *dash) state(ctx context.Context, s *session, _ []byte) (any, error) {
	if s == nil {
		return d.planning()
	}
	out := webState{
		Start: d.start, Network: s.log.Name(), ID: s.Network.String(), Admin: trust.PublicKey(s.key).String(), Range: s.log.Prefix().String(), JoinLink: s.link(link.Join, trust.Key{}).String(),
		Devices: []webDevice{}, Routes: []webRoute{}, DNS: []webDNS{}, Invites: []webInvite{}, Waiting: []webWaiting{}, Policy: policy.Example,
	}
	if c, _ := s.log.SignIn(); c.Issuer != "" {
		out.SignIn = c.Issuer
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
	if list, err := s.serverStates(ctx); err != nil {
		return nil, err
	} else if len(list) == 0 {
		out.Servers = []webServer{{Addr: s.Server, State: "active", Working: true}}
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
			out.Servers = append(out.Servers, webServer{x.Addr, serverState(x), x.Online})
		}
	}
	seen, err := s.hear(ctx)
	if err != nil {
		return nil, err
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
		w.Unmet = policy.Unmet(s.log.Policy(), x, seen[x.Identity].Report)
		out.Devices = append(out.Devices, w)
	}
	for _, r := range s.log.Routes() {
		via, _ := s.log.Device(r.Via)
		out.Routes = append(out.Routes, webRoute{r.Name, formatPrefix(r.Prefix), via.Name, r.Exit()})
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
	reqs, err := s.client.Pending(ctx)
	if err != nil {
		return nil, err
	}
	soon, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	var checks []func() (string, string)
	for _, r := range reqs {
		j, err := trust.OpenJoin(r.Entry, s.Network)
		if err != nil {
			continue
		}
		out.Waiting = append(out.Waiting, webWaiting{ID: trust.JoinNonce(r.Entry), Name: j.Name})
		checks = append(checks, d.whoSoon(soon, s.log, r))
	}
	for i, answer := range checks {
		out.Waiting[i].Email, out.Waiting[i].Problem = answer()
	}
	slices.SortFunc(out.Waiting, func(a, b webWaiting) int { return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID)) })
	if p := s.log.Policy(); p != nil && len(p.Rules)+len(p.Checks)+len(p.Needs) > 0 {
		out.Rules, out.Policy = len(p.Rules), policy.Format(p, s.log.Devices(), s.log.Routes())
	}
	out.Checks, out.Templates = webChecks(policy.Checks(withInvites(policy.ViewOf(s.log), s.log))), policy.Templates
	out.Kit.File, out.Kit.Locked = kitHere(s.dir), s.Sealed != nil
	if a, ok := s.log.Admin(s.Recovery); ok {
		out.Kit.Admin = a.Name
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
func (d *dash) whoSoon(ctx context.Context, l *trust.Log, r api.JoinBody) func() (email, problem string) {
	type answer struct{ email, problem string }
	got := make(chan answer, 1)
	v := d.provider(l)
	go func() {
		email, err := who(context.WithoutCancel(ctx), v, l, r)
		if err != nil {
			got <- answer{problem: err.Error()}
			return
		}
		got <- answer{email: email}
	}()
	return func() (string, string) {
		select {
		case a := <-got:
			return a.email, a.problem
		case <-ctx.Done():
		}
		select { // an answer may have come while waiting for another device
		case a := <-got:
			return a.email, a.problem
		default:
			return "", "the sign-in provider has not answered yet"
		}
	}
}

func accessFrom(v policy.View, from trust.Device) (out []webAccess) {
	for _, to := range policy.Targets(v.Devices, v.Routes) {
		if from.Identity == to.Identity || from.Identity == to.Route.Via {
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
	unmet := policy.Unmet(s.log.Policy(), from, s.said[from.Identity])
	if unmet == nil {
		unmet = []string{}
	}
	return map[string]any{"allow": s.viewOf(s.log).Open(from, to).String(), "allowed": allowed && len(unmet) == 0, "rules": rules, "unmet": unmet}, nil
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
		email, err := who(ctx, d.provider(s.log), s.log, r)
		if err != nil {
			return nil, err
		}
		if email == "" || email != in.Email {
			return nil, errors.New("this device's owner has changed; look again")
		}
		x, err := s.admit(ctx, r.Entry, email, in.Groups, end)
		return map[string]string{"name": x.Name, "ip": x.IP.String()}, err
	}
	return nil, errors.New("this device is no longer waiting, or asks for something else now; look again")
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

// routePreview is what existing rules would do with a new route.
type routePreview struct {
	ID      string      `json:"id"`
	Rules   []string    `json:"rules"`
	Changes []webChange `json:"changes"`
}

// routeAdd answers with the access that existing rules would give, and adds the
// route only if there is none or the page has confirmed exactly that.
func routeAdd(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Name, Prefix, Via string
		Confirmed         string
	}](body)
	if err != nil {
		return nil, err
	}
	p, err := parsePrefix(in.Prefix)
	if err != nil {
		return nil, err
	}
	d, err := findDevice(s.log, in.Via)
	if err != nil {
		return nil, err
	}
	r := trust.Route{Name: in.Name, Prefix: p, Via: d.Identity}
	cs, err := s.routeGrants(r)
	if err != nil {
		return nil, err
	}
	now := routePreview{Rules: rulesNaming(s.log, in.Name), Changes: webChanges(cs)}
	now.ID = digest(r, now)
	if len(now.Rules)+len(now.Changes) > 0 && now.ID != in.Confirmed {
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

func preview(s *session, text string) (policyPreview, trust.Policy, error) {
	p, notes, err := policy.Parse(text, s.log.Devices(), s.log.Routes())
	if err != nil {
		return policyPreview{}, p, err
	}
	before := s.viewOf(s.log)
	after := before
	after.Policy = &p
	v := policyPreview{Notes: append([]string{}, notes...), Changes: webChanges(policy.Diff(before, after)), Checks: webChecks(policy.Checks(withInvites(after, s.log))), Unfit: []webUnfit{}}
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
