package main

import (
	"cmp"
	"context"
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
	port := fset.Int("port", 0, "local port (default: any free one)")
	noOpen := fset.Bool("no-open", false, "print the address instead of opening a browser")
	return func([]string) error {
		if s, err := open(ctx); err != nil {
			return err
		} else {
			s.client.Close()
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
		if err != nil {
			return err
		}
		d := &dash{host: ln.Addr().String(), token: rand.Text()}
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

	mu       sync.Mutex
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
		"state": d.state, "access": deviceAccess, "explain": explainAccess,
		"approve": approveCode, "approve-person": d.approvePerson, "revoke": revokeDevice, "groups": changeGroups,
		"invite": newInvite, "revoke-invite": cancelInvite,
		"route-add": routeAdd, "route-remove": routeRemove,
		"policy-check": checkPolicy, "policy-apply": applyPolicy,
	} {
		mux.HandleFunc("POST /api/"+path, func(w http.ResponseWriter, r *http.Request) { d.serve(w, r, a) })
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

func (d *dash) serve(w http.ResponseWriter, r *http.Request, a action) {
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
	if err == nil {
		defer s.client.Close()
		var out any
		if out, err = a(r.Context(), s, body); err == nil {
			reply(http.StatusOK, out)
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
		// Seen is when a device that is not online last signed an announcement.
		// The server can hide one but not invent one.
		Seen   time.Time `json:"seen,omitzero"`
		Online bool      `json:"online"`
		Behind bool      `json:"behind"` // has not received the latest change
		Ahead  bool      `json:"ahead"`  // has a change that this computer was not given
		Forked bool      `json:"forked"` // was given a different history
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
	}
	webInvite struct {
		ID      string    `json:"id"`
		Used    int       `json:"used"`
		Uses    int       `json:"uses"`
		Expires time.Time `json:"expires"`
		Groups  []string  `json:"groups"`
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

// onlineFor is a little over the time between two announcements.
const onlineFor = 150 * time.Second

// gridMax is the most devices for which all access is listed at once.
const gridMax = 30

func (d *dash) state(ctx context.Context, s *session, _ []byte) (any, error) {
	out := struct {
		Network  string       `json:"network"`
		Range    string       `json:"range"`
		Servers  []webServer  `json:"servers"`
		JoinLink string       `json:"join_link"`
		Devices  []webDevice  `json:"devices"`
		Routes   []webRoute   `json:"routes"`
		Invites  []webInvite  `json:"invites"`
		Waiting  []webWaiting `json:"waiting"`
		SignIn   string       `json:"sign_in,omitempty"`
		Policy   string       `json:"policy"`
		Rules    int          `json:"rules"`
		Access   []webAccess  `json:"access"` // null if there are too many devices
	}{
		Network: s.log.Name(), Range: s.log.Prefix().String(), JoinLink: s.link(link.Join, trust.Key{}).String(),
		Devices: []webDevice{}, Routes: []webRoute{}, Invites: []webInvite{}, Waiting: []webWaiting{}, Policy: policy.Example,
	}
	if c, _ := s.log.SignIn(); c.Issuer != "" {
		out.SignIn = c.Issuer
	}
	if list, err := s.serverStates(ctx); err != nil {
		return nil, err
	} else if len(list) == 0 {
		out.Servers = []webServer{{Addr: s.Server, State: "active", Working: true}}
	} else {
		for _, x := range list {
			out.Servers = append(out.Servers, webServer{x.Addr, serverState(x), x.Online})
		}
	}
	seen := map[trust.Key]trust.Announcement{}
	signed, err := s.client.Announcements(ctx)
	if err != nil {
		return nil, err
	}
	for _, x := range signed {
		if a, err := trust.OpenAnnouncement(x, s.Network); err == nil {
			seen[a.Identity] = a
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
		w := webDevice{ID: x.Identity.String(), Name: x.Name, IP: x.IP.String(), Owner: x.Owner, Groups: x.Groups, Added: x.Added}
		if a, ok := seen[x.Identity]; ok {
			if at := time.UnixMilli(a.Time); time.Since(at) < onlineFor {
				w.Online = true
			} else {
				w.Seen = at
			}
			w.Ahead = ahead(x)
			w.Behind = a.Entries < uint64(s.log.Len())
			w.Forked = s.log.Conflicts(a.Entries, a.Head)
		}
		out.Devices = append(out.Devices, w)
	}
	for _, r := range s.log.Routes() {
		via, _ := s.log.Device(r.Via)
		out.Routes = append(out.Routes, webRoute{r.Name, formatPrefix(r.Prefix), via.Name})
	}
	for _, i := range s.log.Invites() {
		if i.Live(time.Now()) {
			out.Invites = append(out.Invites, webInvite{inviteID(i.Key), i.Used, i.Uses, time.Unix(i.Expires, 0), i.Groups})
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
	if p := s.log.Policy(); p != nil && len(p.Rules) > 0 {
		out.Rules, out.Policy = len(p.Rules), policy.Format(p, s.log.Devices(), s.log.Routes())
	}
	if len(out.Devices) <= gridMax {
		out.Access = []webAccess{}
		for _, from := range s.log.Devices() {
			out.Access = append(out.Access, accessFrom(s.log, from)...)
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

func accessFrom(l *trust.Log, from trust.Device) (out []webAccess) {
	for _, to := range policy.Targets(l.Devices(), l.Routes()) {
		if from.Identity == to.Identity || from.Identity == to.Route.Via {
			continue
		}
		if a := policy.To(l.Policy(), from, to); !a.Empty() {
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
	out := append([]webAccess{}, accessFrom(s.log, d)...)
	for _, from := range s.log.Devices() {
		if a := policy.Between(s.log.Policy(), from, d); from.Identity != d.Identity && !a.Empty() {
			out = append(out, webAccess{from.Name, d.Name, a.String()})
		}
	}
	return out, nil
}

func explainAccess(_ context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ From, To string }](body)
	if err != nil {
		return nil, err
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
	_, why := policy.Explain(s.log.Policy(), from, to, nil)
	for _, r := range why {
		rules = append(rules, rule{r.Number, policy.FormatRule(r.Rule, s.log.Devices())})
	}
	return map[string]any{"allow": policy.To(s.log.Policy(), from, to).String(), "rules": rules}, nil
}

func approveCode(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Code   string
		Groups []string
	}](body)
	if err != nil {
		return nil, err
	}
	d, note, err := s.approve(ctx, in.Code, in.Groups)
	return map[string]string{"name": d.Name, "ip": d.IP.String(), "note": note}, err
}

// approvePerson admits a device without its code. The provider's statement ties
// the email address to this device's key, so the server cannot have swapped it.
func (d *dash) approvePerson(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		ID     string // the request that was shown, not only its device
		Email  string
		Groups []string
	}](body)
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
		x, err := s.admit(ctx, r.Entry, email, in.Groups)
		return map[string]string{"name": x.Name, "ip": x.IP.String()}, err
	}
	return nil, errors.New("this device is no longer waiting, or asks for something else now; look again")
}

func revokeDevice(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ ID trust.Key }](body)
	if err != nil {
		return nil, err
	}
	before := policy.ViewOf(s.log)
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(s.key, in.ID) }); err != nil {
		return nil, err
	}
	return webChanges(policy.Diff(before, policy.ViewOf(s.log))), nil
}

func changeGroups(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		ID     trust.Key
		Groups []string
	}](body)
	if err != nil {
		return nil, err
	}
	before := policy.ViewOf(s.log)
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignSetGroups(s.key, in.ID, in.Groups) }); err != nil {
		return nil, err
	}
	return webChanges(policy.Diff(before, policy.ViewOf(s.log))), nil
}

func newInvite(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Uses, Hours int
		Groups      []string
	}](body)
	if err != nil {
		return nil, err
	}
	if in.Hours < 1 || in.Hours > 24*365 {
		return nil, errors.New("an invite can last from 1 hour to 1 year")
	}
	l, until, err := s.invite(ctx, in.Uses, time.Duration(in.Hours)*time.Hour, in.Groups)
	return map[string]any{"link": l.String(), "until": until}, err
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

func routeRemove(ctx context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct{ Name string }](body)
	if err != nil {
		return nil, err
	}
	before := policy.ViewOf(s.log)
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRemoveRoute(s.key, in.Name) }); err != nil {
		return nil, err
	}
	return webChanges(policy.Diff(before, policy.ViewOf(s.log))), nil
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
}

func preview(s *session, text string) (policyPreview, trust.Policy, error) {
	p, notes, err := policy.Parse(text, s.log.Devices(), s.log.Routes())
	if err != nil {
		return policyPreview{}, p, err
	}
	before := policy.ViewOf(s.log)
	after := before
	after.Policy = &p
	v := policyPreview{Notes: append([]string{}, notes...), Changes: webChanges(policy.Diff(before, after))}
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
	return struct{}{}, s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
		if l.Head() != head {
			return trust.Signed{}, changed
		}
		return l.SignPolicy(s.key, p)
	})
}
