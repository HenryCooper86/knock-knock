package policy

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

var devs = []trust.Device{
	{Name: "laptop", Identity: trust.Key{1}, Groups: []string{"admins"}},
	{Name: "nas", Identity: trust.Key{2}, Groups: []string{"servers", "storage"}},
	{Name: "web", Identity: trust.Key{3}, Groups: []string{"servers"}},
	{Name: "phone", Identity: trust.Key{4}},
}

var routes = []trust.Route{
	{Name: "office", Prefix: netip.MustParsePrefix("10.0.0.0/24"), Via: trust.Key{99}},
	{Name: "printer", Prefix: netip.MustParsePrefix("10.0.0.5/32"), Via: trust.Key{99}},
}

func view(p *trust.Policy) View { return View{Policy: p, Devices: devs, Routes: routes} }

func parse(t *testing.T, s string) *trust.Policy {
	t.Helper()
	p, _, err := Parse(s, devs, routes)
	if err != nil {
		t.Fatal(err)
	}
	return &p
}

func TestBetween(t *testing.T) {
	p := parse(t, `
# comment
allow @admins -> @servers: tcp/22, icmp  # administration
allow * -> web: tcp/443, tcp/80
allow phone, laptop -> nas: tcp/8000-8010
`)
	for _, c := range []struct {
		from, to int
		want     string
	}{
		{0, 1, "tcp/22, tcp/8000-8010, icmp"}, {0, 2, "tcp/22, tcp/80, tcp/443, icmp"},
		{3, 1, "tcp/8000-8010"}, {1, 0, "nothing"}, {1, 2, "tcp/80, tcp/443"}, {2, 1, "nothing"},
	} {
		if got := Between(p, devs[c.from], devs[c.to]).String(); got != c.want {
			t.Errorf("%s -> %s: %s, want %s", devs[c.from].Name, devs[c.to].Name, got, c.want)
		}
	}
	if !Between(nil, devs[0], devs[1]).Empty() || !Between(parse(t, ""), devs[0], devs[1]).Empty() {
		t.Error("no policy must deny")
	}
	// A new device that takes a removed device's name gets none of its access.
	impostor := trust.Device{Name: "phone", Identity: trust.Key{9}}
	if !Between(p, impostor, devs[1]).Empty() {
		t.Error("access follows the name")
	}
}

func TestParseErrors(t *testing.T) {
	for in, want := range map[string]string{
		"allow office -> *: any":       "can only be a destination",
		"deny * -> *: any":             "line 1: expected",
		"\nallow * -> tablet: any":     `line 2: there is no device or route named "tablet"`,
		"allow * -> *: tcp/99999":      "tcp/99999",
		"allow -> *: any":              "name is missing",
		"allow  -> *: any":             "name is missing",
		"allow @Bad -> *: any":         "not a valid group",
		"allow laptop, -> *: any":      "name is missing",
		"allow servers -> laptop: any": "write @servers for a group",
	} {
		if _, _, err := Parse(in, devs, routes); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
	for _, note := range []string{"a\tb", strings.Repeat("x", 201)} {
		if _, _, err := Parse("allow * -> *: any # "+note, devs, routes); err == nil {
			t.Errorf("accepted note %q", note)
		}
	}
	if _, w, err := Parse("allow @nobody -> *: any", devs, routes); err != nil || len(w) != 1 {
		t.Errorf("%v %v", w, err)
	}
	if p, _, err := Parse(Example, devs, routes); err != nil || len(p.Rules) != 0 {
		t.Errorf("example: %v %v", p, err)
	}
}

func TestFormatRoundTrip(t *testing.T) {
	text := "allow @admins, phone -> *: tcp/22, udp, icmp   # note here\nallow laptop -> nas: any\n"
	if got := Format(parse(t, text), devs, routes); got != text {
		t.Fatalf("got %q", got)
	}
	// Once phone is gone the file must still be usable.
	p := parse(t, "allow phone -> *: any\nallow phone, laptop -> nas: icmp\n")
	if got := Format(p, devs[:3], routes); got != "allow laptop -> nas: icmp\n" {
		t.Fatalf("got %q", got)
	}
}

func TestExplain(t *testing.T) {
	p := parse(t, "allow * -> web: tcp/443\nallow @admins -> @servers: tcp/22\nallow laptop -> web: tcp/1-100\nallow laptop -> web: tcp/101-200")
	ask := func(from, to int, s string) (bool, []Reason) {
		a, err := trust.ParseAccess(s)
		if err != nil {
			t.Fatal(err)
		}
		return Explain(p, devs[from], Target{Device: devs[to]}, &a)
	}
	if ok, why := ask(0, 2, "tcp/22"); !ok || len(why) != 2 || why[0].Number != 2 {
		t.Errorf("%v %v", ok, why)
	}
	if ok, why := ask(3, 2, "tcp/22"); ok || len(why) != 0 {
		t.Errorf("%v %v", ok, why)
	}
	if ok, why := ask(0, 2, "tcp/50-150"); !ok || len(why) != 2 {
		t.Error("two rules together cover the range", why)
	}
	if ok, _ := ask(0, 2, "any"); ok {
		t.Error("some ports are not everything")
	}
	if ok, why := ask(3, 2, "any"); ok || len(why) != 1 {
		t.Errorf("part of any: %v %v", ok, why)
	}
	if ok, why := Explain(p, devs[0], Target{Device: devs[2]}, nil); !ok || len(why) != 4 {
		t.Errorf("%v %v", ok, why)
	}
}

func TestDiff(t *testing.T) {
	before, after := parse(t, "allow laptop -> nas: tcp/20-30"), parse(t, "allow laptop -> nas: tcp/25\nallow phone -> web: any")
	var got []string
	for _, c := range Diff(view(before), view(after)) {
		got = append(got, c.String())
	}
	want := "laptop -> nas: -[tcp/20-24, tcp/26-30]|phone -> web: +[any]"
	if strings.Join(got, "|") != want {
		t.Fatalf("got %v", got)
	}
	if len(Diff(view(before), view(before))) != 0 || len(Diff(view(nil), view(nil))) != 0 {
		t.Fatal("no change expected")
	}
}

// Checks range arithmetic against a plain bitmap.
func TestSetsAgainstBitmap(t *testing.T) {
	for range 300 {
		var a, b Set
		var ma, mb [65536]bool
		fill := func(s *Set, m *[65536]bool) {
			for range rand.IntN(6) {
				lo := uint16(rand.IntN(65536))
				hi := uint16(min(65535, int(lo)+rand.IntN(3000)))
				if rand.IntN(5) == 0 {
					hi = 65535
				}
				s.add(trust.Access{Proto: trust.TCP, From: lo, To: hi})
				for p := int(lo); p <= int(hi); p++ {
					m[p] = true
				}
			}
		}
		fill(&a, &ma)
		fill(&b, &mb)
		d, u := a.minus(b), a.Union(b)
		for p := range 65536 {
			if a.TCP(uint16(p)) != ma[p] || d.TCP(uint16(p)) != (ma[p] && !mb[p]) || u.TCP(uint16(p)) != (ma[p] || mb[p]) {
				t.Fatalf("port %d: %v minus %v = %v", p, a, b, d)
			}
		}
	}
}

func TestRouteTargets(t *testing.T) {
	text := "allow * -> *: any\nallow phone -> printer, nas: tcp/631\n"
	p := parse(t, text)
	office, printer := RouteTarget(routes[0], routes), RouteTarget(routes[1], routes)
	if !To(p, devs[0], office).Empty() || !To(p, devs[0], printer).Empty() {
		t.Error("* includes routes")
	}
	if got := To(p, devs[3], printer).String(); got != "tcp/631" {
		t.Error(got)
	}
	if got := Format(p, devs, routes); got != text {
		t.Errorf("got %q", got)
	}
	if got := Format(p, devs, nil); got != "allow * -> *: any\nallow phone -> nas: tcp/631\n# applies again if a route gets this name: allow phone -> printer: tcp/631\n" {
		t.Errorf("without the route: %q", got)
	}
	// An exit contains every address, but a rule for it opens no network
	// behind a device, and a rule for one exit says nothing about another.
	exits := append(slices.Clone(routes), trust.Route{Name: "internet", Prefix: trust.Internet, Via: devs[0].Identity}, trust.Route{Name: "other-exit", Prefix: trust.Internet, Via: devs[1].Identity})
	out, _, err := Parse("allow phone -> internet: any", devs, exits)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range exits {
		got := To(&out, devs[3], RouteTarget(r, exits)).String()
		if want := map[bool]string{true: "any", false: "nothing"}[r.Name == "internet"]; got != want {
			t.Errorf("a rule for the exit gives %s to %s, want %s", got, r.Name, want)
		}
	}
	// Rules for a network also cover the addresses inside it, never the reverse.
	in := parse(t, "allow phone -> office: tcp/80\nallow phone -> printer: tcp/631")
	if a, b := To(in, devs[3], office).String(), To(in, devs[3], printer).String(); a != "tcp/80" || b != "tcp/80, tcp/631" {
		t.Errorf("office %s, printer %s", a, b)
	}
	if ok, why := Explain(in, devs[3], printer, &trust.Access{Proto: trust.TCP, From: 80, To: 80}); !ok || len(why) != 1 || why[0].Number != 1 {
		t.Errorf("explain: %v %v", ok, why)
	}
	v := view(p)
	v.Routes = []trust.Route{routes[0], {Name: "printer", Prefix: netip.MustParsePrefix("10.0.0.6/32"), Via: trust.Key{99}}}
	if d := Diff(v, view(p)); len(d) != 1 || d[0].String() != "phone -> printer: +[tcp/631]" {
		t.Errorf("a moved route is not shown as new: %v", d)
	}
	v.Routes = nil
	if d := Diff(v, view(p)); len(d) != 1 || d[0].String() != "phone -> printer: +[tcp/631]" {
		t.Errorf("%v", d)
	}
}

func TestRulesThatEnd(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return at }
	t.Cleanup(func() { now = time.Now })
	text := "allow laptop -> nas: tcp/5432 until 2027-01-10   # incident\nallow laptop -> nas: icmp until 2027-01-10T13:00:00Z\nallow laptop -> web: tcp/22\n"
	p := parse(t, text)
	if got := Format(p, devs, routes); got != text {
		t.Fatalf("got %q", got)
	}
	// The day named is the last one the rule works.
	if got := Between(p, devs[0], devs[1]).String(); got != "tcp/5432, icmp" {
		t.Fatalf("during: %s", got)
	}
	at = at.Add(time.Hour)
	if got := Between(p, devs[0], devs[1]).String(); got != "tcp/5432" {
		t.Fatalf("after the exact time: %s", got)
	}
	at = time.Date(2027, 1, 11, 0, 0, 0, 0, time.UTC)
	if ok, why := Explain(p, devs[0], Target{Device: devs[1]}, nil); ok || len(why) != 0 || !Between(p, devs[0], devs[1]).Empty() {
		t.Fatalf("an ended rule still allows: %v", why)
	}
	if Between(p, devs[0], devs[2]).Empty() {
		t.Fatal("a rule without an end stopped")
	}
	// What ended is shown as a comment, so applying the file again drops it.
	if got := Format(p, devs, routes); !strings.HasPrefix(got, "# ended") || strings.Count(got, "\nallow ") != 1 {
		t.Fatalf("got %q", got)
	}
	if _, warnings, err := Parse(text, devs, routes); err != nil || len(warnings) != 2 {
		t.Fatalf("%v %v", warnings, err)
	}
	if _, _, err := Parse("allow laptop -> nas: any until tomorrow", devs, routes); err == nil || !strings.Contains(err.Error(), "not a date") {
		t.Fatalf("got %v", err)
	}

	// An expired device opens nothing and nothing opens it, whatever the rules say.
	all := parse(t, "allow * -> *: any\nallow * -> office: any")
	old := devs[3]
	old.Expires = at.Add(-time.Second)
	if !Between(all, old, devs[0]).Empty() || !Between(all, devs[0], old).Empty() || Between(all, devs[0], devs[1]).Empty() {
		t.Fatal("expiry is not enforced")
	}
	gw := trust.Device{Name: "gw", Identity: trust.Key{99}, Expires: old.Expires}
	if ts := Targets(append(slices.Clone(devs), gw), routes); len(ts) != len(devs)+1 {
		t.Fatalf("routes through an expired device remain: %d targets", len(ts))
	}
}

func TestChecks(t *testing.T) {
	text := `allow @admins -> @servers: tcp/22, icmp
allow phone -> nas: tcp/8000-8010
check laptop -> nas: tcp/22   # administration must work
check not phone -> web
check not phone -> nas: tcp/22
check @admins -> @servers: icmp
check not @guests -> office
`
	p := parse(t, text)
	if got := Format(p, devs, routes); got != text {
		t.Errorf("round trip:\n%s\nwant:\n%s", got, text)
	}
	for _, r := range Checks(view(p)) {
		if !r.OK {
			t.Errorf("%s: %s", r.Text, r.Why)
		}
	}
	for text, want := range map[string]string{
		"allow phone -> web: tcp/443\ncheck not phone -> web":                    "phone can open tcp/443 on web",
		"allow phone -> nas: tcp\ncheck not phone -> nas: tcp/22":                "phone can open tcp/22 on nas",
		"allow @admins -> nas: tcp/22\ncheck @admins -> @servers: tcp/22":        "laptop cannot open tcp/22 on web",
		"allow laptop -> nas: tcp/20-21\ncheck laptop -> nas: tcp/20-22":         "laptop cannot open tcp/20-22 on nas",
		"allow * -> office: any\ncheck not phone -> printer":                     "phone can open any on printer",
		"allow @servers -> @servers: icmp\ncheck not @servers -> @servers: icmp": "nas can open icmp on web, and 1 more like it",
	} {
		rs := Checks(view(parse(t, text)))
		if len(rs) != 1 || rs[0].OK || rs[0].Why != want {
			t.Errorf("%q: %+v, want %q", text, rs, want)
		}
	}
	// A device is not checked against itself, and an expired one counts as absent.
	if rs := Checks(view(parse(t, "allow @servers -> @servers: any\ncheck @servers -> @servers: tcp/22"))); !rs[0].OK {
		t.Error(rs[0].Why)
	}
	old := slices.Clone(devs)
	old[0].Expires = time.Unix(1, 0)
	if rs := Checks(View{Policy: parse(t, "check laptop -> nas: tcp/22"), Devices: old, Routes: nil}); !rs[0].OK {
		t.Error("an expired device broke a check")
	}
	for _, bad := range []string{"check laptop -> nas", "check laptop, phone -> nas: tcp/22", "check office -> nas: tcp/22", "check not laptop nas", "check nobody -> nas: tcp/22"} {
		if _, _, err := Parse(bad, devs, routes); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	// Only checks that a change breaks stop it.
	before, after := view(parse(t, "check laptop -> nas: tcp/22")), view(parse(t, "check laptop -> nas: tcp/22\ncheck not phone -> nas\nallow phone -> nas: icmp"))
	if b := Broken(before, after); len(b) != 1 || b[0].Text != "check not phone -> nas" {
		t.Errorf("broken: %+v", b)
	}
	// A check that fails already still stops what breaks it further.
	text = "allow @admins -> web: tcp/22\ncheck not @servers -> web: tcp/22\n"
	one, two := slices.Clone(devs), slices.Clone(devs)
	one[1].Groups, two[1].Groups = []string{"servers", "admins"}, []string{"servers", "admins"}
	two[0].Groups = []string{"admins", "servers"}
	pol := parse(t, text)
	if b := Broken(View{Policy: pol, Devices: one, Routes: nil}, View{Policy: pol, Devices: one, Routes: nil}); len(b) != 0 {
		t.Errorf("what was broken already stops a change: %+v", b)
	}
	if b := Broken(View{Policy: pol, Devices: one, Routes: nil}, View{Policy: pol, Devices: two, Routes: nil}); len(b) != 1 || b[0].Why != "laptop can open tcp/22 on web" {
		t.Errorf("a new way to break a check: %+v", b)
	}
	// A device that leads to a network is not asked to open it.
	gw := append(slices.Clone(devs), trust.Device{Name: "gw", Identity: trust.Key{99}, Groups: []string{"admins"}})
	if rs := Checks(View{Policy: parse(t, "allow @admins -> office: tcp/443\ncheck @admins -> office: tcp/443"), Devices: gw, Routes: routes}); !rs[0].OK {
		t.Errorf("a router checked against its own network: %s", rs[0].Why)
	}
	// A mistyped group would make a check say nothing, so it is noted.
	if _, notes, _ := Parse("check not @gusts -> nas", devs, routes); len(notes) != 1 {
		t.Errorf("notes: %v", notes)
	}
}

func TestGuest(t *testing.T) {
	guest := trust.Device{Name: "visitor", Identity: trust.Key{7}, Expires: time.Now().Add(48 * time.Hour), Guest: &trust.Guest{To: devs[1].Identity, Allow: []trust.Access{{Proto: trust.TCP, From: 22, To: 22}}}}
	all := append(slices.Clone(devs), guest)
	p, _, err := Parse("allow * -> *: any\nallow * -> office: any", all, routes)
	if err != nil {
		t.Fatal(err)
	}
	// The widest rules give a guest nothing more and open nothing on it.
	if got := Between(&p, guest, devs[1]).String(); got != "tcp/22" {
		t.Errorf("guest -> nas: %s", got)
	}
	if got := Between(nil, guest, devs[1]).String(); got != "tcp/22" {
		t.Errorf("guest -> nas without rules: %s", got)
	}
	for _, to := range Targets(all, routes) {
		if to.Identity != devs[1].Identity || to.Route.Name != "" {
			if got := To(&p, guest, to); !got.Empty() {
				t.Errorf("guest -> %s: %s", to.Name(), got)
			}
		}
	}
	for _, d := range devs {
		if got := Between(&p, d, guest); !got.Empty() {
			t.Errorf("%s -> guest: %s", d.Name, got)
		}
	}
	if ok, why := Explain(&p, guest, Target{Device: devs[1]}, &trust.Access{Proto: trust.TCP, From: 22, To: 22}); !ok || len(why) != 0 {
		t.Errorf("explain: %v %v", ok, why)
	}
	gone := guest
	gone.Expires = time.Unix(1, 0)
	if !Between(&p, gone, devs[1]).Empty() {
		t.Error("an expired guest still gets in")
	}
	// A guest always ends. One that would not, or not within the time a
	// guest may stay, was let in by a clock that lied.
	for _, end := range []time.Time{{}, time.Now().Add(3 * 366 * 24 * time.Hour)} {
		gone.Expires = end
		if !Between(&p, gone, devs[1]).Empty() {
			t.Errorf("a guest until %v gets in", end)
		}
	}
	// "Nobody" in a check includes guests.
	c := parse(t, "check not * -> nas: tcp/22\ncheck not * -> web\ncheck not @admins -> web")
	rs := Checks(View{Policy: c, Devices: all, Routes: routes})
	if rs[0].OK || rs[0].Why != "visitor can open tcp/22 on nas" || !rs[1].OK || !rs[2].OK {
		t.Errorf("%+v", rs)
	}
}

// Every template is a policy that parses, whose checks hold, and which keeps
// them once devices are in its groups.
func TestTemplates(t *testing.T) {
	for _, tp := range Templates {
		var ds []trust.Device
		for i, g := range tp.Groups {
			ds = append(ds, trust.Device{Name: g + "-1", Identity: trust.Key{byte(i + 1)}, Groups: []string{g}}, trust.Device{Name: g + "-2", Identity: trust.Key{byte(i + 1), 1}, Groups: []string{g}})
		}
		p, notes, err := Parse(tp.Text, ds, nil)
		if err != nil || len(notes) != 0 || len(p.Rules) == 0 || len(p.Checks) == 0 {
			t.Errorf("%s: %v %v", tp.ID, err, notes)
			continue
		}
		for _, r := range Checks(View{Policy: &p, Devices: ds, Routes: nil}) {
			if !r.OK {
				t.Errorf("%s: %s: %s", tp.ID, r.Text, r.Why)
			}
		}
		if _, _, err := Parse(tp.Text, nil, nil); err != nil {
			t.Errorf("%s on an empty network: %v", tp.ID, err)
		}
	}
}

func TestRequirements(t *testing.T) {
	text := "allow laptop -> nas: tcp/22\nrequire @admins: knock 0.4+, system macos linux, macos 14+, linux 6.1+   # kept up to date\nrequire *: knock 0.2+\nrequire laptop: system macos\n"
	p, warnings, err := Parse(text, devs, routes)
	if err != nil || len(warnings) != 0 || len(p.Needs) != 3 {
		t.Fatalf("%v %v %+v", err, warnings, p.Needs)
	}
	if got := Format(&p, devs, routes); got != text {
		t.Fatalf("written back as:\n%s", got)
	}
	for _, bad := range []string{
		"require @admins", "require @admins:", "require @admins: knock 0.4", "require @admins: knock", "require @admins: knock new+",
		"require @admins: system", "require @admins: system beos", "require @admins: beos 5+", "require @admins: macos 14+, macos 15+",
		"require @admins: knock 1+, knock 2+", "require @admins, laptop: knock 1+", "require office: knock 1+", "require nobody: knock 1+",
		"require @admins: knock 1+,", "require @admins: disk encrypted",
	} {
		if _, _, err := Parse(bad, devs, routes); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	laptop, nas := devs[0], devs[1]
	if laptop.Name != "laptop" || nas.Name != "nas" {
		t.Fatal("the test devices changed")
	}
	old, fine := trust.Report{System: "macos", Release: "15.0", Knock: "0.1"}, trust.Report{System: "macos", Release: "15.0", Knock: "0.5"}
	if u := Unmet(&p, laptop, old); len(u) == 0 || Fit(&p, laptop, old) {
		t.Fatal("an old knock passes")
	}
	if u := Unmet(&p, laptop, fine); len(u) != 0 {
		t.Fatalf("unmet: %q", u)
	}
	if Fit(&p, laptop, trust.Report{}) {
		t.Fatal("a device that says nothing passes")
	}
	if Fit(nil, laptop, trust.Report{}) != true {
		t.Fatal("with no policy there is nothing to meet")
	}
	// A view of the rules alone ignores what devices run; one with reports does not.
	v := view(&p)
	to := Target{Device: nas}
	if v.Open(laptop, to).Empty() {
		t.Fatal("the rules alone refuse")
	}
	v.Reports = map[trust.Key]trust.Report{laptop.Identity: old}
	if !v.Open(laptop, to).Empty() {
		t.Fatal("an unfit device opens a door")
	}
	v.Reports[laptop.Identity] = fine
	if v.Open(laptop, to).Empty() {
		t.Fatal("a fit device is refused")
	}
	// Signing a requirement that a device does not meet shows as its loss.
	plain, _, err := Parse("allow laptop -> nas: tcp/22", devs, routes)
	if err != nil {
		t.Fatal(err)
	}
	before, after := view(&plain), view(&p)
	before.Reports = map[trust.Key]trust.Report{laptop.Identity: old}
	after.Reports = before.Reports
	cs := Diff(before, after)
	if len(cs) != 1 || cs[0].From.Name != "laptop" || cs[0].Lost.Empty() || !cs[0].Gained.Empty() {
		t.Fatalf("changes: %v", cs)
	}
	// Everyone includes a guest; a group never does.
	guest := trust.Device{Name: "visitor", Identity: trust.Key{9}, Guest: &trust.Guest{To: nas.Identity}}
	if Fit(&p, guest, old) || !Fit(&p, guest, fine) {
		t.Fatal("a requirement for everyone must cover a guest, and no other does")
	}
}

// A rule that is turned off stays in the text and opens nothing.
func TestRulesTurnedOff(t *testing.T) {
	text := "allow laptop -> web: tcp/443\noff allow laptop -> nas: tcp/22 # while the disk is replaced\noff allow @admins -> office: any until 2031-01-10\n"
	p := parse(t, text)
	if len(p.Rules) != 1 || len(p.Off) != 2 || p.Off[0].Note != "while the disk is replaced" || p.Off[1].Until == 0 {
		t.Fatalf("parsed %+v", p)
	}
	if got := Between(p, devs[0], devs[1]); !got.Empty() {
		t.Errorf("a rule that is off opens %s", got)
	}
	if got := Between(p, devs[0], devs[2]); !got.TCP(443) {
		t.Errorf("the rule beside it opens %s", got)
	}
	if ok, why := Explain(p, devs[0], Target{Device: devs[1]}, nil); ok || len(why) != 0 {
		t.Errorf("explained with a rule that is off: %v %v", ok, why)
	}
	out := Format(p, devs, routes)
	if again := parse(t, out); Format(again, devs, routes) != out || len(again.Off) != 2 || !strings.Contains(out, "off allow laptop -> nas: tcp/22") {
		t.Errorf("round trip:\n%s", out)
	}
	// Turning it on again is deleting one word.
	on := parse(t, strings.Replace(out, "off allow laptop -> nas", "allow laptop -> nas", 1))
	if got := Between(on, devs[0], devs[1]); !got.TCP(22) {
		t.Errorf("turned on, it opens %s", got)
	}
	changes := Diff(view(p), view(on))
	if len(changes) != 1 || !changes[0].Gained.TCP(22) || !changes[0].Lost.Empty() {
		t.Errorf("turning it on changes %+v", changes)
	}
	for _, bad := range []string{"off check not laptop -> nas", "off require *: knock 0.4+", "off laptop -> nas: tcp/22", "off allow nobody -> nas: tcp/22"} {
		if _, _, err := Parse(bad, devs, routes); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	// A rule that is off is checked like any other, and counts.
	big := trust.Policy{Rules: []trust.Rule{}, Off: []trust.Rule{{From: []trust.Subject{trust.Everyone}, To: []trust.Subject{trust.Everyone}}}}
	if big.Check() == nil {
		t.Error("a rule with no services was accepted because it is off")
	}
}

// A device from before rules could be turned off stops at such a policy, so
// the admin is told which ones would.
func TestTooOldForRulesTurnedOff(t *testing.T) {
	said := map[trust.Key]trust.Report{devs[0].Identity: {Knock: "0.1.0"}, devs[1].Identity: {Knock: OffSince}, devs[2].Identity: {Knock: "1.0"}}
	off := parse(t, "off allow laptop -> nas: tcp/22\n")
	if got := TooOld(off, devs, said); !slices.Equal(got, []string{"laptop"}) {
		t.Errorf("too old: %v", got)
	}
	if got := TooOld(parse(t, "allow laptop -> nas: tcp/22\n"), devs, said); got != nil {
		t.Errorf("nothing is off, and yet: %v", got)
	}
}
