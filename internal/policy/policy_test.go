package policy

import (
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"

	"knock-knock/internal/trust"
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

func view(p *trust.Policy) View { return View{p, devs, routes} }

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
