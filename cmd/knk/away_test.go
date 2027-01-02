package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// look is the first step of bringing the network back from the page.
func (n *testNet) look(p *spare) (v webIntent) {
	n.Helper()
	answer(n.T, p.claim.String())
	n.must("restore-check", m{}, &v)
	return v
}

func (n *testNet) state() (v webState) {
	n.Helper()
	n.must("state", m{}, &v)
	return v
}

func TestPageWithoutAServer(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop", "office")
	n.enroll("nas", "office")
	n.ok(dispatch(t.Context(), "policy", []string{"apply", writeText(t, "allow @office -> @office: any\nrequire @office: knock 99+\n"), "--yes"}))
	n.announce(n.enroll("phone"), n.admin().log.Head(), n.admin().log.Len())
	var why struct {
		Allowed, Unsure bool
		Unmet           []string
	}
	n.must("explain", m{"from": "laptop", "to": "nas"}, &why)
	if why.Allowed || why.Unsure || len(why.Unmet) != 1 {
		t.Fatalf("%+v", why)
	}
	before := n.state()
	if before.Away != nil || len(before.Devices) != 3 {
		t.Fatalf("%+v", before)
	}
	n.lose()
	v := n.state()
	if v.Away == nil || v.Away.Other || v.Away.Problem == "" || strings.Contains(v.Away.Problem, "knk ") || time.Since(v.Away.Since) > time.Minute {
		t.Fatalf("away: %+v", v.Away)
	}
	if v.Head != before.Head || len(v.Devices) != 3 || v.Policy != before.Policy || len(v.Servers) != 1 || v.Servers[0].Working {
		t.Fatalf("%+v", v)
	}
	for _, d := range v.Devices {
		if d.Online || len(d.Unmet) > 0 || d.Behind || d.Ahead {
			t.Errorf("nobody can know that: %+v", d)
		}
	}
	// What was signed says who may open what, and nobody knows what devices run.
	var access []webAccess
	n.must("access", m{"device": "laptop"}, &access)
	if len(access) == 0 || len(v.Access) == 0 {
		t.Error("the rules are in the history:", access, v.Access)
	}
	n.must("explain", m{"from": "laptop", "to": "nas"}, &why)
	if !why.Allowed || len(why.Unmet) > 0 || !why.Unsure {
		t.Errorf("%+v", why)
	}
	n.must("explain", m{"from": "phone", "to": "nas"}, &why)
	if why.Allowed || why.Unsure {
		t.Errorf("nothing is asked of it: %+v", why)
	}
	var events []webEvent
	n.must("activity", m{}, &events)
	if len(events) != v.Entries {
		t.Error(len(events), "events of", v.Entries)
	}
	n.must("rewind", m{"seq": 1}, nil)
	// The canvas is a file here, and it is read when the page opens.
	var saved plan
	n.must("plan", m{}, &saved)
	n.must("plan-save", m{"rev": saved.Rev}, nil)
	n.must("plan-try", m{"rules": "allow laptop -> nas: any\n", "things": []m{}}, nil)

	// Nothing can be changed, and it says so in the page's words.
	said := n.call("invite", m{"uses": 1, "hours": 1}, nil)
	if !strings.Contains(said, "See Servers") || strings.Contains(said, "knk ") {
		t.Error(said)
	}
	// It counts from the first time, until a server answers.
	time.Sleep(10 * time.Millisecond)
	if again := n.state(); again.Away == nil || !again.Away.Since.Equal(v.Away.Since) {
		t.Error("since:", v.Away, again.Away)
	}
	n.honest()
	if v := n.state(); v.Away != nil || len(v.Devices) != 3 {
		t.Errorf("%+v", v.Away)
	}
	n.lose()
	if again := n.state(); again.Away == nil || again.Away.Since.Equal(v.Away.Since) {
		t.Error("it did not notice that the server was there meanwhile")
	}
}

func writeText(t *testing.T, text string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "rules")
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// Servers that answer and are too few to go on are not lost.
func TestPageWithTooFewServers(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	waits := func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"error":"no server is active"}`))
		return true
	}
	// One alone is only starting.
	n.lie.Store(&waits)
	one := n.link.Servers[0].Addr
	if st := n.state(); st.Away == nil || !slices.Equal(st.Away.Waiting, []string{one}) || st.Servers[0].State != "not ready" {
		t.Fatalf("%+v %+v", st.Away, st.Servers)
	}
	if said := n.call("invite", m{"uses": 1, "hours": 1}, nil); !strings.Contains(said, "The server is not ready") {
		t.Error(said)
	}
	n.honest()
	s := n.admin()
	a, b := newSpare(t, "127.0.0.1:0"), newSpare(t, "127.0.0.1:0")
	l, err := trust.Load(s.Network, s.log.Since(0))
	n.ok(err)
	e, err := l.SignServers(s.key, slices.Concat(n.link.Servers, a.claim.Servers, b.claim.Servers))
	n.ok(err)
	n.ok(l.Append(e))
	n.ok(s.dir.Save(adminLog, l.Since(0)))
	n.lose()
	a.silence()
	b.lie.Store(&waits)
	left := b.claim.Servers[0].Addr
	st := n.state()
	if st.Away == nil || !slices.Equal(st.Away.Waiting, []string{left}) || len(st.Servers) != 3 {
		t.Fatalf("%+v %+v", st.Away, st.Servers)
	}
	for _, x := range st.Servers {
		if x.Working || (x.State == "not ready") != (x.Addr == left) {
			t.Errorf("%+v", x)
		}
	}
	if said := n.call("invite", m{"uses": 1, "hours": 1}, nil); !strings.Contains(said, "Too few") {
		t.Error(said)
	}
}

// The passphrase of a key does not need a server.
func TestUnlockWithoutAServer(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.admin()
	forget := func() {
		opened.Lock()
		opened.seeds = nil
		opened.Unlock()
	}
	t.Cleanup(forget)
	old := askPassphrase
	n.dash.ctx, askPassphrase = t.Context(), n.dash.askPhrase
	t.Cleanup(func() { askPassphrase = old })
	const phrase = "correct horse battery"
	answer(t, phrase, phrase)
	n.must("key-lock", m{"lock": true}, nil)
	forget()
	n.lose()
	answer(t, phrase)
	n.must("unlock", m{}, nil)
	if st := n.state(); st.Away == nil {
		t.Fatal("it does not say that no server answers")
	}
}

// What a file says it is costs nothing until it has shown it.
func TestFalseHistoryFiles(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	s := n.admin()
	all, err := json.Marshal(s.log.Since(0))
	n.ok(err)
	good := string(all)
	for text, want := range map[string]string{
		good:                        "",
		good + "\n":                 "",
		good + "[]":                 "is not a file",
		good[:len(good)-1]:          "is not a file",
		good[:len(good)-1] + ",{}]": "entry",
		good[:len(good)-1] + ",7]":  "is not a file",
		"":                          "is not a file",
		"7":                         "is not a file",
		"[]":                        "is not a file",
		"[{},7]":                    "the history of another network",
		"[" + good[1:len(good)-1]:   "is not a file",
		"{\"a\":" + good + "}":      "is not a file",
	} {
		l, err := (&saving{"f", []byte(text)}).log(s.Network)
		if want == "" && (err != nil || l.Head() != s.log.Head()) || want != "" && (err == nil || l != nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%.40q…%.10q: %v", text, text[max(0, len(text)-10):], err)
		}
	}
	if code, said := raw(n.dash, "restore-check", m{"history": strings.Repeat("x", 65<<20)}); code != http.StatusBadRequest || !strings.Contains(said, "too large") {
		t.Errorf("%d %.200s", code, said)
	}
	// A network with many devices has a long history.
	answer(t)
	if _, said := raw(n.dash, "network-recover", m{"history": strings.Repeat("x", 4<<20)}); strings.Contains(said, "too large") {
		t.Errorf("%.200s", said)
	}
	if code, said := raw(n.dash, "invite", m{"history": strings.Repeat("x", 1<<20)}); code != http.StatusBadRequest {
		t.Errorf("%d %.200s", code, said)
	}
}

// A server that says no is not a lost one. Then there is nothing to show.
func TestPageAndAServerThatSaysNo(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	no := func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"no"}`))
		return true
	}
	n.lie.Store(&no)
	if said := n.call("state", m{}, nil); !strings.Contains(said, "no longer accept") {
		t.Fatal(said)
	}
}

func TestRestoreFromThePage(t *testing.T) {
	for _, same := range []bool{true, false} {
		alone(t)
		first := newSpare(t, "127.0.0.1:0")
		t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
		n := &testNet{T: t, dash: &dash{host: "127.0.0.1:1", token: "TOKEN"}}
		n.ok(dispatch(t.Context(), "create", []string{first.claim.String()}))
		n.relink()
		dir := n.enroll("laptop")
		s := n.admin()
		n.device(node.Status{ID: s.Network, Entries: s.log.Len(), Head: s.log.Head()})
		addr := "127.0.0.1:0"
		first.h.Close()
		if same {
			addr = first.claim.Servers[0].Addr
		}
		p := newSpare(t, addr)
		v := n.look(p)
		if v.Network != "home" || v.Addr != p.claim.Servers[0].Addr || v.Same != same || !slices.Equal(v.Old, []string{first.claim.Servers[0].Addr}) || !strings.Contains(v.Heard, "nothing newer") || len(v.More) > 0 || len(v.Doubts) > 0 || v.Back != nil || !strings.Contains(v.UpTo, "laptop") {
			t.Fatalf("%+v", v)
		}
		if k := kept(t); len(k) > 0 || n.admin0(t).log.Len() != s.log.Len() {
			t.Fatal("looking signed something:", k)
		}
		if said := n.call("restore", m{"id": "x"}, nil); !strings.Contains(said, "look again") {
			t.Fatal(said)
		}
		var back webBack
		n.must("restore", m{"id": v.ID}, &back)
		if back.Network != "home" || back.Same != same || !back.Here || len(back.Also)+len(back.Notes) > 0 || !strings.Contains(back.Link, strings.Split(p.claim.Servers[0].Addr, ":")[1]) {
			t.Fatalf("%+v", back)
		}
		if st := n.state(); st.Away != nil || st.Restoring != nil || len(st.Servers) != 1 || st.Servers[0].Addr != p.claim.Servers[0].Addr {
			t.Fatalf("%+v", st)
		}
		// The yes was for once.
		if said := n.call("restore", m{"id": v.ID}, nil); !strings.Contains(said, "look again") {
			t.Fatal(said)
		}
		n.relink()
		if moved, err := node.Follow(t.Context(), dir, n.link); !moved || err != nil {
			t.Fatal(moved, err)
		}
		// Telling the device on this computer.
		var ran []string
		root(t, func(args []string) error { ran = args; return nil })
		n.must("here-moved", m{}, nil)
		n.dash.work.Wait()
		if !slices.Equal(ran, []string{"join", back.Link}) {
			t.Fatal(ran)
		}
	}
}

// admin0 is what this computer has, without asking anybody.
func (n *testNet) admin0(t *testing.T) *session {
	t.Helper()
	s, err := load()
	n.ok(err)
	return s
}

// root runs as the administrator would.
func root(t *testing.T, run func(args []string) error) {
	t.Helper()
	was := asRoot
	t.Cleanup(func() { asRoot = was })
	asRoot = func(_ context.Context, _ string, args ...string) error { return run(args) }
}

func TestRestoreFromThePageDoubts(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	p := newSpare(t, "127.0.0.1:0")

	// The old server answers.
	v := n.look(p)
	if len(v.Doubts) != 1 || !strings.Contains(v.Doubts[0].Text, "still answers") || strings.Contains(v.Doubts[0].Text+v.Doubts[0].Do, "'knk") {
		t.Fatalf("%+v", v.Doubts)
	}
	if said := n.call("restore", m{"id": v.ID}, nil); !strings.Contains(said, "nothing was changed") {
		t.Fatal(said)
	}
	if len(kept(t)) > 0 {
		t.Fatal("signed all the same")
	}

	// The device here knows more, and only the administrator can read its copy.
	inv := n.inviting()
	s := n.admin()
	dir := n.joins(inv, "phone")
	l, err := dir.LoadLog(s.Network)
	n.ok(err)
	n.device(node.Status{ID: s.Network, Entries: l.Len(), Head: l.Head()})
	n.lose()
	v = n.look(p)
	if len(v.Doubts) != 1 || !v.Doubts[0].Newer || !v.Doubts[0].Here || v.Heard != "" || strings.Contains(v.Doubts[0].Text+v.Doubts[0].Do, "sudo") {
		t.Fatalf("%+v", v.Doubts)
	}
	var copied string
	root(t, func(args []string) error {
		if len(args) != 4 || args[0] != "history" || args[2] != "--page" {
			return errors.New("not what was expected: " + strings.Join(args, " "))
		}
		state := os.Getenv("KNOCK_STATE_DIR")
		os.Setenv("KNOCK_STATE_DIR", string(dir))
		defer os.Setenv("KNOCK_STATE_DIR", state)
		if err := dispatch(t.Context(), args[0], args[1:]); err != nil {
			return err
		}
		if i, err := os.Stat(args[3]); err != nil || i.Mode().Perm()&0o044 != 0o044 {
			t.Error("the page's user could not read it:", i.Mode(), err)
		}
		copied = args[3]
		return nil
	})
	first := v.ID
	n.must("restore-check", m{"again": first, "here": true}, &v)
	if _, err := os.Stat(copied); copied == "" || !os.IsNotExist(err) {
		t.Error("the copy stays behind:", copied, err)
	}
	if len(v.Doubts) > 0 || v.From != deviceHere || !strings.Contains(v.UpTo, "phone") {
		t.Fatalf("%+v", v)
	}
	if said := n.call("restore", m{"id": first}, nil); !strings.Contains(said, "look again") {
		t.Fatal("an old yes counts:", said)
	}
	// The same copy is used when it looks again without naming one.
	n.must("restore-check", m{"again": v.ID}, &v)
	if !strings.Contains(v.UpTo, "phone") {
		t.Fatalf("%+v", v)
	}
	// Or a file from it.
	b, err := json.Marshal(l.Since(0))
	n.ok(err)
	n.must("restore-check", m{"again": v.ID, "history": string(b)}, &v)
	if v.From != "the file you chose" {
		t.Fatalf("%+v", v)
	}
	if said := n.call("restore-check", m{"again": v.ID, "history": "{}"}, nil); !strings.Contains(said, "the file you chose is not a file") {
		t.Fatal(said)
	}
	n.must("restore", m{"id": v.ID}, nil)
	if s := n.admin(); len(s.log.Devices()) != 2 {
		t.Fatal(s.log.Devices())
	}
}

// What was asked and what is done are some time apart.
func TestRestoreFromThePageLooksAgain(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	v := n.look(p)
	if said := n.call("follow", m{"id": v.ID}, nil); !strings.Contains(said, "look again") {
		t.Fatal("a yes to something else counts:", said)
	}
	n.honest()
	if said := n.call("restore", m{"id": v.ID}, nil); !strings.Contains(said, "Look again") || len(kept(t)) > 0 {
		t.Fatal(said, kept(t))
	}
	// In spite of what was shown is not in spite of what was not.
	if said := n.call("restore", m{"id": v.ID, "anyway": true}, nil); !strings.Contains(said, "Look again") || len(kept(t)) > 0 {
		t.Fatal(said, kept(t))
	}
	n.must("restore-check", m{"again": v.ID}, &v)
	if len(v.Doubts) != 1 {
		t.Fatalf("%+v", v.Doubts)
	}
	n.must("restore", m{"id": v.ID, "anyway": true}, nil)
}

func TestRestoreFromThePageCutOff(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.lose()
	for _, has := range []bool{true, false} {
		p := newSpare(t, "127.0.0.1:0")
		v := n.look(p)
		p.cutOff(has)
		said := n.call("restore", m{"id": v.ID}, nil)
		if !strings.Contains(said, "Look again: that is safe") || strings.Contains(said, "command") {
			t.Fatal(said)
		}
		if !has {
			// Given up without a server.
			p.silence()
			st := n.state()
			if st.Away == nil || st.Restoring == nil || st.Restoring.Addr != v.Addr {
				t.Fatalf("%+v", st)
			}
			if said := n.call("change-retry", m{"id": st.Restoring.ID}, nil); !strings.Contains(said, "See Servers") {
				t.Fatal(said)
			}
			n.must("change-retry", m{"id": st.Restoring.ID, "give_up": true}, nil)
			if k := kept(t); len(k) > 0 {
				t.Fatal(k)
			}
			continue
		}
		var now webIntent
		n.must("restore-check", m{"again": v.ID}, &now)
		if now.Back == nil || now.Back.Addr != v.Addr || now.ID != "" {
			t.Fatalf("%+v", now)
		}
		if said := n.call("restore", m{"id": v.ID}, nil); !strings.Contains(said, "look again") {
			t.Fatal("an old yes counts:", said)
		}
		p.silence()
	}
}

func TestFollowFromThePage(t *testing.T) {
	alone(t)
	first := newSpare(t, "127.0.0.1:0")
	mine := t.TempDir()
	t.Setenv("KNOCK_ADMIN_DIR", mine)
	n := &testNet{T: t, dash: &dash{host: "127.0.0.1:1", token: "TOKEN"}}
	n.ok(dispatch(t.Context(), "create", []string{first.claim.String()}))
	n.relink()
	other := t.TempDir()
	t.Setenv("KNOCK_ADMIN_DIR", other)
	key, _, err := newAdmin(n.link.String())
	n.ok(err)
	t.Setenv("KNOCK_ADMIN_DIR", mine)
	n.must("admin-set", m{"key": key.String(), "name": "anna", "role": trust.Manager}, nil)
	t.Setenv("KNOCK_ADMIN_DIR", other)
	n.state()

	var v webOffer
	n.must("follow-check", m{"link": ""}, &v)
	if !v.Fine || v.ID != "" {
		t.Fatalf("%+v", v)
	}
	first.h.Close()
	if said := n.call("follow-check", m{"link": ""}, nil); said == "" {
		t.Fatal("nobody is there")
	}
	// Somebody else's server at that address.
	p := newSpare(t, first.claim.Servers[0].Addr)
	if st := n.state(); st.Away == nil || !st.Away.Other {
		t.Fatalf("%+v", st.Away)
	}
	if said := n.call("follow-check", m{"link": ""}, nil); !strings.Contains(said, "does not show that it belongs to this network") {
		t.Fatal(said)
	}
	// A manager cannot bring the network back.
	answer(t, p.claim.String())
	if said := n.call("restore-check", m{}, nil); !strings.Contains(said, "may not change the servers") {
		t.Fatal(said)
	}
	t.Setenv("KNOCK_ADMIN_DIR", mine)
	n.ok(n.restore(p))
	n.relink()

	t.Setenv("KNOCK_ADMIN_DIR", other)
	n.must("follow-check", m{"link": ""}, &v)
	s := n.admin0(t)
	if v.Fine || v.By != "founder" || !slices.Equal(v.Servers, []string{p.claim.Servers[0].Addr}) || time.Since(v.At) > time.Minute || withKey(s.servers(), p.claim.Servers[0].Key) {
		t.Fatalf("%+v", v)
	}
	if said := n.call("restore", m{"id": v.ID}, nil); !strings.Contains(said, "look again") {
		t.Fatal(said)
	}
	n.must("follow", m{"id": v.ID}, nil)
	if st := n.state(); st.Away != nil || st.Me.Name != "anna" {
		t.Fatalf("%+v", st.Away)
	}
	// And again at another address, where only the link leads.
	t.Setenv("KNOCK_ADMIN_DIR", mine)
	p.silence()
	q := newSpare(t, "127.0.0.1:0")
	n.ok(n.restore(q))
	n.relink()
	t.Setenv("KNOCK_ADMIN_DIR", other)
	n.must("follow-check", m{"link": "sudo knk join " + n.link.String()}, &v)
	n.must("follow", m{"id": v.ID}, nil)
	if st := n.state(); st.Away != nil || st.Servers[0].Addr != q.claim.Servers[0].Addr {
		t.Fatalf("%+v", st.Servers)
	}
}

func TestTakeOverWithoutAServer(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	n.admin() // so that this computer has heard of it
	kit, file := n.kit(), filepath.Join(t.TempDir(), "h.json")
	n.ok(dispatch(t.Context(), "history", []string{"save", file}))
	b, err := os.ReadFile(file)
	n.ok(err)
	n.lose()
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	answer(t, kit, kit, kit)
	if said := n.call("network-recover", m{}, nil); !strings.Contains(said, "are gone as well\u201d and choose the file") {
		t.Fatal(said)
	}
	if said := n.call("network-recover", m{"history": "[]"}, nil); !strings.Contains(said, "the file you chose is not a file") {
		t.Fatal(said)
	}
	var v struct {
		Network, Me string
		Away        bool
	}
	n.must("network-recover", m{"history": string(b)}, &v)
	if v.Network != "home" || v.Me == "" || v.Me == "founder" || !v.Away {
		t.Fatalf("%+v", v)
	}
	st := n.state()
	if st.Away == nil || !st.Me.Founding || len(st.Devices) != 1 {
		t.Fatalf("%+v", st)
	}
	p := newSpare(t, "127.0.0.1:0")
	n.must("restore", m{"id": n.look(p).ID}, nil)
	if st := n.state(); st.Away != nil || len(st.Devices) != 1 {
		t.Fatalf("%+v", st.Away)
	}
}

// An earlier try had a newer copy. What it added goes in again, and a person
// hears of it, in the terminal and in the page.
func TestRestoreSaysWhatAnEarlierTryHad(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	inv := n.inviting()
	s := n.admin()
	dir := n.joins(inv, "phone")
	l, err := dir.LoadLog(s.Network)
	n.ok(err)
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	p.cutOff(false)
	fails(t, n.restore(p, "--from", write(t, l.Since(0))), "Run the same command again")
	p.back()
	v := n.look(p)
	if len(v.More) != 1 || !strings.Contains(v.More[0], "Added phone") || v.Change != "" || strings.Contains(v.UpTo, "phone") {
		t.Fatalf("%+v", v)
	}
	said := heard(t, func() { n.ok(n.restore(p)) })
	if !strings.Contains(said, "This goes in as well, from when this computer began before: Added phone") {
		t.Fatal(said)
	}
}

func TestRestoreDoesNotContradictItself(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	s := n.admin()
	n.device(node.Status{ID: s.Network, Entries: 99})
	n.lose()
	said := heard(t, func() { n.ok(n.restore(newSpare(t, "127.0.0.1:0"), "--anyway")) })
	if !strings.Contains(said, "by what they said: the device on this computer") || strings.Contains(said, "nothing newer") || strings.Contains(said, "No running device") {
		t.Fatal(said)
	}
}

// What became of an earlier change is said once, also if nothing else comes of
// looking.
func TestPageSaysWhatWasNotMade(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	inv := n.inviting()
	n.admin()
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	n.ok(n.restore(p))
	s := n.admin()
	busy := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "POST" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return r.Method == "POST"
	}
	p.lie.Store(&busy)
	if err := s.submit(briefly(t), s.grouping("laptop", "office")); err == nil {
		t.Fatal("the change was made")
	}
	p.back()
	inv.Servers = p.claim.Servers
	n.joins(inv, "phone") // takes its place
	answer(t, p.claim.String())
	said := n.call("restore-check", m{}, nil)
	if !strings.Contains(said, "An earlier change was not made, because another came first: Put laptop in @office") || !strings.Contains(said, "part of the network already") {
		t.Fatal(said)
	}
	if k := kept(t); len(k) > 0 {
		t.Fatal(k)
	}
}

// A change that waits is named once, also if an earlier try had it in.
func TestPageNamesAWaitingChangeOnce(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	s := n.admin()
	n.refuse(http.StatusServiceUnavailable)
	if err := s.submit(briefly(t), s.grouping("laptop", "office")); err == nil {
		t.Fatal("the change was made")
	}
	n.lose()
	p, q := newSpare(t, "127.0.0.1:0"), newSpare(t, "127.0.0.1:0")
	v := n.look(p)
	p.cutOff(false)
	n.call("restore", m{"id": v.ID}, nil)
	p.silence()
	v = n.look(q)
	if !strings.Contains(v.Change, "Put laptop in @office") || len(v.More) > 0 {
		t.Fatalf("%+v", v)
	}
}

// Two new servers were tried, and the first one has the network after all.
func TestPageFinishesOnTheFirstServer(t *testing.T) {
	for _, late := range []bool{false, true} {
		alone(t)
		n := newTestNet(t)
		inv := n.inviting()
		n.admin()
		n.lose()
		p, q := newSpare(t, "127.0.0.1:0"), newSpare(t, "127.0.0.1:0")
		v := n.look(p)
		p.cutOff(true)
		n.call("restore", m{"id": v.ID}, nil)
		p.silence()
		v = n.look(q)
		q.cutOff(false)
		n.call("restore", m{"id": v.ID}, nil)
		q.silence()
		p.back()
		want := "is not finished"
		if late { // and went on without the second
			inv.Servers = p.claim.Servers
			n.joins(inv, "phone")
			want = "press \u201cIt is off\u201d"
		}
		v = n.look(p)
		if v.Back == nil || v.Back.Addr != p.claim.Servers[0].Addr {
			t.Fatalf("%+v", v)
		}
		notes := strings.Join(v.Back.Notes, " ")
		if !strings.Contains(notes, want) || !strings.Contains(notes, q.claim.Servers[0].Addr) || strings.Contains(notes, "'knk") {
			t.Fatal(late, notes)
		}
		n.lose()
		p.silence()
	}
}

// What the page cannot do it says in words that lead somewhere from there.
func TestPageWordsForWhatItCannotDo(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	s := n.admin()
	kit, mine := n.kit(), os.Getenv("KNOCK_ADMIN_DIR")
	history, err := json.Marshal(s.log.Since(0))
	n.ok(err)

	// A server that refuses the kit.
	no := func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"no"}`))
		return true
	}
	n.lie.Store(&no)
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	answer(t, kit)
	if said := n.call("network-recover", m{"history": string(history)}, nil); !strings.Contains(said, "switch them off and do this again") || strings.Contains(said, "add --anyway") {
		t.Fatal(said)
	}

	// A new server without something that this computer knows.
	other := t.TempDir()
	n.ok(os.CopyFS(other, os.DirFS(mine)))
	t.Setenv("KNOCK_ADMIN_DIR", mine)
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	n.ok(n.restore(p))
	n.relink()
	t.Setenv("KNOCK_ADMIN_DIR", other)
	for i := range 3 {
		e, err := s.log.SignInvite(s.key, trust.Invite{Key: trust.Key{byte(i + 1)}, Uses: 1, Expires: time.Now().Unix() + 60})
		n.ok(err)
		n.ok(s.log.Append(e))
	}
	n.ok(node.Dir(other).Save(adminLog, s.log.Since(0)))
	said := n.call("follow-check", m{"link": n.link.String()}, nil)
	if !strings.Contains(said, p.claim.Servers[0].Addr+": the server there") || !strings.Contains(said, "open this page again") || strings.Contains(said, "'knk") {
		t.Fatal(said)
	}
}
