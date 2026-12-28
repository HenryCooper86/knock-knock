package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"knock-knock/internal/link"
	"knock-knock/internal/oidc/oidctest"
	"knock-knock/internal/trust"
)

// answer answers the windows that the dashboard opens, in order, and notes
// what each one asked.
func answer(t *testing.T, answers ...string) *[]string {
	t.Helper()
	old := askWindow
	asked := &[]string{}
	askWindow = func(_ context.Context, text, _ string, hidden bool) (string, error) {
		*asked = append(*asked, text)
		if !hidden {
			t.Errorf("a secret was asked for in a field that shows it: %q", text)
		}
		if len(answers) == 0 {
			return "", errDeclined
		}
		a := answers[0]
		answers = answers[1:]
		return a, nil
	}
	t.Cleanup(func() { askWindow = old })
	return asked
}

// raw calls the dashboard and returns the status and all it said.
func raw(d *dash, path string, in any) (int, string) {
	b, _ := json.Marshal(in)
	r := httptest.NewRequest("POST", "http://127.0.0.1:1/api/"+path, bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer TOKEN")
	w := httptest.NewRecorder()
	d.handler().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// A network is made from the page. The claim link is typed into a window of
// the system, so the page never holds it.
func TestNetworkFromThePage(t *testing.T) {
	t.Setenv("KNOCK_ADMIN_DIR", filepath.Join(t.TempDir(), "new"))
	d := &dash{host: "127.0.0.1:1", token: "TOKEN"}
	claim := newServer(t)

	var first struct {
		Planning bool
		Start    string
		Unknown  string
	}
	code, body := raw(d, "state", m{})
	if json.Unmarshal([]byte(body), &first); code != 200 || !first.Planning || first.Start != "start" || first.Unknown != "" {
		t.Fatalf("before a network: %d %s", code, body)
	}
	// Closing the window changes nothing.
	answer(t)
	if code, body := raw(d, "network-create", m{"name": "lab"}); code == 200 || !strings.Contains(body, "nothing was changed") {
		t.Fatalf("a closed window: %d %s", code, body)
	}
	if code, body := raw(d, "network-create", m{"name": "Not A Name"}); code == 200 {
		t.Fatalf("a bad name: %s", body)
	}
	if code, body := raw(d, "network-create", m{"name": "lab", "link": claim.String()}); code == 200 {
		t.Fatalf("took a claim link from the page: %s", body)
	}
	asked := answer(t, "  "+claim.String()+"\n")
	code, body = raw(d, "network-create", m{"name": "lab", "range": "10.99.0.0/24"})
	if code != 200 || len(*asked) != 1 {
		t.Fatalf("create: %d %s, asked %v", code, body, *asked)
	}
	var made created
	json.Unmarshal([]byte(body), &made)
	if made.Name != "lab" || made.Range != "10.99.0.0/24" || made.Kit == "" {
		t.Fatalf("made %+v", made)
	}
	if strings.Contains(body, claim.Secret.String()) || strings.Contains(body, "knock://") {
		t.Fatalf("the answer carries a secret: %s", body)
	}
	var s struct {
		Planning bool
		Network  string
		Range    string
		KeyFile  string `json:"key_file"`
	}
	code, body = raw(d, "state", m{})
	if json.Unmarshal([]byte(body), &s); code != 200 || s.Planning || s.Network != "lab" || s.Range != "10.99.0.0/24" || s.KeyFile == "" {
		t.Fatalf("after create: %d %s", code, body)
	}
	// Once is enough.
	answer(t, claim.String())
	if code, body := raw(d, "network-create", m{"name": "lab"}); code == 200 {
		t.Fatalf("created twice: %s", body)
	}
}

func TestTakeOverFromThePage(t *testing.T) {
	n := newTestNet(t)
	var s struct{ Kit webKit }
	n.must("state", m{}, &s)
	b, err := os.ReadFile(s.Kit.File)
	n.ok(err)
	kit := strings.TrimSpace(string(b[strings.LastIndex(string(b), "knock://"):]))

	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	answer(t, n.link.String())
	if e := n.call("network-recover", m{}, nil); !strings.Contains(e, "recovery kit") {
		t.Fatalf("took over with a link that is not a kit: %q", e)
	}
	answer(t, kit)
	code, body := raw(n.dash, "network-recover", m{})
	if code != 200 || strings.Contains(body, "knock://") {
		t.Fatalf("take over: %d %s", code, body)
	}
	var got struct {
		Network, Me string
		Others      []string
	}
	json.Unmarshal([]byte(body), &got)
	if got.Network != "home" || got.Me != "founder-2" || !slices.Equal(got.Others, []string{"founder"}) {
		t.Fatalf("got %+v", got)
	}
	var now struct{ Me webAdmin }
	n.must("state", m{}, &now)
	if now.Me.Name != "founder-2" {
		t.Fatalf("signs as %+v", now.Me)
	}
}

func TestBecomeAdminFromThePage(t *testing.T) {
	n := newTestNet(t, "--no-recovery-kit")
	first := os.Getenv("KNOCK_ADMIN_DIR")
	second := t.TempDir()
	t.Setenv("KNOCK_ADMIN_DIR", second)
	if e := n.call("admin-new", m{"link": ""}, nil); e == "" {
		t.Fatal("made a key for no network")
	}
	// People paste the command they were sent, not only the link.
	var made struct{ Key, File string }
	n.must("admin-new", m{"link": "sudo knock join " + n.link.String()}, &made)
	var late struct {
		Planning bool
		Unknown  string
	}
	n.must("state", m{}, &late)
	if !late.Planning || late.Unknown != made.Key || made.File == "" {
		t.Fatalf("waiting for an owner: %+v, made %+v", late, made)
	}
	// Changing their mind keeps the file, under another name.
	n.must("admin-forget", m{}, nil)
	late.Unknown = ""
	n.must("state", m{}, &late)
	left, _ := filepath.Glob(filepath.Join(second, adminFile+".unused-*"))
	if late.Unknown != "" || len(left) != 1 {
		t.Fatalf("after forgetting: %+v, files %v", late, left)
	}
	n.must("admin-new", m{"link": n.link.String()}, &made)

	t.Setenv("KNOCK_ADMIN_DIR", first)
	n.must("admin-set", m{"key": made.Key, "name": "sam", "role": "manager", "groups": []string{}}, nil)
	// A key that a network uses is never put aside.
	if e := n.call("admin-forget", m{}, nil); !strings.Contains(e, "in use") {
		t.Fatalf("forgot a working key: %q", e)
	}
	t.Setenv("KNOCK_ADMIN_DIR", second)
	if e := n.call("admin-forget", m{}, nil); !strings.Contains(e, "in use") {
		t.Fatalf("forgot a working key: %q", e)
	}
	var s struct{ Me webAdmin }
	n.must("state", m{}, &s)
	if s.Me.Name != "sam" || s.Me.Role != "manager" {
		t.Fatalf("signs as %+v", s.Me)
	}
}

func TestServersFromThePage(t *testing.T) {
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	n := &testNet{T: t, dash: &dash{host: "127.0.0.1:1", token: "TOKEN"}}
	answer(t, newServer(t).String())
	n.must("network-create", m{"name": "lab"}, nil)
	n.relink()
	extra := newServer(t)
	answer(t, n.link.String())
	if e := n.call("server-add", m{}, nil); !strings.Contains(e, "not a claim link") {
		t.Fatalf("added a server with a join link: %q", e)
	}
	answer(t, extra.String())
	code, body := raw(n.dash, "server-add", m{})
	if code != 200 || strings.Contains(body, extra.Secret.String()) {
		t.Fatalf("add: %d %s", code, body)
	}
	var s struct{ Servers []webServer }
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		n.must("state", m{}, &s)
		if len(s.Servers) == 2 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("servers: %+v", s.Servers)
		}
	}
	if e := n.call("server-remove", m{"addr": "nobody:1"}, nil); !strings.Contains(e, "no server") {
		t.Fatalf("removed a server that is not one: %q", e)
	}
	n.must("server-remove", m{"addr": extra.Servers[0].Addr}, nil)
	if e := n.call("server-remove", m{"addr": n.link.Servers[0].Addr}, nil); !strings.Contains(e, "only server") {
		t.Fatalf("removed the last server: %q", e)
	}
	// Only a key from the day the network was made may change the servers,
	// and the page says who that is.
	var me struct{ Me webAdmin }
	if n.must("state", m{}, &me); !me.Me.Founding {
		t.Fatalf("the founder is %+v", me.Me)
	}
}

func TestSignInFromThePage(t *testing.T) {
	n := newTestNet(t)
	p := oidctest.New(t)
	if e := n.call("sign-in", m{"issuer": p.Config.Issuer}, nil); !strings.Contains(e, "client ID") {
		t.Fatalf("no client ID: %q", e)
	}
	if e := n.call("sign-in", m{"issuer": "http://127.0.0.1:1", "client_id": "x"}, nil); e == "" {
		t.Fatal("took a provider that does not answer")
	}
	var s struct {
		SignIn string `json:"sign_in"`
	}
	n.must("sign-in", m{"issuer": " " + p.Config.Issuer + " ", "client_id": p.Config.ClientID, "client_secret": p.Config.ClientSecret}, nil)
	if n.must("state", m{}, &s); s.SignIn != p.Config.Issuer {
		t.Fatalf("sign-in is %q", s.SignIn)
	}
	n.must("sign-in", m{"issuer": ""}, nil)
	s.SignIn = ""
	if n.must("state", m{}, &s); s.SignIn != "" {
		t.Fatalf("still signing in with %q", s.SignIn)
	}
}

func TestKeyPassphraseFromThePage(t *testing.T) {
	n := newTestNet(t)
	forget := func() {
		opened.Lock()
		opened.seeds = nil
		opened.Unlock()
	}
	t.Cleanup(forget)
	n.dash.ctx = t.Context()
	old := askPassphrase
	askPassphrase = n.dash.askPhrase
	t.Cleanup(func() { askPassphrase = old })

	answer(t, "correct horse battery", "correct horse batterx")
	if e := n.call("key-lock", m{"lock": true}, nil); !strings.Contains(e, "not the same") {
		t.Fatalf("a mistyped passphrase: %q", e)
	}
	asked := answer(t, "correct horse battery", "correct horse battery")
	n.must("key-lock", m{"lock": true}, nil)
	var s struct{ Kit webKit }
	// Whoever chose it is not asked for it right away.
	if n.must("state", m{}, &s); !s.Kit.Locked || len(*asked) != 2 {
		t.Fatalf("locked %v after %d windows", s.Kit.Locked, len(*asked))
	}

	// A dashboard that starts later asks once. Closing the window leaves the
	// page locked, and no window comes back until someone asks for it.
	forget()
	asked = answer(t)
	for range 3 {
		if code, body := raw(n.dash, "state", m{}); code != 423 || !strings.Contains(body, `"locked":true`) {
			t.Fatalf("a locked key: %d %s", code, body)
		}
	}
	if len(*asked) != 1 {
		t.Fatalf("%d windows for one closed", len(*asked))
	}
	// Wrong three times is the same as closing it.
	asked = answer(t, "a", "b", "c")
	if code, body := raw(n.dash, "unlock", m{}); code != 423 || len(*asked) != 3 {
		t.Fatalf("wrong three times: %d %s, %d windows", code, body, len(*asked))
	}
	if code, _ := raw(n.dash, "state", m{}); code != 423 || len(*asked) != 3 {
		t.Fatalf("asked again unbidden: %d, %d windows", code, len(*asked))
	}
	answer(t, "correct horse battery")
	n.must("unlock", m{}, nil)
	n.must("state", m{}, &s)

	// Taking it off asks for it once more, though the key is open.
	answer(t, "wrong")
	if e := n.call("key-lock", m{"lock": false}, nil); !strings.Contains(e, "not the passphrase") {
		t.Fatalf("took the passphrase off without it: %q", e)
	}
	answer(t, "correct horse battery")
	n.must("key-lock", m{"lock": false}, nil)
	if n.must("state", m{}, &s); s.Kit.Locked {
		t.Fatal("still locked")
	}
}

// Connecting this computer asks the system for the administrator, and hands
// over the link in a private file.
func TestConnectThisComputer(t *testing.T) {
	n := newTestNet(t)
	statusSocket = filepath.Join(t.TempDir(), "none.sock")
	hostWas := theHost
	theHost = func() serviceHost { return serviceHost{unit: filepath.Join(t.TempDir(), "knock.service")} }
	t.Cleanup(func() { statusSocket, theHost = socketPath, hostWas })
	n.dash.ctx = t.Context()

	var h webHere
	n.must("here", m{}, &h)
	if h.Running || h.Service || h.Trying.Busy || h.Name == "" {
		t.Fatalf("before connecting: %+v", h)
	}
	type call struct {
		why  string
		args []string
		link link.Link
		mode os.FileMode
	}
	ran := make(chan call, 1)
	release := make(chan error)
	old := asRoot
	asRoot = func(_ context.Context, why string, args ...string) error {
		c := call{why: why, args: args}
		if i := slices.Index(args, "--join-file"); i >= 0 {
			fi, err := os.Stat(args[i+1])
			if err != nil {
				return err
			}
			b, _ := os.ReadFile(args[i+1])
			c.mode = fi.Mode().Perm()
			c.link, _ = link.Parse(string(b))
			// The device shows a code while it waits for an admin.
			os.WriteFile(args[slices.Index(args, "--progress")+1], []byte(`{"code":"ABCD-EFGH"}`), 0o644)
		}
		ran <- c
		return <-release
	}
	t.Cleanup(func() { asRoot = old })

	if e := n.call("here-connect", m{"name": "Bad Name", "groups": []string{}, "options": m{}}, nil); e == "" {
		t.Fatal("took a bad name")
	}
	if e := n.call("here-connect", m{"name": "desk", "groups": []string{}, "options": m{"router": true}}, nil); (e == "") != (runtime.GOOS == "linux") {
		t.Fatalf("a router on %s: %q", runtime.GOOS, e)
	} else if e == "" {
		<-ran
		release <- errDeclined
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if h = (webHere{}); true {
			n.must("here", m{}, &h)
		}
		if !h.Trying.Busy {
			break
		}
		if time.Now().After(end) {
			t.Fatal("still trying")
		}
	}
	n.must("here-connect", m{"name": "desk", "groups": []string{"family"}, "options": m{}}, nil)
	c := <-ran
	if c.link.Kind != link.Invite || c.mode != 0o600 || !slices.Contains(c.args, "desk") || c.args[0] != "service" || c.args[1] != "install" {
		t.Fatalf("ran %+v", c)
	}
	if slices.ContainsFunc(c.args, func(a string) bool { return strings.Contains(a, "knock://") }) {
		t.Fatalf("the link is an argument, which other users can read: %v", c.args)
	}
	h = webHere{}
	if n.must("here", m{}, &h); !h.Trying.Busy || h.Trying.Code != "ABCD-EFGH" {
		t.Fatalf("while waiting: %+v", h.Trying)
	}
	if e := n.call("here-run", m{"run": false}, nil); !strings.Contains(e, "already waiting") {
		t.Fatalf("two at once: %q", e)
	}
	file := c.args[slices.Index(c.args, "--join-file")+1]
	release <- errors.New("no admin approved this device")
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if h = (webHere{}); true {
			n.must("here", m{}, &h)
		}
		if !h.Trying.Busy {
			break
		}
		if time.Now().After(end) {
			t.Fatal("still trying")
		}
	}
	if h.Trying.Problem != "no admin approved this device" {
		t.Fatalf("after failing: %+v", h.Trying)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("the link was left on disk")
	}
	// The invite it made is for one device and does not last.
	var s struct{ Invites []webInvite }
	n.must("state", m{}, &s)
	last := s.Invites[len(s.Invites)-1]
	if last.Uses != 1 || time.Until(last.Expires) > 11*time.Minute || !slices.Equal(last.Groups, []string{"family"}) {
		t.Fatalf("the invite: %+v", last)
	}

	// A computer without an admin key connects with a link someone gave it.
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	answer(t, n.link.String())
	n.must("here-connect", m{"name": "guest", "groups": []string{}, "options": m{}}, nil)
	c = <-ran
	if c.link.Kind != link.Join || !slices.Contains(c.args, "guest") {
		t.Fatalf("ran %+v", c)
	}
	release <- nil
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if h = (webHere{}); true {
			n.must("here", m{}, &h)
		}
		if !h.Trying.Busy {
			break
		}
		if time.Now().After(end) {
			t.Fatal("still trying")
		}
	}
	if h.Trying.Problem != "" {
		t.Fatalf("after connecting: %+v", h.Trying)
	}
}

func TestServiceFiles(t *testing.T) {
	dir := t.TempDir()
	self := filepath.Join(dir, "downloaded-knock")
	if err := os.WriteFile(self, []byte("the program"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, darwin := range []bool{false, true} {
		var ran []string
		h := serviceHost{darwin: darwin, unit: filepath.Join(dir, "units", "knock.service"), bin: filepath.Join(dir, "opt", "knock dir", "knock"), log: "/var/log/knock-knock.log",
			run: func(_ context.Context, name string, args ...string) error {
				ran = append(ran, name+" "+strings.Join(args, " "))
				return nil
			},
			systemd: func() bool { return true }}
		if _, ok := h.installed(); ok {
			t.Fatal("a service before one was made")
		}
		o := upOptions{UseExit: "home", Port: 41999}
		if runtime.GOOS != "linux" {
			o = upOptions{Port: 41999}
		}
		checked := ""
		if err := h.install(t.Context(), self, o, func(p string) error { checked = p; return nil }); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(h.bin); string(b) != "the program" || checked != h.bin {
			t.Fatalf("the service runs %q, checked %q", b, checked)
		}
		text, _ := os.ReadFile(h.unit)
		if !strings.Contains(string(text), "knock dir") || !strings.Contains(string(text), "41999") {
			t.Fatalf("the service file:\n%s", text)
		}
		if got, ok := h.installed(); !ok || got != o {
			t.Fatalf("read back %+v, wrote %+v", got, o)
		}
		start := "systemctl enable --now knock.service"
		if darwin {
			start = "/bin/launchctl bootstrap system " + h.unit
		}
		if len(ran) == 0 || ran[len(ran)-1] != start {
			t.Fatalf("ran %q", ran)
		}
		// A program that anyone could replace is never run as root.
		if err := h.install(t.Context(), self, o, rootOnly); err == nil && os.Getuid() != 0 {
			t.Fatal("installed a service from a folder that is not the administrator's")
		}
		if err := h.remove(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, ok := h.installed(); ok {
			t.Fatal("still there after removing")
		}
		if err := h.remove(t.Context()); err == nil {
			t.Fatal("removed nothing, and said nothing")
		}
	}
	h := serviceHost{unit: filepath.Join(dir, "x"), bin: filepath.Join(dir, "y"), systemd: func() bool { return false }}
	if err := h.install(t.Context(), self, upOptions{}, rootOnly); err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Fatalf("without systemd: %v", err)
	}
	if err := (upOptions{Port: 70000}).check(); err == nil {
		t.Error("took a port that does not exist")
	}
	if err := (upOptions{UseExit: "x; rm -rf /"}).check(); err == nil {
		t.Error("took an exit name that is not a name")
	}
}

func TestShortcut(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KNOCK_SHORTCUT_DIR", home)
	d := &dash{host: "127.0.0.1:1", token: "TOKEN"}
	code, body := raw(d, "shortcut", m{})
	var made struct{ File string }
	if json.Unmarshal([]byte(body), &made); code != 200 || !strings.HasPrefix(made.File, home) {
		t.Fatalf("shortcut: %d %s", code, body)
	}
	script := made.File
	if runtime.GOOS == "darwin" {
		script = filepath.Join(made.File, "Contents", "MacOS", "knock-open")
		for _, f := range []string{"Contents/Info.plist", "Contents/Resources/knock.icns"} {
			if _, err := os.Stat(filepath.Join(made.File, f)); err != nil {
				t.Error(err)
			}
		}
	}
	b, err := os.ReadFile(script)
	self, _ := os.Executable()
	self, _ = filepath.EvalSymlinks(self)
	if err != nil || !strings.Contains(string(b), self) || !strings.Contains(string(b), "dashboard --idle") {
		t.Fatalf("the shortcut runs: %s (%v)", b, err)
	}
	if fi, _ := os.Stat(script); fi.Mode().Perm()&0o100 == 0 {
		t.Error("the shortcut cannot be run")
	}
	// Making it again replaces it.
	if code, body := raw(d, "shortcut", m{}); code != 200 {
		t.Fatalf("again: %s", body)
	}
	if shellQuote("it's") != `'it'\''s'` || desktopQuote("/a b/knock") != `"/a b/knock"` || desktopQuote("/a/knock") != "/a/knock" {
		t.Error("quoting")
	}
}

// The page can stop the dashboard it belongs to, and one that a shortcut
// started stops by itself after its page is closed.
func TestDashboardStops(t *testing.T) {
	stopped := make(chan struct{})
	d := &dash{host: "127.0.0.1:1", token: "TOKEN", stop: func() { close(stopped) }}
	if code, body := raw(d, "quit", m{}); code != 200 {
		t.Fatalf("quit: %d %s", code, body)
	}
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("still running")
	}
	if code, _ := raw(&dash{host: "127.0.0.1:1", token: "TOKEN"}, "quit", m{}); code == 200 {
		t.Fatal("stopped a dashboard that cannot be stopped")
	}
}

// The past is replayed from the signed log: who could open what after each
// change, also for doors that have been shut since.
func TestRewind(t *testing.T) {
	n := newTestNet(t)
	n.enroll("laptop")
	n.enroll("nas")
	apply := func(text string) {
		t.Helper()
		var p policyPreview
		n.must("policy-check", m{"text": text}, &p)
		n.must("policy-apply", m{"text": text, "id": p.ID}, nil)
	}
	apply("allow laptop -> nas: tcp/22\n")
	var s struct{ Entries int }
	n.must("state", m{}, &s)
	open := s.Entries - 1
	// Turned off, the rule stays in the text and the door is shut. The first
	// time, the preview says what must be updated before.
	var first policyPreview
	n.must("policy-check", m{"text": "off allow laptop -> nas: tcp/22\n"}, &first)
	if len(first.Notes) != 1 || !strings.Contains(first.Notes[0], "Update the servers first") {
		t.Fatalf("notes before the first rule is turned off: %q", first.Notes)
	}
	apply("off allow laptop -> nas: tcp/22 # the disk is being replaced\n")
	n.must("policy-check", m{"text": "off allow laptop -> nas: tcp/22\nallow laptop -> nas: icmp\n"}, &first)
	if len(first.Notes) != 0 {
		t.Fatalf("notes once a rule is off already: %q", first.Notes)
	}
	var now struct {
		Entries int
		Rules   int
		Policy  string
		Access  []webAccess
	}
	n.must("state", m{}, &now)
	if len(now.Access) != 0 || now.Rules != 0 || !strings.Contains(now.Policy, "off allow laptop -> nas: tcp/22") {
		t.Fatalf("after turning the rule off: %+v", now)
	}
	var then webPast
	n.must("rewind", m{"seq": open}, &then)
	if len(then.Access) != 1 || then.Access[0] != (webAccess{"laptop", "nas", "tcp/22"}) || then.Rules != 1 || len(then.Devices) != 2 || !strings.Contains(then.Text, "rules") {
		t.Fatalf("the day the door was open: %+v", then)
	}
	then = webPast{}
	n.must("rewind", m{"seq": now.Entries - 1}, &then)
	if len(then.Access) != 0 || !strings.Contains(then.Text, "1 turned off") {
		t.Fatalf("today, replayed: %+v", then)
	}
	// Before the devices came there was nothing.
	then = webPast{}
	n.must("rewind", m{"seq": 0}, &then)
	if len(then.Devices) != 0 || len(then.Access) != 0 || then.By == "" {
		t.Fatalf("the first day: %+v", then)
	}
	for _, seq := range []int{-1, now.Entries} {
		if e := n.call("rewind", m{"seq": seq}, nil); e == "" {
			t.Errorf("showed change %d, which does not exist", seq)
		}
	}
	// A device that expired later was still there on an earlier day.
	n.must("expiry", m{"id": deviceID(n, "nas"), "when": "1s"}, nil)
	time.Sleep(1500 * time.Millisecond)
	apply("allow laptop -> nas: tcp/22\n")
	n.must("state", m{}, &now)
	if len(now.Access) != 0 {
		t.Fatalf("an expired device is open: %+v", now.Access)
	}
	then = webPast{}
	n.must("rewind", m{"seq": open}, &then)
	if len(then.Access) != 1 || then.Devices[1].Expired {
		t.Fatalf("the past changed when a device expired: %+v", then)
	}
}

func deviceID(n *testNet, name string) string {
	n.Helper()
	var s struct{ Devices []webDevice }
	n.must("state", m{}, &s)
	for _, d := range s.Devices {
		if d.Name == name {
			return d.ID
		}
	}
	n.Fatalf("no device %s", name)
	return ""
}

// Where removing a device takes two admins, removing a person proposes every
// one of their devices, and asking again proposes nothing twice.
func TestRemovePersonWithTwoAdmins(t *testing.T) {
	n := newTestNet(t) // the recovery kit's key is the second owner
	s, err := open(t.Context())
	n.ok(err)
	var ids []string
	for i, name := range []string{"a1", "a2", "a3"} {
		dev := trust.NewSigningKey()
		req, err := trust.SignJoin(dev, trust.JoinRequest{Network: s.Network, WireGuard: trust.Key{byte(i + 1)}, Name: name})
		n.ok(err)
		n.ok(s.submit(t.Context(), func(l *trust.Log) (trust.Signed, error) {
			return l.SignOwnedDevice(s.key, req, "alice@example.com", time.Time{})
		}))
		ids = append(ids, trust.PublicKey(dev).String())
	}
	s.client.Close()
	n.must("two-person", m{"kinds": []string{"devices"}}, nil)
	var st struct {
		Devices   []webDevice
		Proposals []json.RawMessage
	}
	n.must("revoke-person", m{"owner": "alice@example.com", "ids": ids}, nil)
	n.must("state", m{}, &st)
	if len(st.Devices) != 3 || len(st.Proposals) != 3 {
		t.Fatalf("after asking once: %d devices, %d proposals", len(st.Devices), len(st.Proposals))
	}
	if e := n.call("revoke-person", m{"owner": "alice@example.com", "ids": ids}, nil); !strings.Contains(e, "proposed already") {
		t.Errorf("asking again: %q", e)
	}
	n.must("state", m{}, &st)
	if len(st.Proposals) != 3 {
		t.Errorf("asking again left %d proposals", len(st.Proposals))
	}
}

// A claim link whose server does not answer leaves a key and no network. The
// page stays usable: it says so, and the same link with the right address,
// or starting over, gets out of it.
func TestCreateWhenTheServerDoesNotAnswer(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	t.Setenv("KNOCK_ADMIN_DIR", dir)
	d := &dash{host: "127.0.0.1:1", token: "TOKEN"}
	claim := newServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := claim
	dead.Servers = []trust.Server{{Addr: ln.Addr().String(), Key: claim.Servers[0].Key}}
	ln.Close()

	answer(t, dead.String())
	if code, body := raw(d, "network-create", m{"name": "lab"}); code == 200 {
		t.Fatalf("made a network on a server that is not there: %s", body)
	}
	var st struct {
		Planning bool
		Problem  string
	}
	code, body := raw(d, "state", m{})
	if json.Unmarshal([]byte(body), &st); code != 200 || !st.Planning || !strings.Contains(st.Problem, "does not answer") {
		t.Fatalf("with a key and no server: %d %s", code, body)
	}
	// The same server, now under an address that answers.
	answer(t, claim.String())
	if code, body := raw(d, "network-create", m{"name": "lab"}); code != 200 {
		t.Fatalf("the corrected link: %d %s", code, body)
	}
	if code, body := raw(d, "state", m{}); code != 200 || strings.Contains(body, `"planning":true`) {
		t.Fatalf("after the corrected link: %d %s", code, body)
	}
	// And with no server at all, starting over is possible.
	other := filepath.Join(t.TempDir(), "other")
	t.Setenv("KNOCK_ADMIN_DIR", other)
	d = &dash{host: "127.0.0.1:1", token: "TOKEN"}
	answer(t, dead.String())
	raw(d, "network-create", m{"name": "lab"})
	if code, body := raw(d, "admin-forget", m{}); code != 200 {
		t.Fatalf("starting over: %d %s", code, body)
	}
	if _, err := os.Stat(filepath.Join(other, adminFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the key is still in place: %v", err)
	}
}

func TestCommandByHand(t *testing.T) {
	for _, c := range []struct{ args, want string }{
		{"service remove", "sudo knock service remove"},
		{"service install --router --port 41820", "sudo knock service install --router --port 41820"},
		{"service install --use-exit home --join-file /tmp/x/link --name laptop --operator 501 --progress /tmp/x/progress",
			"sudo knock join - --name laptop --operator 501 (and paste the link), then: sudo knock service install --use-exit home"},
	} {
		if got := byHand(strings.Fields(c.args)); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.args, got, c.want)
		}
	}
}

// The Exec line of a desktop entry is read twice: as a string, which takes
// backslashes away, and then as a command line.
func TestDesktopQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/bin/knock":      "/usr/bin/knock",
		"/home/u/my knock":    `"/home/u/my knock"`,
		"/home/u/knock(1)":    `"/home/u/knock(1)"`,
		`/home/u/a"b`:         `"/home/u/a\\"b"`,
		"/home/u/$HOME/knock": `"/home/u/\\$HOME/knock"`,
		`/home/u/a\b`:         `"/home/u/a\\\\b"`,
		"/home/u/100%/knock":  `"/home/u/100%%/knock"`,
	} {
		if got := desktopQuote(in); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}
