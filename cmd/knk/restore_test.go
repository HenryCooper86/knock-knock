package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/server"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// spare is a server without a network that a test can make lie or fall silent.
type spare struct {
	claim link.Link
	lie   atomic.Pointer[func(http.ResponseWriter, *http.Request) bool]
	h     *httptest.Server
	gone
}

func newSpare(t *testing.T, addr string) *spare {
	t.Helper()
	cfg := server.Config{Path: filepath.Join(t.TempDir(), "s.db"), Heartbeat: 50 * time.Millisecond}
	s, err := server.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	// The server has to answer with its own key, because that is the one on the
	// list. Nothing but its data has it.
	var key ed25519.PrivateKey
	db, err := bolt.Open(cfg.Path, 0o600, nil)
	if err == nil {
		err = errors.Join(db.View(func(tx *bolt.Tx) error {
			key = ed25519.NewKeyFromSeed(tx.Bucket([]byte("meta")).Get([]byte("server_seed")))
			return nil
		}), db.Close())
	}
	if err != nil {
		t.Fatal(err)
	}
	if s, err = server.Open(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	var ln net.Listener
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		} else if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	p := &spare{}
	real := s.Handler()
	p.h = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if lie := p.lie.Load(); lie == nil || !(*lie)(w, r) {
			real.ServeHTTP(w, r)
		}
	}))
	p.h.Listener.Close()
	p.h.Listener = ln
	if p.h.TLS, err = transport.ServerConfig(key); err != nil {
		t.Fatal(err)
	}
	p.h.TLS.GetConfigForClient = p.unlessGone
	p.h.StartTLS()
	t.Cleanup(p.h.Close)
	code, _ := s.ClaimCode()
	p.claim = link.Link{Kind: link.Claim, Servers: []trust.Server{{Addr: ln.Addr().String(), Key: s.Key()}}, Secret: code}
	return p
}

func nobody(http.ResponseWriter, *http.Request) bool { panic(http.ErrAbortHandler) }

// silence makes it disappear, and back undoes that.
func (p *spare) silence() { f := nobody; p.lie.Store(&f); p.gone.Store(true) }
func (p *spare) back()    { p.lie.Store(nil); p.gone.Store(false) }

// cutOff makes it disappear on the way to the last page of the history. If
// has, it got that page, and only its answer is lost.
func (p *spare) cutOff(has bool) {
	count := 0
	f := func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/restore" {
			return false
		}
		if count++; count < 3 { // the question, and the first page
			return false
		}
		if has {
			p.back()
			p.h.Config.Handler.ServeHTTP(httptest.NewRecorder(), r)
		}
		panic(http.ErrAbortHandler)
	}
	p.lie.Store(&f)
}

// lose makes the network's only server disappear.
func (n *testNet) lose() { f := nobody; n.lie.Store(&f); n.gone.Store(true) }

// heard returns what a command says.
func heard(t *testing.T, run func()) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "said")
	if err != nil {
		t.Fatal(err)
	}
	out, errs := os.Stdout, os.Stderr
	defer func() { os.Stdout, os.Stderr = out, errs; f.Close() }()
	os.Stdout, os.Stderr = f, f
	run()
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// types is what the person at the terminal answers.
func types(t *testing.T, text string) {
	was := stdin
	t.Cleanup(func() { stdin = was })
	stdin = bufio.NewReader(strings.NewReader(text))
}

// write saves v as the file of a history.
func write(t *testing.T, v any) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "h.json")
	b, err := json.Marshal(v)
	if err == nil {
		err = os.WriteFile(f, b, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func readHistory(t *testing.T, file string, network trust.Hash) (*trust.Log, error) {
	t.Helper()
	f, err := readSaving(file)
	if err != nil {
		t.Fatal(err)
	}
	return f.log(network)
}

// inviting makes one that somebody can use later, without this computer
// hearing of it.
func (n *testNet) inviting() link.Link {
	n.Helper()
	var v struct{ Link string }
	n.must("invite", m{"uses": 9, "hours": 1}, &v)
	l, err := link.Parse(v.Link)
	n.ok(err)
	return l
}

func (n *testNet) joins(l link.Link, name string) node.Dir {
	n.Helper()
	dir := node.Dir(n.TempDir())
	_, err := node.Join(n.Context(), dir, l, name, -1, nil, nil)
	n.ok(err)
	return dir
}

// forged is the history of somebody who holds an invite, and adds devices of
// their own that no server has seen.
func (n *testNet) forged(real *trust.Log, inv link.Link, count int) *trust.Log {
	n.Helper()
	l, err := trust.Load(real.ID(), real.Since(0))
	n.ok(err)
	for i := range count {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		n.ok(err)
		req, err := trust.SignJoin(trust.NewSigningKey(), trust.JoinRequest{Network: real.ID(), Name: fmt.Sprintf("forged-%d", i), WireGuard: trust.Key(k.PublicKey().Bytes())})
		n.ok(err)
		e, err := l.SignDevice(ed25519.NewKeyFromSeed(inv.Secret[:]), req)
		n.ok(err)
		n.ok(l.Append(e))
	}
	return l
}

// alone keeps the computer that runs the tests out of it.
func alone(t *testing.T) {
	t.Helper()
	t.Setenv("KNOCK_STATE_DIR", filepath.Join(t.TempDir(), "none"))
	was := statusSocket
	t.Cleanup(func() { statusSocket = was })
	statusSocket = filepath.Join(t.TempDir(), "s")
}

// device lets a running device of this network say this.
func (n *testNet) device(st node.Status) {
	n.Helper()
	statusSocket = filepath.Join(n.TempDir(), "s")
	if len(statusSocket) > 100 { // the system's limit for such a path
		dir, err := os.MkdirTemp("", "knk")
		n.ok(err)
		n.Cleanup(func() { os.RemoveAll(dir) })
		statusSocket = filepath.Join(dir, "s")
	}
	ln, err := net.Listen("unix", statusSocket)
	n.ok(err)
	n.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			json.NewEncoder(c).Encode(st)
			c.Close()
		}
	}()
}

func (n *testNet) restore(p *spare, more ...string) error {
	return dispatch(n.Context(), "server", append([]string{"restore", p.claim.String(), "--yes"}, more...))
}

// kept reports which files about unsettled changes are on this computer.
func kept(t *testing.T) (out []string) {
	t.Helper()
	dir, err := adminDir()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{unsentFile, restoreFile} {
		if _, err := os.Stat(filepath.Join(string(dir), f)); err == nil {
			out = append(out, f)
		}
	}
	return out
}

func TestRestoreCommand(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	dir := n.enroll("laptop")
	old := n.admin()
	n.lose()
	_, err := open(t.Context())
	fails(t, err, "knk server restore -")

	p := newSpare(t, "127.0.0.1:0")
	n.ok(n.restore(p))
	s := n.admin()
	if s.log.Len() != old.log.Len()+1 || !slices.Equal(s.log.Servers(), p.claim.Servers) || len(kept(t)) > 0 {
		t.Fatalf("%d entries after %d, servers %v, kept %v", s.log.Len(), old.log.Len(), s.log.Servers(), kept(t))
	}
	// The network can be changed again, and its device finds it with the link.
	n.relink()
	if moved, err := node.Follow(t.Context(), dir, n.link); !moved || err != nil {
		t.Fatal(moved, err)
	}
	n.ok(s.submit(t.Context(), s.grouping("laptop", "office")))
	n.enroll("phone")
	fails(t, n.restore(p), "part of the network already")
}

func TestRestoreCommandRefuses(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	p := newSpare(t, "127.0.0.1:0")
	before := n.admin().log.Len()
	fails(t, n.restore(p), "knk server add -")
	// A server that only says no is there all the same.
	n.refuse(0)
	down := func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	n.lie.Store(&down)
	fails(t, n.restore(p), "still answers")
	n.lose()

	wrong := &spare{claim: p.claim}
	wrong.claim.Secret = trust.Key{1}
	fails(t, n.restore(wrong), "wrong claim code")
	older := func(w http.ResponseWriter, _ *http.Request) bool { http.NotFound(w, nil); return true }
	p.lie.Store(&older)
	fails(t, n.restore(p), "from before 0.9.0")
	p.silence()
	if err := n.restore(p); err == nil {
		t.Fatal("restored on a server that does not answer")
	}
	p.back()
	late := func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Date", time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat))
		w.Write([]byte("{}"))
		return true
	}
	p.lie.Store(&late)
	fails(t, n.restore(p), "clock")
	p.lie.Store(nil)

	// None of that signed anything.
	if k := kept(t); len(k) > 0 {
		t.Fatal("something was signed:", k)
	}
	s, err := load()
	n.ok(err)
	if s.log.Len() != before {
		t.Fatal("the saved history changed")
	}

	// One that has a network.
	admin := os.Getenv("KNOCK_ADMIN_DIR")
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	n.ok(dispatch(t.Context(), "create", []string{p.claim.String()}))
	t.Setenv("KNOCK_ADMIN_DIR", admin)
	fails(t, n.restore(p), "has a network already")
	if k := kept(t); len(k) > 0 {
		t.Fatal("something was signed:", k)
	}
}

// A manager, and an owner who was added later, may not change the servers.
func TestOnlyFoundersRestore(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	s := n.admin()
	key := trust.NewSigningKey()
	n.ok(s.submit(t.Context(), func(l *trust.Log) (trust.Signed, error) {
		return l.SignSetAdmin(s.key, trust.Admin{Key: trust.PublicKey(key), Name: "late", Role: trust.Owner})
	}))
	n.lose()
	other := node.Dir(t.TempDir())
	n.ok(other.Save(adminFile, adminState{Server: s.Server, ServerKey: s.ServerKey, Network: s.Network, Seed: key.Seed()}))
	n.ok(other.Save(adminLog, s.log.Since(0)))
	t.Setenv("KNOCK_ADMIN_DIR", string(other))
	err := n.restore(newSpare(t, "127.0.0.1:0"))
	fails(t, err, "founder, founder-2")
}

// A change that was signed and never confirmed goes first, so that no position
// gets two entries from this computer.
func TestRestoreKeepsAnUnsettledChange(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	s := n.admin()
	k := n.refuse(http.StatusServiceUnavailable)
	if err := s.submit(briefly(t), s.grouping("laptop", "office")); err == nil {
		t.Fatal("the change was made")
	}
	n.saved(true)
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	n.ok(n.restore(p))
	s = n.admin()
	if !s.log.Contains(trust.EntryHash(k.kept[0])) || len(s.log.Servers()) != 1 || len(kept(t)) > 0 {
		t.Fatal("the change is not in the history, or is still kept:", kept(t))
	}
}

func TestRestoreThatWasCutOff(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	length := n.admin().log.Len()
	n.lose()
	// It takes the history and its answer is lost.
	p := newSpare(t, "127.0.0.1:0")
	p.cutOff(true)
	fails(t, n.restore(p), "Run the same command again")
	if k := kept(t); !slices.Equal(k, []string{restoreFile}) {
		t.Fatal("kept:", k)
	}
	s, err := load()
	n.ok(err)
	var first comeback
	n.ok(s.dir.Load(restoreFile, &first))
	// Devices follow at once, so the one on this computer knows more by now.
	n.device(node.Status{ID: s.Network, Entries: length + 1, Head: first.id()})
	if said := heard(t, func() { n.ok(n.restore(p)) }); !strings.Contains(said, "is back, on "+p.claim.Servers[0].Addr) {
		t.Fatal(said)
	}
	s = n.admin()
	if s.log.Len() != length+1 || !s.log.Contains(trust.EntryHash(first.Entries[0])) || len(kept(t)) > 0 {
		t.Fatalf("%d entries after %d, kept %v", s.log.Len(), length, kept(t))
	}
}

// The first new server never comes back either. What was signed for it stays in
// the history, since nobody knows whether somebody has it.
func TestRestoreOnASecondNewServer(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	length := n.admin().log.Len()
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	p.cutOff(false)
	fails(t, n.restore(p), "Run the same command again")

	// While that is open, this computer signs nothing else, even if the old
	// server is back.
	n.honest()
	s := n.admin()
	fails(t, s.submit(t.Context(), s.grouping("laptop", "office")), "began to bring the network back")
	_, err := s.retry(t.Context(), false, trust.Hash{})
	fails(t, err, "server restore")
	n.lose()

	q := newSpare(t, "127.0.0.1:0")
	p.back()
	fails(t, n.restore(q), "did not finish, so it may have the network")
	p.silence()
	n.ok(n.restore(q))
	s = n.admin()
	if _, was := s.log.WasServer(p.claim.Servers[0].Key); !was || s.log.Len() != length+2 || len(kept(t)) > 0 {
		t.Fatalf("%d entries after %d, kept %v", s.log.Len(), length, kept(t))
	}
}

func TestGivingUpARestore(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	n.admin() // it has to know of the device
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	p.cutOff(false)
	fails(t, n.restore(p), "Run the same command again")
	n.honest()
	fails(t, dispatch(t.Context(), "retry", nil), "server restore")
	n.ok(dispatch(t.Context(), "retry", []string{"--give-up", "--yes"}))
	s := n.admin()
	n.ok(s.submit(t.Context(), s.grouping("laptop", "office")))
	if len(kept(t)) > 0 {
		t.Fatal("kept:", kept(t))
	}
}

// The newest copy wins, wherever it is.
func TestRestoreTakesTheNewestCopy(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	old := n.admin().log
	dir := n.enroll("laptop")
	n.enroll("phone")
	newest := n.admin().log
	admin, err := adminDir()
	n.ok(err)
	stale := func() { n.Helper(); n.ok(admin.Save(adminLog, old.Since(0))) }
	n.lose()

	// A device on this computer that says it knows more, as does another.
	stale()
	p := newSpare(t, "127.0.0.1:0")
	n.device(node.Status{ID: old.ID(), Entries: newest.Len()})
	fails(t, n.restore(p), "by what they said: the device on this computer.")
	n.device(node.Status{ID: old.ID(), Entries: old.Len(), Head: old.Head(), Peers: []node.PeerStatus{{Name: "laptop", Entries: uint64(newest.Len()), Head: newest.Head()}, {Name: "nas", Entries: 1, Head: old.ID()}, {Name: "off"}}})
	err = n.restore(p)
	fails(t, err, "by what they said: laptop.")
	if strings.Contains(err.Error(), "nas") || len(kept(t)) > 0 {
		t.Fatal(err, kept(t))
	}

	// Its copy, in a file.
	n.ok(dir.SaveLog(newest))
	t.Setenv("KNOCK_STATE_DIR", string(dir))
	file := filepath.Join(t.TempDir(), "history.json")
	n.ok(dispatch(t.Context(), "history", []string{"save", file}))
	t.Setenv("KNOCK_STATE_DIR", filepath.Join(t.TempDir(), "none"))
	n.ok(n.restore(p, "--from", file))
	if s := n.admin(); s.log.Len() != newest.Len()+1 || len(s.log.Devices()) != 2 {
		t.Fatalf("%d entries, not %d", s.log.Len(), newest.Len()+1)
	}
}

func TestRestoreReadsTheDeviceHere(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	old := n.admin().log
	dir := n.enroll("laptop")
	n.lose()
	admin, err := adminDir()
	n.ok(err)
	n.ok(admin.Save(adminLog, old.Since(0)))
	t.Setenv("KNOCK_STATE_DIR", string(dir)) // as the administrator can
	n.ok(n.restore(newSpare(t, "127.0.0.1:0")))
	if s := n.admin(); len(s.log.Devices()) != 1 {
		t.Fatal("the device is not in the history that came back")
	}
}

func TestRestoreWithoutTheNewestChanges(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.device(node.Status{ID: n.admin().log.ID(), Entries: 99})
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	fails(t, n.restore(p), "--anyway")
	n.ok(n.restore(p, "--anyway"))
}

func TestHistoriesThatDoNotFit(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	base := n.admin().log
	n.enroll("laptop")
	s := n.admin()
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	fork, err := trust.Load(base.ID(), base.Since(0))
	n.ok(err)
	for i := range 5 {
		e, err := fork.SignInvite(s.key, trust.Invite{Key: trust.Key{byte(i + 1)}, Uses: 1, Expires: time.Now().Unix() + 60})
		n.ok(err)
		n.ok(fork.Append(e))
	}
	other, err := trust.Create(s.key, "other", base.Prefix())
	n.ok(err)
	all := s.log.Since(0)
	missing := slices.Delete(slices.Clone(all), 1, 2)
	changed := slices.Clone(all)
	changed[1].Sig = append([]byte{changed[1].Sig[0] ^ 1}, changed[1].Sig[1:]...)
	for want, f := range map[string]string{
		"contradict each other":      write(t, fork.Since(0)),
		"history of another network": write(t, other.Since(0)),
		"entry 1":                    write(t, missing),
		"signature":                  write(t, changed),
		"is not a file from":         write(t, "hello"),
		"no such file":               filepath.Join(t.TempDir(), "none"),
	} {
		if runtime.GOOS == "windows" && want == "no such file" {
			want = "cannot find"
		}
		err := n.restore(p, "--from", f)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q: %v", want, err)
		}
	}
	if len(kept(t)) > 0 {
		t.Fatal("something was signed")
	}
}

func TestHistorySave(t *testing.T) {
	alone(t)
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	f := filepath.Join(t.TempDir(), "h.json")
	save := func() error { return dispatch(t.Context(), "history", []string{"save", f}) }
	fails(t, save(), "in no network")
	n := newTestNet(t)
	n.ok(save())
	l, err := readHistory(t, f, n.link.Network)
	n.ok(err)
	if l.Head() != n.admin().log.Head() {
		t.Fatal("another history was saved")
	}
	if fi, err := os.Stat(f); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode(), err)
	}
	if err := save(); !errors.Is(err, os.ErrExist) {
		t.Fatal("replaced a file:", err)
	}
	b, err := os.ReadFile(f)
	n.ok(err)
	// What was signed is in it, readable, so its text has to be decoded to look.
	var all []trust.Signed
	n.ok(json.Unmarshal(b, &all))
	s := n.admin()
	for _, e := range all {
		if text := string(e.Payload); !strings.Contains(text, trust.PublicKey(s.key).String()) || strings.Contains(text, trust.Key(s.key.Seed()).String()) {
			t.Fatal("the admin key is in it, or this looks in the wrong place: " + text)
		}
	}
}

// A key behind a passphrase is not needed for that, so nobody is asked.
func TestHistorySaveWithALockedKey(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	s := n.admin()
	was := askPassphrase
	t.Cleanup(func() { askPassphrase = was })
	askPassphrase = func(string) (string, error) { return "correct horse battery", nil }
	n.ok(lockKey(s.dir, true, askPassphrase))
	opened.seeds = nil
	askPassphrase = func(string) (string, error) { t.Error("asked for the passphrase"); return "", errors.New("no") }
	n.ok(dispatch(t.Context(), "history", []string{"save", filepath.Join(t.TempDir(), "h")}))
}

// The admin's computer and the server are both gone. A device and the kit are
// enough.
func TestRecoverWithoutAServer(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	n.admin() // it has to know of the device
	kit, file := n.kit(), filepath.Join(t.TempDir(), "h.json")
	n.ok(dispatch(t.Context(), "history", []string{"save", file}))
	n.lose()

	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	fails(t, dispatch(t.Context(), "recover", []string{kit}), "knk recover - --from")
	fails(t, dispatch(t.Context(), "recover", []string{kit, "--from", file + "x"}), "h.jsonx")
	n.ok(dispatch(t.Context(), "recover", []string{kit, "--from", file}))
	p := newSpare(t, "127.0.0.1:0")
	n.ok(n.restore(p))
	s := n.admin()
	if s.me().Name != "founder-2" || len(s.log.Devices()) != 1 {
		t.Fatal(s.me(), s.log.Devices())
	}
	n.ok(s.submit(t.Context(), func(l *trust.Log) (trust.Signed, error) {
		a := l.Admins()
		i := slices.IndexFunc(a, func(x trust.Admin) bool { return x.Name == "founder" })
		return l.SignRemoveAdmin(s.key, a[i].Key)
	}))

	// A kit from before, and a file from after: the file names the new server.
	after := filepath.Join(t.TempDir(), "after.json")
	n.ok(dispatch(t.Context(), "history", []string{"save", after}))
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	n.ok(dispatch(t.Context(), "recover", []string{kit, "--from", after}))
	if s := n.admin(); !slices.Equal(s.log.Servers(), p.claim.Servers) {
		t.Fatal(s.log.Servers())
	}
}

// kit returns the line from the recovery kit that is on this computer.
func (n *testNet) kit() string {
	n.Helper()
	dir, err := adminDir()
	n.ok(err)
	b, err := os.ReadFile(filepath.Join(string(dir), kitFile))
	n.ok(err)
	return strings.TrimSpace(string(b[strings.LastIndex(string(b), "knock://"):]))
}

// A computer that lost its admin key and kept its history does not go back to
// an older one.
func TestRecoverKeepsANewerHistory(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.admin()
	kit, file := n.kit(), filepath.Join(t.TempDir(), "h.json")
	n.ok(dispatch(t.Context(), "history", []string{"save", file}))
	n.enroll("laptop")
	length := n.admin().log.Len()
	dir, err := adminDir()
	n.ok(err)
	n.ok(os.Remove(filepath.Join(string(dir), adminFile)))
	n.lose()
	n.ok(dispatch(t.Context(), "recover", []string{kit, "--from", file}))
	s, err := load()
	n.ok(err)
	if s.log.Len() != length || s.me().Name != "founder-2" {
		t.Fatalf("%d entries, not %d, as %s", s.log.Len(), length, s.me().Name)
	}

	// The newer one also says which servers there are now.
	p := newSpare(t, "127.0.0.1:0")
	n.ok(n.restore(p))
	n.ok(os.Remove(filepath.Join(string(dir), adminFile)))
	said := heard(t, func() { n.ok(dispatch(t.Context(), "recover", []string{kit, "--from", file})) })
	if strings.Contains(said, "cannot reach") {
		t.Fatal(said)
	}
}

func TestKitThatTheHistoryDoesNotKnow(t *testing.T) {
	alone(t)
	n := newTestNet(t, "--no-recovery-kit")
	file := filepath.Join(t.TempDir(), "h.json")
	n.ok(dispatch(t.Context(), "history", []string{"save", file}))
	n.ok(dispatch(t.Context(), "recovery-kit", nil))
	kit := n.kit()
	dir := t.TempDir()
	t.Setenv("KNOCK_ADMIN_DIR", dir)
	fails(t, dispatch(t.Context(), "recover", []string{kit, "--from", file}), "the file is older than the kit")
	if _, err := os.Stat(filepath.Join(dir, adminFile)); err == nil {
		t.Fatal("a key was left behind")
	}
}

// Another admin's computer changes over only when its person says so.
func TestOtherAdminFollows(t *testing.T) {
	for _, same := range []bool{true, false} {
		t.Run(map[bool]string{true: "same address", false: "new address"}[same], func(t *testing.T) {
			alone(t)
			first := newSpare(t, "127.0.0.1:0")
			t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
			n := &testNet{T: t}
			n.ok(dispatch(t.Context(), "create", []string{first.claim.String()}))
			mine, other := os.Getenv("KNOCK_ADMIN_DIR"), t.TempDir()
			// A manager with a key of their own.
			s, key := n.admin(), trust.NewSigningKey()
			n.ok(s.submit(t.Context(), func(l *trust.Log) (trust.Signed, error) {
				return l.SignSetAdmin(s.key, trust.Admin{Key: trust.PublicKey(key), Name: "sam", Role: trust.Manager})
			}))
			n.ok(node.Dir(other).Save(adminFile, adminState{Server: s.Server, ServerKey: s.ServerKey, Network: s.Network, Seed: key.Seed()}))
			as := func(dir string) { t.Setenv("KNOCK_ADMIN_DIR", dir) }
			as(other)
			n.admin()
			n.ok(dispatch(t.Context(), "server", []string{"follow"})) // nothing to do
			as(mine)
			n.admin()
			addr := "127.0.0.1:0"
			if same {
				first.h.Close()
				addr = first.claim.Servers[0].Addr
			} else {
				first.silence()
			}
			p := newSpare(t, addr)
			n.ok(n.restore(p))
			n.relink()

			as(other)
			args := []string{"follow"}
			if same {
				_, err := open(t.Context())
				fails(t, err, "knk server follow")
			} else {
				fails(t, dispatch(t.Context(), "server", []string{"follow", "--yes"}), "contacting server")
				elsewhere := n.link
				elsewhere.Network = trust.Hash{1}
				fails(t, dispatch(t.Context(), "server", []string{"follow", elsewhere.String(), "--yes"}), "not a link of the network")
				// The old server is back and says that all is well. The link counts.
				first.back()
				args = append(args, n.link.String())
			}
			types(t, "n\n")
			said := heard(t, func() { fails(t, dispatch(t.Context(), "server", args), "nothing was changed") })
			if !strings.Contains(said, "founder signed on") || !strings.Contains(said, p.claim.Servers[0].Addr) {
				t.Fatal(said)
			}
			s, err := load()
			n.ok(err)
			if len(s.log.Servers()) > 0 {
				t.Fatal("changed over without a yes")
			}
			types(t, "y\n")
			n.ok(dispatch(t.Context(), "server", args))
			if s := n.admin(); !slices.Equal(s.log.Servers(), p.claim.Servers) || s.me().Name != "sam" {
				t.Fatal(s.log.Servers(), s.me())
			}
		})
	}
}

// An admin who knows something that the new server lacks is told how to go on.
func TestOtherAdminKnowsMore(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	old, inv := n.admin(), n.inviting()
	before := old.log.Since(0)
	n.joins(inv, "phone")
	n.admin()
	mine, other := os.Getenv("KNOCK_ADMIN_DIR"), node.Dir(t.TempDir())
	n.ok(other.Save(adminFile, old.adminState))
	n.ok(other.Save(adminLog, before))
	n.lose()
	t.Setenv("KNOCK_ADMIN_DIR", string(other)) // another owner, with an old copy
	p := newSpare(t, "127.0.0.1:0")
	n.ok(n.restore(p))
	n.relink()
	t.Setenv("KNOCK_ADMIN_DIR", mine)
	err := dispatch(t.Context(), "server", []string{"follow", n.link.String(), "--yes"})
	fails(t, err, "Added phone")
	fails(t, err, "move "+mine+" away")
}

// The person is told what a restore means, and can still say no.
func TestRestoreAsks(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	s := n.admin()
	k := n.refuse(http.StatusServiceUnavailable)
	if err := s.submit(briefly(t), s.grouping("laptop", "office")); err == nil {
		t.Fatal("the change was made")
	}
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	args := []string{"restore", p.claim.String()}
	types(t, "n\n")
	said := heard(t, func() { fails(t, dispatch(t.Context(), "server", args), "nothing was changed") })
	for _, want := range []string{
		"no server confirmed is made with it: Put laptop in @office", "knk retry --give-up",
		n.link.Servers[0].Addr + " is no longer part of the network. If it still runs", "No running device",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("no %q in: %s", want, said)
		}
	}
	if got := kept(t); !slices.Equal(got, []string{unsentFile}) {
		t.Fatal("kept:", got)
	}
	// Without a server, that change can be given up too.
	n.ok(dispatch(t.Context(), "retry", []string{"--give-up", "--yes"}))
	types(t, "y\n")
	n.ok(dispatch(t.Context(), "server", args))
	if s := n.admin(); s.log.Contains(trust.EntryHash(k.kept[0])) {
		t.Fatal("a change that was given up is made")
	}
}

// A change that can never be made is not forgotten without a word.
func TestRestoreSaysWhatWasNotMade(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	inv := n.inviting()
	s := n.admin()
	n.refuse(http.StatusServiceUnavailable)
	if err := s.submit(briefly(t), s.grouping("laptop", "office")); err == nil {
		t.Fatal("the change was made")
	}
	n.honest()
	dir := n.joins(inv, "phone") // takes its place
	n.lose()
	t.Setenv("KNOCK_STATE_DIR", string(dir))
	file := filepath.Join(t.TempDir(), "h.json")
	n.ok(dispatch(t.Context(), "history", []string{"save", file}))
	t.Setenv("KNOCK_STATE_DIR", filepath.Join(t.TempDir(), "none"))
	said := heard(t, func() { n.ok(n.restore(newSpare(t, "127.0.0.1:0"), "--from", file)) })
	for _, want := range []string{"A change that you signed was not made, because another came first: Put laptop in @office", "An earlier change was not made"} {
		if !strings.Contains(said, want) || len(kept(t)) > 0 {
			t.Fatal(want, said, kept(t))
		}
	}
}

// A device may have that change, because the server made it after all. Then it
// agrees with what will be sent. One with another change in that place does not.
func TestRestoreComparesWithWhatItSends(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	s := n.admin()
	k := n.refuse(http.StatusServiceUnavailable)
	if err := s.submit(briefly(t), s.grouping("laptop", "office")); err == nil {
		t.Fatal("the change was made")
	}
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	says := func(head trust.Hash) {
		n.device(node.Status{ID: s.Network, Entries: s.log.Len(), Head: s.log.Head(), Peers: []node.PeerStatus{{Name: "laptop", Entries: uint64(s.log.Len() + 1), Head: head}}})
	}
	says(trust.Hash{1})
	fails(t, n.restore(p), "another change in the place of one in this copy, by what they said: laptop.")
	says(trust.EntryHash(k.kept[0]))
	n.ok(n.restore(p))
}

// What is signed is on the disk before it is sent, and the log with it before
// that is forgotten: a computer can stop at any moment.
func TestRestoreSavesInOrder(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	n.admin()
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	dir, err := adminDir()
	n.ok(err)
	count := 0
	look := func(w http.ResponseWriter, r *http.Request) bool {
		switch count++; count {
		case 1:
			if k := kept(t); len(k) > 0 {
				t.Error("signed before the server was asked:", k)
			}
		case 2:
			if k := kept(t); !slices.Equal(k, []string{restoreFile}) {
				t.Error("sent and not saved:", k)
			}
			if _, err := dir.LockLog(briefly(t)); err == nil {
				t.Error("another command could sign something now")
			}
			// From here on the log cannot be saved.
			n.ok(os.Remove(filepath.Join(string(dir), adminLog)))
			n.ok(os.MkdirAll(filepath.Join(string(dir), adminLog, "x"), 0o700))
		}
		return false
	}
	p.lie.Store(&look)
	if err := n.restore(p); err == nil {
		t.Fatal("the log could not be saved, and nobody said so")
	}
	if k := kept(t); !slices.Equal(k, []string{restoreFile}) {
		t.Fatal("forgotten before the log was saved:", k)
	}
}

// The checks are worth nothing if something changes after them.
func TestRestoreNoticesWhatChangedMeanwhile(t *testing.T) {
	for _, what := range []string{"another restore", "another restore that was cut off", "a change", "the old server"} {
		t.Run(what, func(t *testing.T) {
			alone(t)
			n := newTestNet(t)
			n.enroll("laptop")
			n.admin()
			n.lose()
			p, q := newSpare(t, "127.0.0.1:0"), newSpare(t, "127.0.0.1:0")
			once := false
			meanwhile := func(w http.ResponseWriter, r *http.Request) bool {
				if !once {
					once = true
					switch what {
					case "another restore":
						n.ok(n.restore(p))
					case "another restore that was cut off":
						p.cutOff(false)
						fails(t, n.restore(p), "Run the same command again")
						p.silence()
					case "a change":
						n.honest()
						s := n.admin()
						n.ok(s.submit(t.Context(), s.grouping("laptop", "office")))
						n.lose()
					case "the old server":
						n.honest()
					}
				}
				return false
			}
			q.lie.Store(&meanwhile)
			types(t, "y\ny\n")
			fails(t, dispatch(t.Context(), "server", []string{"restore", q.claim.String()}), "something changed while this waited")
			s, err := load()
			n.ok(err)
			if c, _, _, err := s.restoring(s.log); err != nil || withKey(c.servers(), q.claim.Servers[0].Key) {
				t.Fatal("signed all the same:", c.servers(), err)
			}
		})
	}
}

// The network went on without the new server, which may have it as well. That
// stays in sight until a person says that it is off.
func TestRestoreThatCameTooLate(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	inv := n.inviting()
	n.admin()
	n.joins(inv, "phone") // this computer does not hear of it
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	p.cutOff(true)
	fails(t, n.restore(p), "Run the same command again")
	n.honest()
	addr := p.claim.Servers[0].Addr
	said := heard(t, func() {
		n.ok(dispatch(t.Context(), "retry", nil))
		s := n.admin()
		n.ok(s.submit(t.Context(), s.grouping("laptop", "office")))
	})
	if strings.Count(said, "on the server at "+addr+", and the network went on without it") != 2 {
		t.Fatal(said)
	}
	var st struct{ Restoring *webRestoring }
	n.must("state", m{}, &st)
	if st.Restoring == nil || !st.Restoring.Lost || st.Restoring.Addr != addr {
		t.Fatalf("the page says %+v", st.Restoring)
	}
	// Another new server does not make it forgotten.
	n.lose()
	q := newSpare(t, "127.0.0.1:0")
	fails(t, n.restore(q), addr+" still answers")
	n.honest()
	n.must("change-retry", m{"id": st.Restoring.ID, "give_up": true}, nil)
	if k := kept(t); len(k) > 0 {
		t.Fatal("kept:", k)
	}
}

func TestRestoreRemembersEveryServerItTried(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.admin()
	n.lose()
	p, q, r := newSpare(t, "127.0.0.1:0"), newSpare(t, "127.0.0.1:0"), newSpare(t, "127.0.0.1:0")
	p.cutOff(true)
	fails(t, n.restore(p), "Run the same command again")
	p.silence()
	q.cutOff(false)
	fails(t, n.restore(q), "Run the same command again")
	q.silence()
	p.back()
	err := n.restore(r)
	fails(t, err, p.claim.Servers[0].Addr+" still answers")
	p.silence()
	said := heard(t, func() { n.ok(n.restore(r)) })
	for _, x := range []*spare{p, q} {
		if !strings.Contains(said, x.claim.Servers[0].Addr+" is no longer part of the network") {
			t.Fatal(said)
		}
	}
}

// The same new server, started again with another address.
func TestRestoreUnderAnotherName(t *testing.T) {
	for _, has := range []bool{true, false} {
		alone(t)
		n := newTestNet(t)
		n.admin()
		n.lose()
		p := newSpare(t, "127.0.0.1:0")
		p.cutOff(has)
		fails(t, n.restore(p), "Run the same command again")
		p.back()
		named := &spare{claim: p.claim}
		named.claim.Servers = []trust.Server{{Addr: strings.Replace(p.claim.Servers[0].Addr, "127.0.0.1", "localhost", 1), Key: p.claim.Servers[0].Key}}
		n.ok(n.restore(named))
		if k := kept(t); len(k) > 0 || len(n.admin().log.Servers()) != 1 {
			t.Fatal(has, k)
		}
	}
}

// What the page shows is what is given up, and nothing else.
func TestPageGivesUpWhatItShows(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	s := n.admin()
	n.refuse(http.StatusServiceUnavailable)
	if err := s.submit(briefly(t), s.grouping("laptop", "office")); err == nil {
		t.Fatal("the change was made")
	}
	n.honest()
	var st struct {
		Unsent    *webUnsent
		Restoring *webRestoring
	}
	n.must("state", m{}, &st)
	change := st.Unsent.ID
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	p.cutOff(false)
	fails(t, n.restore(p), "Run the same command again")
	n.honest()
	if e := n.call("change-retry", m{"id": change, "give_up": true}, nil); !strings.Contains(e, "look again") {
		t.Fatalf("gave something up: %q", e)
	}
	if k := kept(t); len(k) != 2 {
		t.Fatal("kept:", k)
	}
	st.Unsent, st.Restoring = nil, nil
	n.must("state", m{}, &st)
	if st.Restoring == nil || st.Restoring.Lost || st.Unsent != nil {
		t.Fatalf("the page says %+v and %+v", st.Restoring, st.Unsent)
	}
	n.must("change-retry", m{"id": st.Restoring.ID, "give_up": true}, nil)
	if k := kept(t); !slices.Equal(k, []string{unsentFile}) {
		t.Fatal("kept:", k)
	}
	n.must("change-retry", m{"id": change, "give_up": true}, nil)
}

// 'knk retry --give-up' waits for an answer while another command restores.
func TestGiveUpWaitsForARestore(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	n.admin()
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	p.cutOff(false)
	fails(t, n.restore(p), "Run the same command again")
	s, err := load()
	n.ok(err)
	p.back()
	said := make(chan error, 1)
	count := 0
	during := func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/restore" {
			return false
		}
		if count++; count == 2 { // after the question, so it is being sent now
			go func() { _, err := s.retry(t.Context(), true, trust.Hash{}); said <- err }()
			time.Sleep(300 * time.Millisecond)
			if k := kept(t); !slices.Equal(k, []string{restoreFile}) {
				t.Error("given up while it was sent:", k)
			}
		}
		return false
	}
	p.lie.Store(&during)
	n.ok(n.restore(p))
	fails(t, <-said, "look again")
}

// The network is back on a new server already. This computer does not know, and
// must not make a second one.
func TestRestoredAlreadyBySomebodyElse(t *testing.T) {
	alone(t)
	first := newSpare(t, "127.0.0.1:0")
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	n := &testNet{T: t}
	n.ok(dispatch(t.Context(), "create", []string{first.claim.String()}))
	kit, file := n.kit(), filepath.Join(t.TempDir(), "h.json")
	n.ok(dispatch(t.Context(), "history", []string{"save", file})) // of a device that was off after that
	mine := os.Getenv("KNOCK_ADMIN_DIR")
	first.h.Close()
	p := newSpare(t, first.claim.Servers[0].Addr)
	n.ok(n.restore(p))
	// The admin's computer is lost now. What is left is the kit and that device.
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	said := heard(t, func() { n.ok(dispatch(t.Context(), "recover", []string{kit, "--from", file})) })
	if !strings.Contains(said, "knk server follow") {
		t.Fatal(said)
	}
	q := newSpare(t, "127.0.0.1:0")
	err := n.restore(q)
	fails(t, err, "The network is back already, on a new server at "+p.claim.Servers[0].Addr+". founder signed for it")
	n.ok(dispatch(t.Context(), "server", []string{"follow", "--yes"}))
	if s := n.admin(); !slices.Equal(s.log.Servers(), p.claim.Servers) {
		t.Fatal(s.log.Servers())
	}

	// Somebody with a change that this new server lacks is told of it as well.
	s := &session{dir: node.Dir(mine)}
	n.ok(s.dir.Load(adminFile, &s.adminState))
	l, err := readHistory(t, file, s.Network)
	n.ok(err)
	key := ed25519.NewKeyFromSeed(s.Seed)
	for i := range 3 {
		e, err := l.SignInvite(key, trust.Invite{Key: trust.Key{byte(i + 1)}, Uses: 1, Expires: time.Now().Unix() + 60})
		n.ok(err)
		n.ok(l.Append(e))
	}
	n.ok(s.dir.Save(adminLog, l.Since(0)))
	t.Setenv("KNOCK_ADMIN_DIR", mine)
	fails(t, n.restore(q), "has this network with another history")
}

// Three servers: what to do depends on how many are left.
func TestRestoreWhileSomeServersAreLeft(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	s := n.admin()
	a, b := newSpare(t, "127.0.0.1:0"), newSpare(t, "127.0.0.1:0")
	l, err := trust.Load(s.Network, s.log.Since(0))
	n.ok(err)
	e, err := l.SignServers(s.key, slices.Concat(n.link.Servers, a.claim.Servers, b.claim.Servers))
	n.ok(err)
	n.ok(l.Append(e))
	n.ok(s.dir.Save(adminLog, l.Since(0)))
	p := newSpare(t, "127.0.0.1:0")
	err = n.restore(p)
	fails(t, err, "nothing is lost")
	if strings.Contains(err.Error(), "take-over") {
		t.Fatal(err)
	}
	n.lose()
	a.silence()
	fails(t, n.restore(p), "--take-over")
}

// Only a lost server is a reason to bring the network back.
func TestNoAdviceToRestoreForOtherErrors(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	s := n.admin()
	lie := func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/log" {
			return false
		}
		json.NewEncoder(w).Encode(m{"entries": []trust.Signed{{Payload: []byte("{}"), Sig: []byte("x")}}})
		return true
	}
	n.lie.Store(&lie)
	_, err := open(t.Context())
	fails(t, err, "invalid")
	n.honest()
	lock := filepath.Join(string(s.dir), "log.lock")
	n.ok(os.Remove(lock))
	n.ok(os.Mkdir(lock, 0o700))
	_, local := open(t.Context())
	for _, err := range []error{err, local} {
		if err == nil || strings.Contains(err.Error(), "restore") || errors.As(err, new(*noServer)) {
			t.Errorf("got %v", err)
		}
	}
}

// A device that holds an invite can add others to an old copy, and so make the
// longest history of all. What honest devices said shows it.
func TestForgedHistoryIsNoticed(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	inv := n.inviting()
	old := n.admin().log
	n.joins(inv, "honest")
	real := n.admin().log
	file := write(t, n.forged(old, inv, 2).Since(0))
	dir, err := adminDir()
	n.ok(err)
	n.ok(dir.Save(adminLog, old.Since(0)))
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	n.device(node.Status{ID: old.ID(), Entries: old.Len(), Head: old.Head(), Peers: []node.PeerStatus{{Name: "nas", Entries: uint64(real.Len()), Head: real.Head()}}})
	fails(t, n.restore(p, "--from", file), "another change in the place of one in this copy, by what they said: nas.")
	// One that is in another network has no say.
	n.device(node.Status{ID: trust.Hash{1}, Entries: 99})
	if said := heard(t, func() { n.ok(n.restore(p, "--from", file)) }); !strings.Contains(said, "No running device of this network") {
		t.Fatal(said)
	}
}

// A file that the server contradicts leaves nothing behind.
func TestForgedHistoryLeavesNothingBehind(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	kit, inv := n.kit(), n.inviting()
	old := n.admin().log
	file := write(t, n.forged(old, inv, 2).Since(0))
	n.joins(inv, "laptop")
	mine, dir := os.Getenv("KNOCK_ADMIN_DIR"), t.TempDir()
	t.Setenv("KNOCK_ADMIN_DIR", dir)
	if err := dispatch(t.Context(), "recover", []string{kit, "--from", file}); err == nil || strings.Contains(err.Error(), "server restore") {
		t.Fatal(err)
	}
	for _, f := range []string{adminFile, adminLog} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Error(f, "was left behind")
		}
	}
	n.ok(dispatch(t.Context(), "recover", []string{kit}))

	// Nor does a restore with it that is given up.
	t.Setenv("KNOCK_ADMIN_DIR", mine)
	n.ok(node.Dir(mine).Save(adminLog, old.Since(0)))
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	p.cutOff(false)
	fails(t, n.restore(p, "--from", file), "Run the same command again")
	n.honest()
	n.ok(dispatch(t.Context(), "retry", []string{"--give-up", "--yes"}))
	n.admin()
}

// The servers said no to the kit's key. That is no reason to go without them.
func TestRecoverWithARemovedKey(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	kit, file := n.kit(), filepath.Join(t.TempDir(), "h.json")
	n.ok(dispatch(t.Context(), "history", []string{"save", file}))
	s := n.admin()
	n.ok(s.submit(t.Context(), func(l *trust.Log) (trust.Signed, error) {
		a := l.Admins()
		return l.SignRemoveAdmin(s.key, a[slices.IndexFunc(a, func(x trust.Admin) bool { return x.Name == "founder-2" })].Key)
	}))
	dir := t.TempDir()
	t.Setenv("KNOCK_ADMIN_DIR", dir)
	for want, args := range map[string][]string{"was not accepted": {kit}, "no longer accept": {kit, "--from", file}} {
		err := dispatch(t.Context(), "recover", args)
		fails(t, err, want)
		if strings.Contains(err.Error(), "--from") || strings.Contains(err.Error(), "restore") {
			t.Error("bad advice:", err)
		}
		if _, err := os.Stat(filepath.Join(dir, adminFile)); err == nil {
			t.Error("a key was left behind")
		}
	}
}

// Finishing on the first new server does not settle what was signed for the
// second. Otherwise this computer would sign another entry in its place.
func TestFinishingOnAnEarlierServer(t *testing.T) {
	for _, both := range []bool{false, true} {
		alone(t)
		n := newTestNet(t)
		n.enroll("laptop")
		n.admin()
		n.lose()
		p, q := newSpare(t, "127.0.0.1:0"), newSpare(t, "127.0.0.1:0")
		p.cutOff(true)
		fails(t, n.restore(p), "Run the same command again")
		p.silence()
		q.cutOff(both)
		fails(t, n.restore(q), "Run the same command again")
		if !both {
			q.silence()
		}
		p.back()
		var err error
		said := heard(t, func() { err = n.restore(p) })
		second := q.claim.Servers[0].Addr
		fails(t, err, "began to bring the network back on the server at "+second)
		if k := kept(t); !slices.Equal(k, []string{restoreFile}) || strings.Contains(said, "But "+second+" answers as well") != both {
			t.Fatal(both, k, said)
		}
		s := n.admin()
		fails(t, s.submit(t.Context(), s.grouping("laptop", "office")), second)
		n.ok(dispatch(t.Context(), "retry", []string{"--give-up", "--yes"}))
		n.ok(s.submit(t.Context(), s.grouping("laptop", "office")))
	}
}

// If the network went on from there, the second one is out, and a person has to
// make sure that it is off.
func TestFinishingOnAServerThatWentOn(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	inv := n.inviting()
	n.admin()
	n.lose()
	p, q := newSpare(t, "127.0.0.1:0"), newSpare(t, "127.0.0.1:0")
	p.cutOff(true)
	fails(t, n.restore(p), "Run the same command again")
	p.silence()
	q.cutOff(false)
	fails(t, n.restore(q), "Run the same command again")
	q.silence()
	p.back()
	inv.Servers = p.claim.Servers
	n.joins(inv, "phone")
	// Only the second one: nobody is to switch off the server of the network.
	want := "on the server at " + q.claim.Servers[0].Addr + ", and the network went on without it."
	said := heard(t, func() { n.ok(n.restore(p)) })
	if !strings.Contains(said, want) || !strings.Contains(said, "'knk retry --give-up'") {
		t.Fatal(said)
	}
	n.dash = &dash{host: "127.0.0.1:1", token: "TOKEN"}
	if r := n.state().Restoring; r == nil || !r.Lost || !strings.Contains(r.Says, want) {
		t.Fatalf("%+v", r)
	}
	// It may also be made part of the network, and then there is nothing to do.
	q.back()
	n.ok(dispatch(t.Context(), "server", []string{"add", "--yes", q.claim.String()}))
	if r := n.state().Restoring; r != nil {
		t.Fatalf("%+v", r)
	}
	n.ok(dispatch(t.Context(), "retry", nil))
}

func TestWhichServersToSwitchOff(t *testing.T) {
	at := func(addr string, k byte) trust.Server { return trust.Server{Addr: addr, Key: trust.Key{k}} }
	a, b, c := at("a:1", 1), at("b:1", 2), at("c:1", 3)
	for want, x := range map[string]comeback{
		"on the server at c:1, and":                                 {Tried: []trust.Server{a}, Server: c, now: []trust.Server{a}},
		"on the servers at a:1 and c:1, and":                        {Tried: []trust.Server{a, b}, Server: c, now: []trust.Server{b}},
		"on the server at a:1 (not the one that is there now), and": {Server: a, now: []trust.Server{at("a:1", 4)}},
	} {
		if said := x.left(); !strings.Contains(said, want) {
			t.Error(said)
		}
	}
}

// Nor does the link of a server that the network has anyway.
func TestTheLinkOfAServerInUse(t *testing.T) {
	alone(t)
	first := newSpare(t, "127.0.0.1:0")
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	n := &testNet{T: t}
	n.ok(dispatch(t.Context(), "create", []string{first.claim.String()}))
	n.admin()
	first.silence()
	p := newSpare(t, "127.0.0.1:0")
	n.ok(n.restore(p))
	p.silence()
	q := newSpare(t, "127.0.0.1:0")
	q.cutOff(false)
	fails(t, n.restore(q), "Run the same command again")
	p.back()
	fails(t, n.restore(p), q.claim.Servers[0].Addr)
	if k := kept(t); !slices.Equal(k, []string{restoreFile}) {
		t.Fatal("kept:", k)
	}
	n.ok(dispatch(t.Context(), "retry", []string{"--give-up", "--yes"}))
	if said := heard(t, func() { fails(t, n.restore(p), "part of the network already") }); strings.Contains(said, "witch it off") {
		t.Fatal(said)
	}
}

// It is too late to refuse when the new server has everything, but not to say
// that the old one is back.
func TestFinishingWhileTheOldServerIsBack(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.admin()
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	p.cutOff(true)
	fails(t, n.restore(p), "Run the same command again")
	n.honest()
	said := heard(t, func() { n.ok(n.restore(p)) })
	if !strings.Contains(said, "But "+n.link.Servers[0].Addr+" answers as well") {
		t.Fatal(said)
	}
}

// If there were several, each one is named.
func TestFinishingWhileOldServersAreBack(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	s := n.admin()
	second := newSpare(t, "127.0.0.1:0")
	l, err := trust.Load(s.Network, s.log.Since(0))
	n.ok(err)
	e, err := l.SignServers(s.key, slices.Concat(n.link.Servers, second.claim.Servers))
	n.ok(err)
	n.ok(l.Append(e))
	n.ok(s.dir.Save(adminLog, l.Since(0)))
	n.lose()
	second.silence()
	p := newSpare(t, "127.0.0.1:0")
	p.cutOff(true)
	fails(t, n.restore(p), "Run the same command again")
	n.honest()
	second.back()
	said := heard(t, func() { n.ok(n.restore(p)) })
	for _, x := range slices.Concat(n.link.Servers, second.claim.Servers) {
		if !strings.Contains(said, "But "+x.Addr+" answers as well") {
			t.Fatal(said)
		}
	}
}

// What a change was signed on top of is saved with it. Nobody may have it but
// this computer, a moment later.
func TestRestoreHasWhatAChangeWasSignedOn(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	inv := n.inviting()
	s := n.admin()
	n.joins(inv, "phone")
	n.refuse(http.StatusServiceUnavailable)
	if err := s.submit(briefly(t), s.grouping("laptop", "office")); err == nil {
		t.Fatal("the change was made")
	}
	n.lose()
	n.ok(n.restore(newSpare(t, "127.0.0.1:0")))
	if s := n.admin(); len(s.log.Devices()) != 2 {
		t.Fatal(s.log.Devices())
	}
}

// The new server is where the old one was, and was signed for under a name.
func TestRestoredAlreadyUnderAnotherName(t *testing.T) {
	alone(t)
	first := newSpare(t, "127.0.0.1:0")
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	n := &testNet{T: t}
	n.ok(dispatch(t.Context(), "create", []string{first.claim.String()}))
	kit, file := n.kit(), filepath.Join(t.TempDir(), "h.json")
	n.ok(dispatch(t.Context(), "history", []string{"save", file}))
	first.h.Close()
	p := newSpare(t, first.claim.Servers[0].Addr)
	named := &spare{claim: p.claim}
	named.claim.Servers = []trust.Server{{Addr: strings.Replace(p.claim.Servers[0].Addr, "127.0.0.1", "localhost", 1), Key: p.claim.Servers[0].Key}}
	n.ok(n.restore(named))
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	n.ok(dispatch(t.Context(), "recover", []string{kit, "--from", file}))
	err := n.restore(newSpare(t, "127.0.0.1:0"))
	fails(t, err, "signed for it under the address "+named.claim.Servers[0].Addr)
	// From a copy that has gone on since, it is not clear what that server is.
	s, err2 := load()
	n.ok(err2)
	l, err2 := trust.Load(s.Network, s.log.Since(0))
	n.ok(err2)
	for i := range 2 {
		e, err := l.SignInvite(s.key, trust.Invite{Key: trust.Key{byte(i + 1)}, Uses: 1, Expires: time.Now().Unix() + 60})
		n.ok(err)
		n.ok(l.Append(e))
	}
	fails(t, n.restore(newSpare(t, "127.0.0.1:0"), "--from", write(t, l.Since(0))), "has this network or had it")
	// What it says to run does it.
	n.ok(dispatch(t.Context(), "server", []string{"follow", asTold(t, err), "--yes"}))
	if s := n.admin(); !slices.Equal(s.log.Servers(), named.claim.Servers) {
		t.Fatal(s.log.Servers())
	}
}

// asTold is the link in the command that err says to run.
func asTold(t *testing.T, err error) string {
	t.Helper()
	_, rest, ok := strings.Cut(err.Error(), "knk server follow ")
	if !ok {
		t.Fatal("no command in:", err)
	}
	return strings.Fields(rest)[0]
}

// A copy is no good if it contradicts what the old server said in the meantime,
// however long it is. Nor if the device here has heard of something by now.
func TestRestoreLooksAtCopiesAgain(t *testing.T) {
	for _, what := range []string{"a change", "the device"} {
		t.Run(what, func(t *testing.T) {
			alone(t)
			n := newTestNet(t)
			n.enroll("laptop")
			inv := n.inviting()
			s := n.admin()
			file := write(t, n.forged(s.log, inv, 4).Since(0))
			n.lose()
			q := newSpare(t, "127.0.0.1:0")
			once := false
			meanwhile := func(w http.ResponseWriter, r *http.Request) bool {
				if !once {
					once = true
					if what == "a change" {
						n.honest()
						x := n.admin()
						n.ok(x.submit(t.Context(), x.grouping("laptop", "office")))
						n.lose()
					} else {
						n.device(node.Status{ID: s.Network, Entries: 99})
					}
				}
				return false
			}
			q.lie.Store(&meanwhile)
			types(t, "y\n")
			fails(t, dispatch(t.Context(), "server", []string{"restore", q.claim.String(), "--from", file}), "something changed while this waited")
			if k := kept(t); len(k) > 0 {
				t.Fatal("signed all the same:", k)
			}
		})
	}
}

// A device here that was away as well knows of nothing newer, and that says
// little.
func TestRestoreSaysThatTheDeviceMayNotKnow(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	s := n.admin()
	n.device(node.Status{ID: s.Network, Entries: s.log.Len(), Head: s.log.Head()})
	n.lose()
	said := heard(t, func() { n.ok(n.restore(newSpare(t, "127.0.0.1:0"))) })
	if !strings.Contains(said, "heard of nothing newer. It may have been off") || !strings.Contains(said, "knk history save") {
		t.Fatal(said)
	}
}

// A server that somebody took over says no to everything. It cannot keep an
// admin from giving up a change, or the kit from being used.
func TestAServerThatWasTakenOver(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	s := n.admin()
	kit, file := n.kit(), filepath.Join(t.TempDir(), "h.json")
	n.ok(dispatch(t.Context(), "history", []string{"save", file}))
	n.refuse(http.StatusServiceUnavailable)
	if err := s.submit(briefly(t), s.grouping("laptop", "office")); err == nil {
		t.Fatal("the change was made")
	}
	no := func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":"no"}`)
		return true
	}
	n.lie.Store(&no)
	n.ok(dispatch(t.Context(), "retry", []string{"--give-up", "--yes"}))
	if k := kept(t); len(k) > 0 {
		t.Fatal("kept:", k)
	}
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	fails(t, dispatch(t.Context(), "recover", []string{kit, "--from", file}), "add --anyway")
	n.ok(dispatch(t.Context(), "recover", []string{kit, "--from", file, "--anyway"}))
	p := newSpare(t, "127.0.0.1:0")
	fails(t, n.restore(p), "start knk again on each device")
	n.ok(n.restore(p, "--anyway"))
}

// Two copies contradict each other, and the false one is on this computer.
func TestTheFalseCopyIsHere(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	inv := n.inviting()
	s := n.admin()
	forged := n.forged(s.log, inv, 2)
	n.joins(inv, "phone")
	real := n.admin().log
	file := write(t, real.Since(0))
	n.lose()
	p := newSpare(t, "127.0.0.1:0")

	n.ok(s.dir.Save(adminLog, forged.Since(0)))
	path := filepath.Join(string(s.dir), adminLog)
	fails(t, n.restore(p, "--from", file, "--anyway"), "move "+path+" away")
	n.ok(os.Rename(path, path+".false"))

	// The device on this computer has a false one too.
	dir := node.Dir(t.TempDir())
	n.ok(dir.SaveLog(forged))
	t.Setenv("KNOCK_STATE_DIR", string(dir))
	fails(t, n.restore(p, "--from", file), "the device on this computer contradict each other")
	n.ok(s.dir.Save(adminLog, real.Since(0)))
	fails(t, n.restore(p), "move "+path+" away")
	n.ok(n.restore(p, "--from", file, "--anyway"))
	if s := n.admin(); !s.log.Contains(real.Head()) {
		t.Fatal("another history is back")
	}
}

// A new server refuses an entry from the future, and the list would have to
// come after it. So nothing may be signed.
func TestRestoreOfAHistoryFromTheFuture(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	inv := n.inviting()
	s := n.admin()
	n.lose()
	l := n.forged(s.log, inv, 1)
	e := l.Since(l.Len() - 1)[0]
	_, at, err := trust.EntrySigner(e)
	n.ok(err)
	text := strings.Replace(string(e.Payload), fmt.Sprintf(`"time":%d`, at.Unix()), fmt.Sprintf(`"time":%d`, at.Unix()+3000), 1)
	if text == string(e.Payload) {
		t.Fatal("the test did not change the time")
	}
	e = trust.Signed{Payload: []byte(text), Sig: ed25519.Sign(ed25519.NewKeyFromSeed(inv.Secret[:]), []byte("knock-knock/entry/v1\x00"+text))}
	file := write(t, append(s.log.Since(0), e))
	fails(t, n.restore(newSpare(t, "127.0.0.1:0"), "--from", file), "which is still to come: Added forged-0")
	if k := kept(t); len(k) > 0 {
		t.Fatal("signed all the same:", k)
	}
}

// Somebody gives a change up while it goes into the history.
func TestGivingUpAChangeThatIsBeingRestored(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	s := n.admin()
	k := n.refuse(http.StatusServiceUnavailable)
	if err := s.submit(briefly(t), s.grouping("laptop", "office")); err == nil {
		t.Fatal("the change was made")
	}
	n.lose()
	other, err := load()
	n.ok(err)
	said := make(chan error, 1)
	p := newSpare(t, "127.0.0.1:0")
	types(t, "y\n")
	// After the question, and with the lock, it looks for the old server again.
	looks := 0
	n.seen = func() {
		if looks++; looks == 2 {
			go func() {
				_, err := other.retry(t.Context(), true, trust.EntryHash(k.kept[0]))
				said <- err
			}()
			time.Sleep(300 * time.Millisecond)
		}
	}
	p.cutOff(false)
	fails(t, dispatch(t.Context(), "server", []string{"restore", p.claim.String()}), "Run the same command again")
	fails(t, <-said, "look again")
	if k := kept(t); len(k) != 2 {
		t.Fatal("kept:", k)
	}
}

func TestCtrlCWhileItLooksAgain(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.admin()
	n.lose()
	p := newSpare(t, "127.0.0.1:0")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	looks := 0
	n.seen = func() {
		if looks++; looks == 2 {
			cancel()
		}
	}
	types(t, "y\n")
	if err := dispatch(ctx, "server", []string{"restore", p.claim.String()}); err == nil || looks != 2 {
		t.Fatal(err, looks)
	}
	if k := kept(t); len(k) > 0 {
		t.Fatal("signed after Ctrl-C:", k)
	}
}

// One of two servers can be enough to go on. Then nothing is lost, whatever the
// numbers say.
func TestRestoreWhileOneOfTwoWorks(t *testing.T) {
	alone(t)
	n := newNetwork(t)
	s := n.admin()
	n.ok(s.submit(t.Context(), func(l *trust.Log) (trust.Signed, error) {
		return l.SignServers(s.key, append(s.servers(), trust.Server{Addr: "127.0.0.1:1", Key: trust.Key{7}}))
	}))
	err := n.restore(newSpare(t, "127.0.0.1:0"))
	fails(t, err, "nothing is lost")
	if strings.Contains(err.Error(), "take-over") {
		t.Fatal(err)
	}
}

// A newer copy shows that a change was made which nobody confirmed here.
func TestRestoreSaysWhatWasMadeAfterAll(t *testing.T) {
	alone(t)
	n := newTestNet(t)
	n.enroll("laptop")
	s := n.admin()
	k := n.refuse(http.StatusServiceUnavailable)
	if err := s.submit(briefly(t), s.grouping("laptop", "office")); err == nil {
		t.Fatal("the change was made")
	}
	l, err := trust.Load(s.Network, s.log.Since(0))
	n.ok(err)
	n.ok(l.Append(k.kept[0]))
	n.lose()
	said := heard(t, func() { n.ok(n.restore(newSpare(t, "127.0.0.1:0"), "--from", write(t, l.Since(0)))) })
	if !strings.Contains(said, "An earlier change is made now: Put laptop in @office") || len(kept(t)) > 0 {
		t.Fatal(said, kept(t))
	}
}
