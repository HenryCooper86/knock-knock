package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// lost is the history of a network whose servers are gone, as an admin has it.
func lost(t *testing.T, admin ed25519.PrivateKey, began time.Time, invites int) *trust.Log {
	t.Helper()
	l, err := trust.CreateAt(admin, "home", netip.MustParsePrefix("100.80.0.0/16"), began)
	if err != nil {
		t.Fatal(err)
	}
	for range invites {
		add(t, l)(l.SignInvite(admin, trust.Invite{Key: trust.PublicKey(trust.NewSigningKey()), Uses: 1, Expires: time.Now().Unix() + 7200}))
	}
	return l
}

func add(t *testing.T, l *trust.Log) func(trust.Signed, error) {
	return func(e trust.Signed, err error) {
		t.Helper()
		if err == nil {
			err = l.Append(e)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func (f *fixture) self() trust.Server { return trust.Server{Addr: f.addr, Key: f.srv.Key()} }

func (f *fixture) code() trust.Key { c, _ := f.srv.ClaimCode(); return c }

func TestRestore(t *testing.T) {
	t.Parallel()
	f := start(t)
	f.log = lost(t, f.admin, time.Now(), 5)
	dev := trust.NewSigningKey()
	req, err := trust.SignJoin(dev, trust.JoinRequest{Network: f.log.ID(), Name: "a", WireGuard: trust.Key{1}})
	f.ok(err)
	add(t, f.log)(f.log.SignDevice(f.admin, req))
	add(t, f.log)(f.log.SignServers(f.admin, []trust.Server{f.self()}))
	f.ok(f.as(f.admin).Restore(t.Context(), f.code(), f.log))

	same := func() {
		t.Helper()
		all, err := f.fetch(dev, 0)
		f.ok(err)
		if l, err := trust.Load(f.log.ID(), all); err != nil || l.Head() != f.log.Head() {
			t.Fatal("the server has another history:", err)
		}
	}
	same()
	// Again is harmless, for who did not hear the first answer. But only then.
	f.ok(f.as(f.admin).Restore(t.Context(), f.code(), f.log))
	other := lost(t, f.admin, time.Now(), 0)
	add(t, other)(other.SignServers(f.admin, []trust.Server{f.self()}))
	f.status(f.as(f.admin).Restore(t.Context(), f.code(), other), 409)
	f.status(f.as(dev).Restore(t.Context(), f.code(), f.log), 409)
	same()
	// The network goes on, also after a restart.
	f.device("b", 2)
	same()
	f.stop()
	f.run()
	f.device("c", 3)
	same()
	if _, open := f.srv.ClaimCode(); open {
		t.Fatal("the server can be claimed again")
	}
}

func TestRestoreRefuses(t *testing.T) {
	t.Parallel()
	f := start(t)
	now := time.Now()
	stranger := trust.NewSigningKey()
	gone := trust.Server{Addr: "127.0.0.1:1", Key: trust.Key{7}}
	good := lost(t, f.admin, now, 3)
	unlisted, err := trust.Load(good.ID(), good.Since(0))
	f.ok(err)
	add(t, good)(good.SignServers(f.admin, []trust.Server{f.self()}))
	build := func(began time.Time, change func(l *trust.Log)) *trust.Log {
		l := lost(t, f.admin, began, 1)
		change(l)
		return l
	}
	foreign := lost(t, stranger, now, 3).Since(0)

	// send is Restore with any entries, also ones that are no history.
	send := func(k ed25519.PrivateKey, code trust.Key, all []trust.Signed, network, head trust.Hash) error {
		if err := f.page(k, api.RestoreRequest{Code: code, Network: network, Head: head, Entries: all[:1]}); err != nil {
			return err
		}
		return f.page(k, api.RestoreRequest{Code: code, Network: network, Head: head, From: 1, Entries: all[1:]})
	}
	with := func(i int, e ...trust.Signed) []trust.Signed {
		all := good.Since(0)
		return append(append(all[:i:i], e...), all[i+1:]...)
	}
	changed := good.Since(2)[0]
	changed.Payload = []byte(strings.Replace(string(changed.Payload), `"uses":1`, `"uses":9`, 1))
	if string(changed.Payload) == string(good.Since(2)[0].Payload) {
		t.Fatal("nothing was changed")
	}
	whole := func(l *trust.Log) func() error {
		return func() error { return f.as(f.admin).Restore(t.Context(), f.code(), l) }
	}
	for name, c := range map[string]struct {
		do     func() error
		status int
		want   string
	}{
		"wrong code":     {func() error { return f.as(f.admin).Restore(t.Context(), trust.Key{1}, good) }, 403, "wrong claim code"},
		"not the signer": {func() error { return f.as(stranger).Restore(t.Context(), f.code(), good) }, 403, "signed by the caller"},
		"no list":        {whole(unlisted), 400, "does not end with a list"},
		"an old list": {whole(build(now, func(l *trust.Log) {
			add(t, l)(l.SignServers(f.admin, []trust.Server{f.self()}))
			add(t, l)(l.SignInvite(f.admin, trust.Invite{Key: trust.Key{5}, Uses: 1, Expires: now.Unix() + 60}))
		})), 400, "does not end with a list"},
		"another server": {whole(build(now, func(l *trust.Log) { add(t, l)(l.SignServers(f.admin, []trust.Server{gone})) })), 400, "has this one alone"},
		"two servers": {whole(build(now, func(l *trust.Log) {
			add(t, l)(l.SignServers(f.admin, []trust.Server{f.self(), gone}))
		})), 400, "has this one alone"},
		"from the future": {whole(build(now.Add(time.Hour), func(l *trust.Log) {
			add(t, l)(l.SignServers(f.admin, []trust.Server{f.self()}))
		})), 400, "your clock"},
		"a changed entry":  {func() error { return send(f.admin, f.code(), with(2, changed), good.ID(), good.Head()) }, 400, "signature"},
		"a missing entry":  {func() error { return send(f.admin, f.code(), with(2), good.ID(), good.Head()) }, 400, "entry 2"},
		"a foreign entry":  {func() error { return send(f.admin, f.code(), with(2, foreign[2]), good.ID(), good.Head()) }, 400, "entry 2"},
		"another network":  {func() error { return send(f.admin, f.code(), good.Since(0), trust.Hash{1}, good.Head()) }, 400, ""},
		"another's first":  {func() error { return send(f.admin, f.code(), with(0, foreign[0]), good.ID(), good.Head()) }, 400, ""},
		"nothing in it":    {func() error { return send(f.admin, f.code(), good.Since(0)[:1], good.ID(), good.Head()) }, 400, "malformed"},
		"a part in middle": {func() error { return sendFrom(f, good, 2) }, 409, "start again"},
	} {
		err := c.do()
		if !api.IsStatus(err, c.status) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if _, open := f.srv.ClaimCode(); !open {
			t.Fatalf("%s: the server has a network now", name)
		}
	}
	// None of it is there after a restart, and the server can still be used.
	f.stop()
	f.run()
	if _, open := f.srv.ClaimCode(); !open {
		t.Fatal("something was kept")
	}
	// An interrupted one is no obstacle.
	f.ok(f.page(f.admin, api.RestoreRequest{Code: f.code(), Network: good.ID(), Head: good.Head(), Entries: good.Since(0)[:1]}))
	f.ok(f.as(f.admin).Restore(t.Context(), f.code(), good))
}

func sendFrom(f *fixture, l *trust.Log, from int) error {
	return f.page(f.admin, api.RestoreRequest{Code: f.code(), Network: l.ID(), Head: l.Head(), From: from, Entries: l.Since(from)})
}

// page sends one part of a history, whatever is in it.
func (f *fixture) page(k ed25519.PrivateKey, in api.RestoreRequest) error {
	cfg, err := transport.ClientConfig(k, f.srv.Key())
	f.ok(err)
	tr := transport.HTTP(cfg)
	defer tr.CloseIdleConnections()
	b, err := json.Marshal(in)
	f.ok(err)
	resp, err := (&http.Client{Transport: tr}).Post("https://"+f.addr+"/v1/restore", "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var e api.Error
	f.ok(json.NewDecoder(resp.Body).Decode(&e))
	e.Status = resp.StatusCode
	return &e
}

// Only who has shown the claim code may send much at once.
func TestRestoreReadsLittleFromStrangers(t *testing.T) {
	t.Parallel()
	f := start(t)
	l := lost(t, f.admin, time.Now(), 400)
	add(t, l)(l.SignServers(f.admin, []trust.Server{f.self()}))
	first := api.RestoreRequest{Code: f.code(), Network: l.ID(), Head: l.Head(), Entries: l.Since(0)[:1]}
	rest := first
	rest.From, rest.Entries = 1, l.Since(1)
	short := func(err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "malformed") && !strings.Contains(err.Error(), "large") {
			t.Fatal("a long request was read:", err)
		}
	}
	short(f.page(f.admin, rest))
	f.ok(f.page(f.admin, first))
	short(f.page(trust.NewSigningKey(), rest)) // not who has shown the code
	f.ok(f.page(f.admin, rest))
}

func TestRestoreLongHistory(t *testing.T) {
	t.Parallel()
	f := start(t)
	l := lost(t, f.admin, time.Now(), 5000)
	add(t, l)(l.SignServers(f.admin, []trust.Server{f.self()}))
	stats := f.srv.db.Stats()
	before, began := stats.TxStats.GetWrite(), time.Now()
	f.ok(f.as(f.admin).Restore(t.Context(), f.code(), l))
	stats = f.srv.db.Stats()
	writes := stats.TxStats.GetWrite() - before
	t.Logf("%d entries, %d writes, %v", l.Len(), writes, time.Since(began).Round(time.Millisecond))
	// On a slow disk, one at a time takes longer than the caller waits.
	if writes > int64(l.Len()) {
		t.Errorf("%d writes to the disk for %d entries: they are not stored together", writes, l.Len())
	}
	if all, err := f.fetch(f.admin, 0); err != nil || len(all) != l.Len() {
		t.Fatalf("%d of %d entries: %v", len(all), l.Len(), err)
	}
}

// A server that has stored the history and cannot start does not say that all
// is well when it is asked again. Once it can start, the same history works, and
// so does another one.
func TestRestoreThatCannotStart(t *testing.T) {
	for _, same := range []bool{true, false} {
		t.Run(fmt.Sprintf("same history %v", same), func(t *testing.T) {
			t.Parallel()
			f := start(t)
			l := lost(t, f.admin, time.Now(), 5)
			add(t, l)(l.SignServers(f.admin, []trust.Server{f.self()}))
			f.ok(os.RemoveAll(snapshots(f.path)))
			f.ok(os.WriteFile(snapshots(f.path), nil, 0o600))
			for range 2 {
				if err := f.as(f.admin).Restore(t.Context(), f.code(), l); err == nil {
					t.Fatal("a server that did not start said that it did")
				}
			}
			f.ok(os.Remove(snapshots(f.path)))
			if !same { // shorter, and with another admin
				f.admin = trust.NewSigningKey()
				l = lost(t, f.admin, time.Now(), 1)
				add(t, l)(l.SignServers(f.admin, []trust.Server{f.self()}))
			}
			f.ok(f.as(f.admin).Restore(t.Context(), f.code(), l))
			f.stop()
			f.run()
			if all, err := f.fetch(f.admin, 0); err != nil || len(all) != l.Len() {
				t.Fatalf("%d of %d entries: %v", len(all), l.Len(), err)
			}
		})
	}
}

// What an earlier try left behind must not keep the history from servers that
// are added later: they get it from Raft.
func TestRestoreAfterAFailedEnlist(t *testing.T) {
	t.Parallel()
	f := start(t)
	other := lost(t, f.admin, time.Now(), 9)
	gone := trust.Server{Addr: "127.0.0.1:1", Key: trust.Key{7}}
	add(t, other)(other.SignServers(f.admin, []trust.Server{gone, f.self()}))
	f.ok(os.RemoveAll(snapshots(f.path)))
	f.ok(os.WriteFile(snapshots(f.path), nil, 0o600))
	if err := f.as(f.admin).Enlist(t.Context(), f.code(), other.Since(0)[0], other.ServersEntry()); err == nil {
		t.Fatal("a server that did not start said that it did")
	}
	f.ok(os.Remove(snapshots(f.path)))
	f.admin = trust.NewSigningKey()
	f.log = lost(t, f.admin, time.Now(), 5)
	add(t, f.log)(f.log.SignServers(f.admin, []trust.Server{f.self()}))
	f.ok(f.as(f.admin).Restore(t.Context(), f.code(), f.log))
	if f.srv.isPeer(gone.Key) {
		t.Fatal("it still listens to a server of the other network")
	}

	second := &fixture{T: t, path: filepath.Join(t.TempDir(), "s.db"), admin: f.admin}
	second.run()
	t.Cleanup(func() { second.stop() })
	e, err := f.log.SignServers(f.admin, []trust.Server{f.self(), second.self()})
	f.ok(err)
	f.ok(second.as(f.admin).Enlist(t.Context(), second.code(), f.log.Since(0)[0], e))
	f.submit(e, nil)
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		second.srv.mu.Lock()
		n := 0
		if second.srv.log != nil {
			n = second.srv.log.Len()
		}
		second.srv.mu.Unlock()
		if n == f.log.Len() {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the second server has %d of %d entries", n, f.log.Len())
		}
	}
}

func TestClockOfARepeatedRestore(t *testing.T) {
	for ahead, ok := range map[time.Duration]bool{-time.Hour: true, 0: true, time.Hour: false} {
		if err := checkAhead(time.Now().Add(ahead)); (err == nil) != ok {
			t.Errorf("signed %v ahead: %v", ahead, err)
		}
	}
}

func TestIntroduction(t *testing.T) {
	t.Parallel()
	f := start(t)
	ask := func(network trust.Hash, key trust.Key) (api.IntroductionResponse, trust.Server, error) {
		return api.Introduction(t.Context(), trust.Server{Addr: f.addr, Key: key}, network)
	}
	_, _, err := ask(trust.Hash{}, trust.Key{})
	f.status(err, 404)
	f.claim()
	_, _, err = ask(f.log.ID(), trust.Key{}) // it has no list yet, so it can show nothing
	f.status(err, 404)
	f.submit(f.log.SignServers(f.admin, []trust.Server{f.self()}))
	said, at, err := ask(f.log.ID(), trust.Key{})
	f.ok(err)
	if at != f.self() {
		t.Fatal("not the key that answered")
	}
	seq, list, err := trust.OpenServers(said.Genesis, said.Servers)
	if err != nil || int(seq) != f.log.Len()-1 || fmt.Sprint(list) != fmt.Sprint(f.log.Servers()) {
		t.Fatal(seq, list, err)
	}
	_, _, err = ask(f.log.ID(), at.Key)
	f.ok(err)
	if _, _, err = ask(f.log.ID(), trust.Key{1}); !errors.Is(err, transport.ErrOtherKey) {
		t.Fatal("asked somebody else:", err)
	}
	_, _, err = ask(trust.Hash{1}, trust.Key{})
	f.status(err, 404)

	// One that was removed has nothing to show any more.
	e, err := f.log.SignServers(f.admin, []trust.Server{{Addr: "127.0.0.1:1", Key: trust.Key{7}}})
	f.ok(err)
	f.srv.mu.Lock()
	err = f.srv.log.Append(e)
	f.srv.mu.Unlock()
	f.ok(err)
	_, _, err = ask(f.log.ID(), trust.Key{})
	f.status(err, 404)
}
