package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// keeper is a server that keeps every entry it is sent, whatever it answers.
type keeper struct {
	mu    sync.Mutex
	kept  []trust.Signed
	again []bool // whether each was marked as sent again
}

// refuse makes the network's server keep each entry and answer with status.
func (n *testNet) refuse(status int) *keeper {
	k := &keeper{}
	lie := func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/entries" {
			return false
		}
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		var in api.EntryRequest
		if json.Unmarshal(b, &in) == nil {
			k.mu.Lock()
			k.kept = append(k.kept, in.Entry)
			k.again = append(k.again, r.URL.Query().Has("again"))
			k.mu.Unlock()
		}
		if status == 0 {
			return false
		}
		w.WriteHeader(status)
		fmt.Fprint(w, `{"error":"no"}`)
		return true
	}
	n.lie.Store(&lie)
	return k
}

func (n *testNet) honest() { n.lie.Store(nil); n.gone.Store(false) }

// rivals returns a position for which k holds two different entries, or -1.
func (k *keeper) rivals() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	at := map[uint64]trust.Hash{}
	for _, e := range k.kept {
		seq, _ := trust.Peek(e)
		if h, ok := at[seq]; ok && h != trust.EntryHash(e) {
			return int(seq)
		}
		at[seq] = trust.EntryHash(e)
	}
	return -1
}

// briefly ends a command that would go on asking what became of its change.
func briefly(t *testing.T) context.Context {
	ctx, stop := context.WithTimeout(t.Context(), 400*time.Millisecond)
	t.Cleanup(stop)
	return ctx
}

// admin opens the network as a command does, from what was saved.
func (n *testNet) admin() *session {
	n.Helper()
	s, err := open(n.Context())
	n.ok(err)
	n.Cleanup(s.client.Close)
	return s
}

func (n *testNet) saved(want bool) {
	n.Helper()
	dir, err := adminDir()
	n.ok(err)
	if _, err := os.Stat(filepath.Join(string(dir), unsentFile)); (err == nil) != want {
		n.Fatalf("a change is held: %v, want %v", err == nil, want)
	}
}

type signs = func(*trust.Log) (trust.Signed, error)

func (s *session) grouping(name string, groups ...string) signs {
	return func(l *trust.Log) (trust.Signed, error) {
		for _, d := range l.Devices() {
			if d.Name == name {
				return l.SignSetGroups(s.key, d.Identity, groups)
			}
		}
		return trust.Signed{}, errors.New("no such device")
	}
}

func fails(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want %q", err, want)
	}
}

// Two entries for one position let a server show devices different histories.
// Whatever it answers, this computer must not hand it a second one.
func TestServerNeverGetsTwoEntriesForOnePosition(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	for _, status := range []int{400, 403, 409, 422, 500, 503} {
		k := n.refuse(status)
		for _, group := range []string{"servers", "guests"} {
			s := n.admin()
			if s.submit(briefly(t), s.grouping("nas", group)) == nil {
				t.Errorf("%d: a refused change passed for made", status)
			}
		}
		if len(k.kept) == 0 {
			t.Fatalf("%d: nothing was sent", status)
		}
		if seq := k.rivals(); seq >= 0 {
			t.Errorf("%d: the server holds two different entries for position %d", status, seq)
		}
		n.honest()
		_, err := n.admin().retry(t.Context(), true, trust.Hash{})
		n.ok(err)
	}
}

// The same change again is the same entry again, also in a later second.
func TestRepeatedChangeIsTheSameEntry(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	k := n.refuse(500)
	s := n.admin()
	fails(t, s.submit(briefly(t), s.grouping("nas", "servers")), "knk retry")
	n.saved(true)
	time.Sleep(1100 * time.Millisecond)
	honest := n.refuse(0)
	s = n.admin()
	n.ok(s.submit(t.Context(), s.grouping("nas", "servers")))
	n.saved(false)
	if trust.EntryHash(honest.kept[0]) != trust.EntryHash(k.kept[0]) || s.log.Head() != trust.EntryHash(k.kept[0]) {
		t.Error("another entry was signed for the same change")
	}
	n.ok(s.submit(t.Context(), s.grouping("nas", "guests")))
	n.saved(false)
	// A server takes an entry from long ago only if it is marked.
	if k.again[0] || !slices.Equal(honest.again, []bool{true, false}) {
		t.Errorf("marked as sent again: at first %v, then %v", k.again[0], honest.again)
	}
}

// Nothing is sent that nobody asks for now: the earlier change may be one that
// a person stopped because it was a mistake.
func TestEarlierChangeIsNotSentByItself(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	n.refuse(500)
	s := n.admin()
	fails(t, s.submit(briefly(t), s.grouping("nas", "servers")), "signed and may still be made")
	k := n.refuse(0)
	s = n.admin()
	before := s.log.Len()
	fails(t, s.submit(t.Context(), s.grouping("nas", "guests")), `"Put nas in @servers"`)
	fails(t, s.submit(t.Context(), s.grouping("nobody")), "an earlier change is not settled")
	if len(k.kept) != 0 || n.admin().log.Len() != before {
		t.Fatal("something was sent")
	}
	said, err := n.admin().retry(t.Context(), false, trust.Hash{})
	if n.ok(err); said != "It is made now: Put nas in @servers." {
		t.Error(said)
	}
	n.saved(false)
	if said, err = n.admin().retry(t.Context(), false, trust.Hash{}); err != nil || !strings.Contains(said, "No change is waiting") {
		t.Error(said, err)
	}
	s = n.admin()
	n.ok(s.submit(t.Context(), s.grouping("nas", "guests")))
}

func TestGivingUpAChange(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	n.refuse(500)
	s := n.admin()
	fails(t, s.submit(briefly(t), s.grouping("nas", "servers")), "knk retry")
	n.honest()
	n.ok(dispatch(t.Context(), "retry", []string{"--give-up", "--yes"}))
	n.saved(false)
	s = n.admin()
	n.ok(s.submit(t.Context(), s.grouping("nas", "guests")))
	if d := s.log.Devices()[0]; !slices.Equal(d.Groups, []string{"guests"}) {
		t.Errorf("got %v", d.Groups)
	}
}

// A server can say no and add the entry all the same. The log decides.
func TestRefusedButMade(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	for _, status := range []int{409, 500} {
		lie := func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/v1/entries" || n.lie.Load() == nil {
				return false
			}
			n.server.ServeHTTP(httptest.NewRecorder(), r)
			w.WriteHeader(status)
			return true
		}
		n.lie.Store(&lie)
		group := fmt.Sprintf("g%d", status)
		s := n.admin()
		err := s.submit(briefly(t), s.grouping("nas", group))
		if status == 409 { // the log is looked at again at once
			n.ok(err)
			n.saved(false)
		} else {
			fails(t, err, "knk retry")
			n.saved(true)
		}
		n.honest()
		s = n.admin()
		if d := s.log.Devices()[0]; !slices.Equal(d.Groups, []string{group}) {
			t.Fatalf("%d: got %v", status, d.Groups)
		}
		if status == 500 {
			said, err := s.retry(t.Context(), false, trust.Hash{})
			if n.ok(err); said != "It was made already: Put nas in @g500." {
				t.Error(said)
			}
			n.saved(false)
		}
		n.ok(s.submit(t.Context(), s.grouping("nas")))
	}
}

// An entry whose place was taken can never be made, so nothing waits for it.
func TestAnotherChangeCameFirst(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	for _, retry := range []bool{true, false} {
		var v struct{ Link string }
		n.must("invite", m{"uses": 1, "hours": 1}, &v)
		l, err := link.Parse(v.Link)
		n.ok(err)
		n.refuse(500)
		s := n.admin()
		fails(t, s.submit(briefly(t), s.grouping("nas", "servers")), "knk retry")
		n.honest()
		_, err = node.Join(t.Context(), node.Dir(t.TempDir()), l, fmt.Sprintf("laptop-%v", retry), -1, nil, nil)
		n.ok(err)
		s = n.admin()
		if retry {
			said, err := s.retry(t.Context(), false, trust.Hash{})
			if n.ok(err); !strings.Contains(said, "It was not made, because another change came first: Put nas in @servers.") {
				t.Error(said)
			}
			n.saved(false)
		}
		n.ok(s.submit(t.Context(), s.grouping("nas", "guests")))
		n.saved(false)
	}
}

// The entry is on the disk before it leaves, so a command that is killed at
// any moment leaves no entry that this computer does not know about.
func TestEntryIsSavedBeforeItIsSent(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	var before bool
	lie := func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/entries" {
			dir, _ := adminDir()
			_, err := os.Stat(filepath.Join(string(dir), unsentFile))
			before = err == nil
		}
		return false
	}
	n.lie.Store(&lie)
	s := n.admin()
	n.ok(s.submit(t.Context(), s.grouping("nas", "servers")))
	if !before {
		t.Error("sent before it was saved")
	}
	n.saved(false)
}

// What cannot be made is not signed into the servers' hands, or a mistake
// would stand in the way of everything after it.
func TestMistakesAreNotHeld(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	k := n.refuse(0)
	s := n.admin()
	fails(t, s.submit(t.Context(), func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(s.key, trust.Key{9}) }), "no such device")
	// A new server that does not take its claim link.
	wrong := newServer(t)
	wrong.Secret = trust.Key{1}
	fails(t, s.addServer(t.Context(), wrong), "wrong claim code")
	// A clock that is far off.
	late := func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Date", time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat))
		return false
	}
	n.lie.Store(&late)
	fails(t, s.submit(t.Context(), s.grouping("nas", "servers")), "correct it and retry")
	n.saved(false)
	if len(k.kept) != 0 {
		t.Error("something was sent")
	}
	n.honest()
	n.ok(s.submit(t.Context(), s.grouping("nas", "servers")))
}

// A kit is kept if the network may trust its key, and only then.
func TestKitOfAnUnsettledChange(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	s := n.admin()
	n.ok(os.Remove(kitHere(s.dir)))
	n.refuse(500)
	fails(t, s.submit(briefly(t), s.grouping("nas", "servers")), "knk retry")
	if _, err := s.makeKit(t.Context()); err == nil || kitHere(s.dir) != "" {
		t.Errorf("a kit for a key that was never sent: %v", err)
	}
	n.honest()
	_, err := n.admin().retry(t.Context(), true, trust.Hash{})
	n.ok(err)
	n.refuse(500)
	if _, err := s.makeKit(briefly(t)); err == nil || kitHere(s.dir) == "" {
		t.Errorf("no kit for a key that may have been added: %v", err)
	}
	n.honest()
	_, err = n.admin().retry(t.Context(), false, trust.Hash{})
	n.ok(err)
	if !slices.ContainsFunc(n.admin().log.Admins(), func(a trust.Admin) bool { return a.Name == "recovery" }) {
		t.Error("the kit's key was not added")
	}
}

// What another key signed here is not this key's to send or to wait for.
func TestEntryOfAnEarlierKey(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	s := n.admin()
	e, err := s.log.SignRevokeDevice(trust.NewSigningKey(), s.log.Devices()[0].Identity)
	n.ok(err)
	n.ok(s.dir.Save(unsentFile, e))
	n.ok(s.submit(t.Context(), s.grouping("nas", "servers")))
	n.saved(false)
}

// Someone who never opens a terminal can settle a change too.
func TestDashboardSettlesAChange(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	var v struct{ Unsent *webUnsent }
	hold := func() {
		t.Helper()
		n.refuse(500)
		s := n.admin()
		fails(t, s.submit(briefly(t), s.grouping("nas", "servers")), "Needs attention")
		n.honest()
		v.Unsent = nil
		n.must("state", m{}, &v)
		if v.Unsent == nil || v.Unsent.Text != "Put nas in @servers" || v.Unsent.Lost || time.Since(v.Unsent.At) > time.Minute {
			t.Fatalf("got %+v", v.Unsent)
		}
	}
	settled := func(giveUp bool, want string) {
		t.Helper()
		var said struct{ Said string }
		n.must("change-retry", m{"give_up": giveUp}, &said)
		v.Unsent = nil
		n.must("state", m{}, &v)
		if said.Said != want || v.Unsent != nil {
			t.Fatalf("said %q, still held: %+v", said.Said, v.Unsent)
		}
	}
	hold()
	if e := n.call("invite", m{"uses": 1, "hours": 1}, nil); !strings.Contains(e, "an earlier change is not settled") {
		t.Errorf("got %q", e)
	}
	settled(true, "Given up: Put nas in @servers.")
	hold()
	settled(false, "It is made now: Put nas in @servers.")
}
