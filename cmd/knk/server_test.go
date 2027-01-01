package main

import (
	"strings"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/trust"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

// newNetwork creates a network on a server that others can join, which the one
// of newTestNet cannot be.
func newNetwork(t *testing.T) *testNet {
	t.Helper()
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	n := &testNet{T: t, dash: &dash{host: "127.0.0.1:1", token: "TOKEN"}}
	n.ok(dispatch(t.Context(), "create", []string{newServer(t).String()}))
	n.relink()
	return n
}

// The only server is replaced without waiting in between, as the dashboard
// allows. The new one must have its copy before the old one is off the list.
func TestReplacingTheOnlyServerAtOnce(t *testing.T) {
	n := newNetwork(t)
	s, err := open(t.Context())
	n.ok(err)
	added := newServer(t)
	n.ok(s.addServer(t.Context(), added))
	n.ok(s.removeServer(t.Context(), n.link.Servers[0].Addr))
	n.ok(s.client.SetServers(s.servers()))
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		list, err := s.serverStates(t.Context())
		if err == nil && len(list) == 1 && list[0].Active && list[0].Addr == added.Servers[0].Addr {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the new server did not take over: %+v %v", list, err)
		}
	}
	// It is in charge, and the network can still be changed.
	_, _, err = s.invite(t.Context(), 1, time.Hour, time.Time{}, nil)
	n.ok(err)
}

// A server that the active one cannot reach never gets a copy, however long
// the admin waits.
func TestTheLastCompleteCopyStays(t *testing.T) {
	defer func(d time.Duration) { copyWait = d }(copyWait)
	copyWait = time.Second
	n := newNetwork(t)
	s, err := open(t.Context())
	n.ok(err)
	first, away := n.link.Servers[0], trust.Server{Addr: "127.0.0.1:1", Key: trust.Key{7}}
	n.ok(s.submit(t.Context(), func(l *trust.Log) (trust.Signed, error) {
		return l.SignServers(s.key, append(s.servers(), away))
	}))
	before := s.log.Len()
	if err := dispatch(t.Context(), "server", []string{"remove", first.Addr}); err == nil || !strings.Contains(err.Error(), "complete copy") {
		t.Fatalf("the command: %v", err)
	}
	if e := n.call("server-remove", m{"addr": first.Addr}, nil); !strings.Contains(e, "complete copy") {
		t.Fatalf("the dashboard: %q", e)
	}
	s, err = open(t.Context())
	n.ok(err)
	if _, _, holds, err := s.unsent(); err != nil || holds || s.log.Len() != before {
		t.Errorf("something was signed: %v, %d entries and not %d, %v", holds, s.log.Len(), before, err)
	}
	// The one without a copy can go.
	n.ok(s.removeServer(t.Context(), away.Addr))
}

func TestOutdatedServers(t *testing.T) {
	defer func(v string) { version.Knock = v }(version.Knock)
	version.Knock = "1.2.0"
	list := func(versions ...string) (out []api.ServerState) {
		for i, v := range versions {
			out = append(out, api.ServerState{Server: trust.Server{Addr: string(rune('a'+i)) + ":1"}, Knock: v})
		}
		return
	}
	old := list("1.1.0", "1.2.0")
	old[0].Leaving = true // it must not be stopped
	mixed := list("1.2.0", "", "", "1.1.0")
	mixed[0].Active, mixed[0].Online, mixed[1].Online = true, true, true // the third cannot be reached
	before := list("", "")
	before[0].Active, before[0].Online, before[1].Online = true, true, true // the active one cannot tell about the other
	for _, x := range []struct {
		list []api.ServerState
		want string
	}{
		{nil, ""},
		{old, ""},
		{before, "From before 0.8.0, so without a command to update: a:1. Install the newer package"},
		{list("1.2.0", "1.2.0"), ""},
		{list("", ""), ""}, // nobody knows
		{list("1.1.9"), "a:1 runs an older knock than 1.2.0."},
		{list("1.3.0", "1.2.0", "", "1.1.0"), "b:1, d:1 run an older knock than 1.3.0."},
	} {
		if got := outdated(x.list); x.want == "" && got != "" || !strings.HasPrefix(got, x.want) || strings.Contains(got, "older") && !strings.HasSuffix(got, ": sudo knock-server update") {
			t.Errorf("%+v: %q", x.list, got)
		}
	}
	if got := outdated(mixed); !strings.HasPrefix(got, "d:1 runs an older knock than 1.2.0.") || !strings.Contains(got, "\nFrom before 0.8.0, so without a command to update: b:1.") {
		t.Errorf("a mixed network: %q", got)
	}
}
