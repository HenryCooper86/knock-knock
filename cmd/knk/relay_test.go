package main

import (
	"crypto/ed25519"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

func TestARelayFromThePageAndTheTerminal(t *testing.T) {
	n := newTestNet(t)
	laptop := n.enroll("laptop", "staff")
	n.enroll("box", "servers")
	n.enroll("attic", "servers")
	relays := func() (out []string) {
		n.Helper()
		var s struct{ Devices []webDevice }
		n.must("state", m{}, &s)
		for _, d := range s.Devices {
			if d.Relay {
				out = append(out, d.Name)
			}
		}
		return
	}
	if got := relays(); len(got) != 0 {
		t.Fatalf("relays before any was made: %v", got)
	}

	// Shown first, and not yet done.
	var ask struct{ Confirm *relayPreview }
	box := m{"device": "box", "on": true}
	n.must("relay-set", box, &ask)
	if ask.Confirm == nil || ask.Confirm.Device != "box" || !ask.Confirm.On || len(ask.Confirm.Means) != 3 || !strings.Contains(ask.Confirm.Means[1], "cannot read or change") {
		t.Fatalf("the preview: %+v", ask.Confirm)
	}
	if len(ask.Confirm.Notes) != 1 || !strings.Contains(ask.Confirm.Notes[0], "Update the servers first") {
		t.Fatalf("no word about older servers the first time: %q", ask.Confirm.Notes)
	}
	if got := relays(); len(got) != 0 {
		t.Fatal("changed before it was confirmed")
	}
	// A confirmation for one device does not make another a relay, nor does
	// one for making a relay end one.
	id := ask.Confirm.ID
	for _, other := range []m{{"device": "attic", "on": true, "confirmed": id}, {"device": "box", "on": false, "confirmed": id}} {
		ask.Confirm = nil
		if e := n.call("relay-set", other, &ask); e == "" && ask.Confirm == nil {
			t.Fatalf("a confirmation for box applied to %v", other)
		}
	}
	if got := relays(); len(got) != 0 {
		t.Fatalf("a confirmation for one change made another: %v", got)
	}
	box["confirmed"] = id
	n.must("relay-set", box, nil)
	if got := relays(); !slices.Equal(got, []string{"box"}) {
		t.Fatalf("relays: %v", got)
	}

	// A device that says it runs an older knock is named before the next one.
	n.says(laptop, trust.Report{System: "macos", Knock: "0.3.0"})
	ask.Confirm = nil
	n.must("relay-set", m{"device": "attic", "on": true}, &ask)
	if ask.Confirm == nil || len(ask.Confirm.Notes) != 1 || !strings.HasPrefix(ask.Confirm.Notes[0], "laptop runs an older knock") {
		t.Fatalf("the older device is not named: %+v", ask.Confirm)
	}

	for _, bad := range []struct {
		in   m
		want string
	}{
		{m{"device": "box", "on": true}, "a relay already"},
		{m{"device": "attic", "on": false}, "is not a relay"},
		{m{"device": "ghost", "on": true}, "ghost"},
	} {
		if e := n.call("relay-set", bad.in, nil); !strings.Contains(e, bad.want) {
			t.Errorf("%v: %q, want %q", bad.in, e, bad.want)
		}
	}

	// From a terminal: it asks, and does nothing without an answer.
	if err := dispatch(t.Context(), "relay", []string{"add", "attic"}); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("made a relay without asking: %v", err)
	}
	n.ok(dispatch(t.Context(), "relay", []string{"add", "attic", "--yes"}))
	n.ok(dispatch(t.Context(), "relay", []string{"list"}))
	if got := relays(); !slices.Equal(got, []string{"box", "attic"}) && !slices.Equal(got, []string{"attic", "box"}) {
		t.Fatalf("relays: %v", got)
	}
	if err := dispatch(t.Context(), "relay", []string{"add", "attic", "--yes"}); err == nil || !strings.Contains(err.Error(), "a relay already") {
		t.Fatalf("twice: %v", err)
	}
	if err := dispatch(t.Context(), "relay", []string{"sideways"}); err == nil || !strings.Contains(err.Error(), "knk relay add") {
		t.Fatalf("no usage: %v", err)
	}
	n.ok(dispatch(t.Context(), "relay", []string{"remove", "attic", "--yes"}))

	// Taken away from the page: shown first as well.
	ask.Confirm = nil
	off := m{"device": "box", "on": false}
	n.must("relay-set", off, &ask)
	if ask.Confirm == nil || ask.Confirm.On || len(ask.Confirm.Means) != 1 || len(relays()) != 1 {
		t.Fatalf("the preview of ending it: %+v, relays %v", ask.Confirm, relays())
	}
	off["confirmed"] = ask.Confirm.ID
	n.must("relay-set", off, nil)
	if got := relays(); len(got) != 0 {
		t.Fatalf("still relays: %v", got)
	}

	// The record says who did what.
	var log []struct{ Kind, About, Text string }
	n.must("activity", m{}, &log)
	made := 0
	for _, e := range log {
		if e.Kind == "set_relay" && strings.Contains(e.Text, "a relay") {
			made++
		}
	}
	if made != 4 {
		t.Fatalf("the record has %d entries about relays, want 4", made)
	}
}

// Where networks take two admins, so does a relay, and the second admin
// reads what it means before signing.
func TestARelayThatTakesTwoAdmins(t *testing.T) {
	n := newTestNet(t, "--no-recovery-kit")
	n.enroll("box", "servers")
	first, second := os.Getenv("KNOCK_ADMIN_DIR"), t.TempDir()
	as := func(dir string) { t.Setenv("KNOCK_ADMIN_DIR", dir) }
	as(second)
	n.ok(dispatch(t.Context(), "admin", []string{"new", n.link.String()}))
	var made adminState
	n.ok(node.Dir(second).Load(adminFile, &made))
	as(first)
	n.must("admin-set", m{"key": trust.PublicKey(ed25519.NewKeyFromSeed(made.Seed)).String(), "name": "sam", "role": "manager", "groups": []string{}}, nil)
	n.must("two-person", m{"kinds": []string{"networks"}}, nil)

	var ask struct{ Confirm *relayPreview }
	box := m{"device": "box", "on": true}
	n.must("relay-set", box, &ask)
	box["confirmed"] = ask.Confirm.ID
	n.must("relay-set", box, nil)
	var s struct {
		Devices   []webDevice
		Proposals []webProposal
	}
	n.must("state", m{}, &s)
	if s.Devices[0].Relay || len(s.Proposals) != 1 || s.Proposals[0].Kind != "networks" || !strings.Contains(s.Proposals[0].Text, "Made box a relay") {
		t.Fatalf("one admin made a relay alone, or nothing waits: %+v", s)
	}
	as(second)
	var v proposalPreview
	n.must("proposal-check", m{"id": s.Proposals[0].ID}, &v)
	if len(v.Notes) != 4 || !strings.Contains(v.Notes[1], "cannot read or change") || !strings.Contains(v.Notes[3], "Update the servers first") {
		t.Fatalf("what the second admin is shown: %q", v.Notes)
	}
	n.must("proposal-sign", m{"id": s.Proposals[0].ID, "confirmed": v.ID}, nil)
	n.must("state", m{}, &s)
	if !s.Devices[0].Relay || len(s.Proposals) != 0 {
		t.Fatalf("after the second signature: %+v", s)
	}
}

func TestARelayIsAnOptionOfTheService(t *testing.T) {
	o := upOptions{Relay: true, Port: 41820}
	if got := strings.Join(o.args(), " "); got != "up --relay --port 41820" {
		t.Fatalf("args: %q", got)
	}
	// Any system may carry: it forwards nothing of its own.
	if err := o.check(); err != nil {
		t.Fatal(err)
	}
}
