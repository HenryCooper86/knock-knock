package main

import (
	"strings"
	"testing"
)

// The commands behind the dashboard's newer actions work from a terminal too.
func TestShareAndKitCommands(t *testing.T) {
	n := newTestNet(t)
	n.enroll("nas")
	n.ok(dispatch(t.Context(), "share", []string{"nas", "tcp/22, icmp", "--for", "3d"}))
	var s struct{ Invites []webInvite }
	n.must("state", m{}, &s)
	if len(s.Invites) != 1 || s.Invites[0].Guest != "tcp/22, icmp on nas" || s.Invites[0].Uses != 1 {
		t.Fatalf("%+v", s.Invites)
	}
	for want, args := range map[string][]string{
		"no device":     {"printer", "tcp/22"},
		"stay for ever": {"nas", "tcp/22", "--for", "never"},
		"is not valid":  {"nas", "tcp/99999"},
	} {
		if err := dispatch(t.Context(), "share", args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("share %v: %v, want %q", args, err, want)
		}
	}
	// The kit from 'knock create' is still here, and is never replaced.
	if err := dispatch(t.Context(), "recovery-kit", nil); err == nil || !strings.Contains(err.Error(), "already a recovery kit") {
		t.Errorf("recovery-kit: %v", err)
	}
	n.ok(dispatch(t.Context(), "policy", []string{"template"}))
	n.ok(dispatch(t.Context(), "policy", []string{"template", "office"}))
	if err := dispatch(t.Context(), "policy", []string{"template", "castle"}); err == nil {
		t.Error("an unknown template was printed")
	}
	n.ok(dispatch(t.Context(), "devices", nil))
}
