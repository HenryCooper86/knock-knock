package main

import (
	"strings"
	"testing"
	"time"
)

func TestStatus(t *testing.T) {
	now := time.Now()
	for _, want := range []bool{true, false} {
		text, found := strings.CutPrefix(status(now, func() (string, bool) { return "It says this.", want }), "STATUS=")
		at, says, ok := readStatus(text)
		if !found || !at.Equal(now) || says != "It says this." || ok != want || strings.Contains(text, "\n") {
			t.Errorf("%q: %v %q %v", text, at, says, ok)
		}
	}
	for _, text := range []string{"", "OK", "OK now", "OK now it says this.", "Starting up"} {
		if _, _, ok := readStatus(text); ok {
			t.Errorf("%q counts", text)
		}
	}
}
