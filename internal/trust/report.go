package trust

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Report is what a device says about itself: the system it runs and its
// version of knock. The device signs it, so nobody else can say it for the
// device. Nothing proves it true: a changed program can report anything, so
// a requirement stops an outdated or forgotten device, not a hostile one.
type Report struct {
	System  string `json:"system,omitempty"`  // one of Systems
	Release string `json:"release,omitempty"` // the system's version; on Linux, the kernel's
	Knock   string `json:"knock,omitempty"`   // the version of knock
}

// Systems are the names a report or a requirement may use for a system.
var Systems = []string{"macos", "linux", "windows", "ios", "android", "freebsd"}

const maxVersionSize = 32

// plainVersion reports whether s is short and safe to print anywhere.
func plainVersion(s string) bool {
	return len(s) <= maxVersionSize && !strings.ContainsFunc(s, func(c rune) bool {
		return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '-' || c == '+' || c == '_')
	})
}

func (r Report) check() error {
	switch {
	case r.System != "" && !slices.Contains(Systems, r.System):
		return fmt.Errorf("unknown system %q", r.System)
	case !plainVersion(r.Release) || !plainVersion(r.Knock):
		return errors.New("a version has invalid characters or is too long")
	}
	return nil
}

// version reads the leading numbers of a version: 15.3.1, 6.8.0-45-generic and
// 0.4.0-rc1 give 15.3.1, 6.8.0 and 0.4.0. It needs at least one number.
func version(s string) (out []uint64, ok bool) {
	if i := strings.IndexAny(s, "-+_"); i >= 0 {
		s = s[:i]
	}
	for _, part := range strings.Split(s, ".") {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, len(out) > 0 && len(out) <= 6
}

// AtLeast reports whether version have is want or newer. A version that
// cannot be read is never new enough.
func AtLeast(have, want string) bool {
	h, ok1 := version(have)
	w, ok2 := version(want)
	if !ok1 || !ok2 {
		return false
	}
	for i := range max(len(h), len(w)) {
		var a, b uint64
		if i < len(h) {
			a = h[i]
		}
		if i < len(w) {
			b = w[i]
		}
		if a != b {
			return a > b
		}
	}
	return true
}

// Need says what some devices must report about themselves. One that does not
// may open nothing until it does; what others may open on it stays the same.
// Every device judges the others by what they announce, so a server cannot
// wave a device through, and a device that announces nothing does not pass.
type Need struct {
	Who Subject `json:"who"` // with Everyone, guests too
	// Knock is the oldest version of knock that passes, or empty for any.
	Knock string `json:"knock,omitempty"`
	// Systems are the systems that pass, or none for any.
	Systems []string `json:"systems,omitempty"`
	// Least is the oldest version that passes for a device on that system.
	Least []Least `json:"least,omitempty"`
	Note  string  `json:"note,omitempty"`
}

// Least is the oldest version of one system that passes.
type Least struct {
	System  string `json:"system"`
	Version string `json:"version"`
}

// Covers reports whether the need applies to d.
func (n Need) Covers(d Device) bool { return n.Who == Everyone || n.Who.Matches(d) }

// Unmet lists what r lacks, in words, or nothing if it passes.
func (n Need) Unmet(r Report) (out []string) {
	runs := func(what, v string) string {
		if v == "" {
			return "it has not said which " + what + " it runs"
		}
		return "it runs " + v
	}
	if n.Knock != "" && !AtLeast(r.Knock, n.Knock) {
		out = append(out, fmt.Sprintf("knock %s or newer (%s)", n.Knock, runs("version", r.Knock)))
	}
	if len(n.Systems) > 0 && !slices.Contains(n.Systems, r.System) {
		out = append(out, fmt.Sprintf("one of %s (%s)", strings.Join(n.Systems, ", "), runs("system", r.System)))
	}
	for _, l := range n.Least {
		// Without a system, the device cannot be shown to be on another one.
		if (r.System == l.System || r.System == "") && !AtLeast(r.Release, l.Version) {
			out = append(out, fmt.Sprintf("%s %s or newer (%s)", l.System, l.Version, runs("version of it", r.Release)))
		}
	}
	return
}

func (n Need) check() error {
	if n.Who.Route != "" {
		return errors.New("a requirement is for devices, not for a route")
	}
	if n.Knock == "" && len(n.Systems) == 0 && len(n.Least) == 0 {
		return errors.New("a requirement must ask for something")
	}
	if _, ok := version(n.Knock); n.Knock != "" && (!ok || !plainVersion(n.Knock)) {
		return fmt.Errorf("%q is not a version", n.Knock)
	}
	if len(n.Systems) > len(Systems) || len(n.Least) > len(Systems) {
		return errors.New("a requirement names too many systems")
	}
	for _, s := range n.Systems {
		if !slices.Contains(Systems, s) {
			return fmt.Errorf("unknown system %q", s)
		}
	}
	for _, l := range n.Least {
		if !slices.Contains(Systems, l.System) {
			return fmt.Errorf("unknown system %q", l.System)
		}
		if _, ok := version(l.Version); !ok || !plainVersion(l.Version) {
			return fmt.Errorf("%q is not a version", l.Version)
		}
	}
	return nil
}
