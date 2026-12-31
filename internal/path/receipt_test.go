package path

import (
	"encoding/binary"
	"testing"
	"time"
)

func data(counter uint64) []byte {
	b := make([]byte, 100)
	b[0], b[4] = 4, 77 // session 77
	binary.LittleEndian.PutUint64(b[8:], counter)
	binary.LittleEndian.PutUint64(b[40:], counter*7+1)
	return b
}

// Simulates traffic at a given rate with a ping every second over a path that
// takes rtt to answer, and reports the time spent unproven after the start. Pings
// get lost while the path is down.
func simulate(gap, rtt time.Duration, junk int, deliver func(at time.Duration, pkt []byte) []byte, down ...func(at time.Duration) bool) (unproven time.Duration, failed bool) {
	start := time.Unix(1e9, 0)
	var s sent
	var r received
	type reply struct {
		at    time.Duration
		named session
		r     receipt
	}
	var replies []reply
	ping, last := time.Duration(0), time.Duration(0)
	for i := uint64(0); time.Duration(i)*gap < 20*time.Second && i < 600_000; i++ {
		t := time.Duration(i) * gap
		now := start.Add(t)
		for ping+time.Second <= t {
			// Someone faking the sender's address, with perfect timing.
			for j := range uint64(junk) {
				p := data(8 << j)
				p[4], p[60] = 78, 1
				r.note(p, now)
			}
			ping += time.Second
			if len(down) > 0 && down[0](ping) {
				continue
			}
			replies = append(replies, reply{ping + rtt, s.current(), r.ping(s.current(), start.Add(ping))})
		}
		for len(replies) > 0 && replies[0].at <= t {
			s.confirm(replies[0].named, replies[0].r)
			replies = replies[1:]
		}
		pkt := data(i)
		s.note(pkt, now)
		if got := deliver(t, pkt); got != nil {
			r.note(got, now)
		}
		ok, _, f := s.state(now)
		failed = failed || f
		if !ok && t > 3*time.Second {
			unproven += t - last
		}
		last = t
	}
	return
}

func TestReceipts(t *testing.T) {
	all := func(_ time.Duration, p []byte) []byte { return p }
	for _, gap := range []time.Duration{10 * time.Microsecond, time.Millisecond, 250 * time.Millisecond, 900 * time.Millisecond} {
		for _, rtt := range []time.Duration{time.Millisecond, 600 * time.Millisecond} {
			if bad, failed := simulate(gap, rtt, 0, all); bad > 0 || failed {
				t.Errorf("gap %v rtt %v: a good path was unproven for %v, failed=%v", gap, rtt, bad, failed)
			}
		}
	}
	if bad, failed := simulate(time.Millisecond, 20*time.Millisecond, 20, all); bad > 0 || failed {
		t.Errorf("spoofed junk made a good path look bad for %v, failed=%v", bad, failed)
	}
	n := 0
	lossy := func(_ time.Duration, p []byte) []byte {
		if n++; n%3 == 0 {
			return nil
		}
		return p
	}
	if _, failed := simulate(time.Millisecond, 50*time.Millisecond, 0, lossy); failed {
		t.Error("a lossy but usable path was dropped")
	}
	for name, f := range map[string]func(time.Duration, []byte) []byte{
		"drops everything": func(time.Duration, []byte) []byte { return nil },
		"turns bad later": func(at time.Duration, p []byte) []byte {
			if at > 5*time.Second {
				return nil
			}
			return p
		},
		// The right header and tag are not enough: the packet must be intact.
		"sends altered packets": func(_ time.Duration, p []byte) []byte {
			q := append([]byte(nil), p...)
			q[50] ^= 1
			return q
		},
	} {
		for _, gap := range []time.Duration{100 * time.Microsecond, 250 * time.Millisecond} {
			if bad, failed := simulate(gap, time.Millisecond, 0, f); bad < 10*time.Second || !failed {
				t.Errorf("%s, gap %v: unproven only %v, failed=%v", name, gap, bad, failed)
			}
		}
	}
}

// sparse sends one packet at each of the given times, over a path that answers
// a ping every second and delivers what lost does not name, and reports whether
// the path was given up. As in Bind, it is judged before the next ping goes out.
func sparse(rtt time.Duration, lost func(at time.Duration) bool, at ...time.Duration) (failed bool) {
	start := time.Unix(1e9, 0)
	var s sent
	var r received
	type reply struct {
		at    time.Duration
		named session
		r     receipt
	}
	var replies []reply
	n := uint64(0)
	for t := time.Duration(0); t < 30*time.Second; t += time.Millisecond {
		now := start.Add(t)
		for len(at) > 0 && at[0] <= t {
			n++
			s.note(data(n), now)
			if !lost(at[0]) {
				r.note(data(n), now)
			}
			at = at[1:]
		}
		for len(replies) > 0 && replies[0].at <= t {
			s.confirm(replies[0].named, replies[0].r)
			replies = replies[1:]
		}
		if t%tickEvery == 0 {
			_, _, f := s.state(now)
			failed = failed || f
		}
		if t%time.Second == 0 {
			named := s.current()
			replies = append(replies, reply{t + rtt, named, r.ping(named, now)})
		}
	}
	return
}

// The first packets on a path are sent before the other side was told which
// session to keep receipts for, so it never can confirm them. That must not
// count against the path, whenever the next ones are sent.
func TestAPauseIsNotDistrusted(t *testing.T) {
	const ms, s = time.Millisecond, time.Second
	none := func(time.Duration) bool { return false }
	all := func(time.Duration) bool { return true }
	for _, rtt := range []time.Duration{2 * ms, 600 * ms} {
		for _, at := range [][]time.Duration{
			{10 * ms, 20 * ms, 30 * ms, 40 * ms},                                       // and then nothing
			{10 * ms, 20 * ms, 9*s + 100*ms, 9*s + 110*ms, 9*s + 120*ms, 9*s + 130*ms}, // and more after a pause
			{10 * ms, 9*s + 100*ms, 18*s + 100*ms, 27*s + 100*ms},
		} {
			if sparse(rtt, none, at...) {
				t.Errorf("rtt %v: a good path was given up with packets at %v", rtt, at)
			}
		}
		// Packets that are lost, a pause, and packets that arrive.
		early := func(at time.Duration) bool { return at < 5*s }
		if at := []time.Duration{10 * ms, 3*s + 100*ms, 3*s + 200*ms, 12*s + 100*ms, 12*s + 110*ms, 12*s + 120*ms}; sparse(rtt, early, at...) {
			t.Errorf("rtt %v: given up for what was lost before a pause", rtt)
		}
		// One that lets nothing through is still found out, however little is sent.
		var slowly []time.Duration
		for at := 100 * ms; at < 25*s; at += 3 * s {
			slowly = append(slowly, at)
		}
		if !sparse(rtt, all, slowly...) {
			t.Errorf("rtt %v: a path that drops everything was not noticed", rtt)
		}
	}
}

// While a path is down it does not answer probes either. That is no reason to
// avoid it once it is back.
func TestOutageIsNotDistrusted(t *testing.T) {
	for _, gap := range []time.Duration{time.Millisecond, 250 * time.Millisecond} {
		for length := time.Second; length <= 12*time.Second; length += 1300 * time.Millisecond {
			for start := 5 * time.Second; start < 6*time.Second; start += 330 * time.Millisecond {
				down := func(at time.Duration) bool { return at >= start && at < start+length }
				if _, failed := simulate(gap, 20*time.Millisecond, 0, func(at time.Duration, p []byte) []byte {
					if down(at) {
						return nil
					}
					return p
				}, down); failed {
					t.Errorf("gap %v: an outage of %v after %v counts as dropping traffic", gap, length, start)
				}
			}
		}
	}
}
