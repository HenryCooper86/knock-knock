package path

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"sync"
	"time"
)

// Answering probes does not show that a path carries WireGuard: a firewall or
// an attacker may pass one and drop the other. So a receiver returns receipts,
// hashes of WireGuard packets that arrived intact on that path, and the sender
// checks them against what it sent.
//
// Both sides pick the same packets using WireGuard's visible counter. Samples
// are kept per level, each rarer than the last, so that some are recent enough
// to match and others old enough to survive a round trip at any speed.

const (
	levels   = 8
	slots    = levels + 1 // the last slot holds the latest packet at low speeds
	perLevel = 4
	recent   = 16
	enough   = 3 // samples without a receipt, before their absence means anything
)

type digest [8]byte

type receipt [slots]digest

// session is the receiver index in a WireGuard data packet. The sender names its
// current one inside each sealed ping and only those packets earn receipts.
// Otherwise someone faking the sender's address could send junk that displaces
// real receipts and makes a good path look bad.
type session [4]byte

func sessionOf(pkt []byte) session { return session(pkt[4:8]) }

func isData(pkt []byte) bool { return len(pkt) >= 32 && pkt[0] == 4 }

// level returns the sampling level of a data packet, or false for most packets.
func level(pkt []byte) (int, bool) {
	n := bits.TrailingZeros64(binary.LittleEndian.Uint64(pkt[8:]))
	return min((n-3)/2, levels-1), n >= 3
}

func hash(pkt []byte) digest {
	s := sha256.Sum256(pkt)
	return digest(s[:8])
}

// received collects receipts for one source address.
type received struct {
	mu     sync.Mutex
	r      receipt
	latest time.Time
	pinged time.Time // last authenticated ping from this address
	from   session   // named in that ping
}

func (r *received) note(pkt []byte, now time.Time) {
	l, sampled := level(pkt)
	r.mu.Lock()
	defer r.mu.Unlock()
	if sessionOf(pkt) != r.from {
		return
	}
	slow := now.Sub(r.latest) > 200*time.Millisecond
	if !sampled && !slow {
		return
	}
	h := hash(pkt)
	if sampled {
		r.r[l] = h
	}
	if slow {
		r.r[levels], r.latest = h, now
	}
}

// ping records an authentic ping and returns the receipts to answer with.
func (r *received) ping(from session, now time.Time) receipt {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.from, r.pinged = from, now
	return r.r
}

func (r *received) idle(now time.Time) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return now.Sub(r.pinged)
}

type sample struct {
	h  digest
	at time.Time
}

// sent remembers samples sent on one path and which were confirmed.
type sent struct {
	mu      sync.Mutex
	level   [levels][perLevel]sample
	recent  [recent]sample
	next    [levels + 1]int
	proven  time.Time // send time of the newest confirmed sample; zero if none
	waiting time.Time // send time of the oldest sample since then
	count   int       // samples since then
	answers int       // pings answered since there were enough of them, without confirming any
	session session   // of the newest packet sent
	told    session   // the one that the receiver is known to keep receipts for
}

func (s *sent) note(pkt []byte, now time.Time) {
	l, sampled := level(pkt)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.session = sessionOf(pkt)
	testing := !s.ok(now)
	if !sampled && !testing {
		return
	}
	x := sample{hash(pkt), now}
	if sampled {
		s.level[l][s.next[l]%perLevel] = x
		s.next[l]++
	}
	if testing {
		s.recent[s.next[levels]%recent] = x
		s.next[levels]++
	}
	// The receiver may not know this session yet, and then keeps no receipt. A
	// packet that nobody could confirm says nothing about the path.
	if s.session != s.told {
		return
	}
	if s.waiting.IsZero() {
		s.waiting = now
	}
	s.count++
}

// each visits every remembered sample.
func (s *sent) each(f func(sample)) {
	for _, l := range s.level {
		for _, x := range l {
			f(x)
		}
	}
	for _, x := range s.recent {
		f(x)
	}
}

// confirm takes the answer to a ping that named a session.
func (s *sent) confirm(named session, r receipt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.told = named
	var newest time.Time
	s.each(func(x sample) {
		if x.at.After(s.proven) && x.at.After(newest) {
			for _, h := range r {
				if h == x.h && h != (digest{}) {
					newest = x.at
				}
			}
		}
	})
	if newest.IsZero() {
		// Not before there are enough samples, or a pause after the first few
		// would leave the next one no time to be confirmed.
		if s.count >= enough {
			s.answers++
		}
		return
	}
	s.proven, s.waiting, s.count, s.answers = newest, time.Time{}, 0, 0
	// Only samples both sides are sure to pick can still be expected. The
	// receiver may have skipped any of the recent ones.
	for _, l := range s.level {
		for _, x := range l {
			if x.at.After(newest) {
				s.count++
				if s.waiting.IsZero() || x.at.Before(s.waiting) {
					s.waiting = x.at
				}
			}
		}
	}
}

// ok reports whether the path is currently known to carry WireGuard.
func (s *sent) ok(now time.Time) bool {
	return !s.proven.IsZero() && (s.waiting.IsZero() || now.Sub(s.waiting) < proofWait)
}

func (s *sent) current() session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.session
}

// state also reports whether samples are waiting for a receipt, and whether
// they have waited so long that the path must be dropping them. A path that is
// down answers no pings either, and may be fine again later.
func (s *sent) state(now time.Time) (ok, waiting, failed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ok(now), !s.waiting.IsZero(), s.count >= enough && s.answers >= proofAnswers && !s.waiting.IsZero() && now.Sub(s.waiting) > proofFail
}

// distrust makes a proven path earn trust again. A path already in doubt keeps
// its deadline, or repeated doubts would stop it ever being given up.
func (s *sent) distrust(now time.Time) {
	s.mu.Lock()
	ok := s.ok(now)
	s.mu.Unlock()
	if ok {
		s.reset()
	}
}

// reset forgets everything, for a path that is newly chosen or given up.
func (s *sent) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proven, s.waiting, s.count, s.answers = time.Time{}, time.Time{}, 0, 0
	s.level, s.recent = [levels][perLevel]sample{}, [recent]sample{}
}
