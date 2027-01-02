package node

import (
	"errors"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// held is a disk that stops answering for one file when a test says so.
type held struct {
	file    chan string   // what to stop for; holds one name at most
	waiting chan struct{} // gets a value when a write waits
	answer  chan error    // ends the wait; closed means that all is well again
}

func newHeld() *held {
	return &held{file: make(chan string, 1), waiting: make(chan struct{}, 1), answer: make(chan error)}
}

func (h *held) write(file string) error {
	select {
	case f := <-h.file:
		if f != file {
			h.file <- f
			return nil
		}
	default:
		return nil
	}
	h.waiting <- struct{}{}
	return <-h.answer
}

// free fails the test if the device does not get on while its disk is busy.
// Asking it anything else would then wait forever.
func (r *running) free(t *testing.T) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !r.mu.TryLock(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the device waits for its disk")
		}
	}
	r.mu.Unlock()
}

// onDisk is how many changes a device would know after a power cut now.
func (n *network) onDisk(dir Dir) int {
	n.Helper()
	l, err := dir.LoadLog(n.log.ID())
	n.ok(err)
	return l.Len()
}

// told is how many changes the log systems and workflows of a hear of.
func (n *network) told(a *Agent) int {
	n.Helper()
	all, total, err := a.Changes(0, 1000)
	n.ok(err)
	if len(all) != total {
		n.Fatalf("%d events for %d changes", len(all), total)
	}
	return total
}

// heardOf is how many changes b has heard that a has, by what a says from now on.
func heardOf(t *testing.T, a, b *running) (entries int) {
	t.Helper()
	now := time.Now().UnixMilli()
	a.announceSoon()
	eventually(t, "a to be heard", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		p := b.peers[a.id.ID()]
		if p == nil || p.announced.Time < now {
			return false
		}
		entries = int(p.announced.Entries)
		return true
	})
	return
}

// A disk that does not answer holds nothing up: new rules are in force, and the
// device goes on. Nobody hears of the change before it is on the disk.
func TestSlowDisk(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	n.policy("")
	dirA, dirB := n.join("a"), n.join("b")
	n.refresh()
	disk := newHeld()
	a, b := n.with(dirA, func(o *Options) { o.disk = disk.write }), n.up(dirB)
	t.Cleanup(func() { close(disk.answer) })
	before := n.log.Len()
	eventually(t, "a to be up to date", func() bool { return n.told(a.Agent) == before && len(peersOf(a)) == 1 })
	if ping(a, b, time.Second) {
		t.Fatal("a reaches b without a rule")
	}

	disk.file <- fileLog
	n.policy("allow a -> b: icmp")
	<-disk.waiting
	a.free(t)
	if !ping(a, b, 20*time.Second) {
		t.Fatal("the new rule waits for the disk")
	}
	s, err := a.Status()
	n.ok(err)
	if s.Entries != before+1 || n.onDisk(dirA) != before {
		t.Fatalf("a knows %d changes and has %d on disk, and both were %d", s.Entries, n.onDisk(dirA), before)
	}
	if told, heard := n.told(a.Agent), heardOf(t, a, b); told != before || heard != before {
		t.Fatalf("a told its workflows of %d changes and the others of %d, with %d on disk", told, heard, before)
	}

	disk.answer <- nil
	eventually(t, "a to tell of the change", func() bool { return n.told(a.Agent) == before+1 })
	if d := n.onDisk(dirA); d != before+1 {
		t.Fatalf("a told of a change with %d of %d on disk", d, before+1)
	}
	if heard := heardOf(t, a, b); heard != before+1 {
		t.Fatalf("the others hear of %d changes, and a has %d", heard, before+1)
	}
}

// While a save goes on, another part of the device can find that something is
// not in force. The end of the save must not make it forget that.
func TestTroubleDuringASaveIsNotForgotten(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	dir := n.join("a")
	n.join("b")
	n.refresh()
	disk := newHeld()
	a := n.with(dir, func(o *Options) { o.disk = disk.write })
	t.Cleanup(func() { close(disk.answer) })
	eventually(t, "a to know b", func() bool { return linked(a) == 1 })

	disk.file <- fileLog
	n.policy("allow a -> b: icmp")
	<-disk.waiting
	a.free(t)
	a.mu.Lock()
	for _, p := range a.peers {
		n.ok(a.unlink(p))
	}
	clear(a.peers)
	a.dirty = true
	a.mu.Unlock()
	disk.answer <- nil
	eventually(t, "b to be connected again", func() bool { return linked(a) == 1 })
}

// idle is a device that does nothing by itself. look runs before each write.
func (n *network) idle(dir Dir, look func(a *Agent, file string) error) *Agent {
	n.Helper()
	var a *Agent
	a, err := NewAgent(Options{Dir: dir, Tun: tuntest.NewChannelTUN().TUN(), allowLoopback: true, disk: func(file string) error { return look(a, file) }})
	n.ok(err)
	n.Cleanup(a.Close)
	return a
}

// A removed device is cut off before it is saved, and it ends only after that:
// started again, it must know that it was removed.
func TestRemovalIsEnforcedThenSaved(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	dir := n.join("a")
	n.join("b")
	n.refresh()
	writes := 0
	a := n.idle(dir, func(a *Agent, file string) error {
		writes++
		if !a.mu.TryLock() {
			t.Errorf("the device waits while %s is written", file)
			return nil
		}
		defer a.mu.Unlock()
		if file != fileLog || len(a.peers) != 0 || a.told.entries == a.log.Len() {
			t.Errorf("when %s is written, %d peers are left and %d of %d changes are told", file, len(a.peers), a.told.entries, a.log.Len())
		}
		return nil
	})
	n.ok(a.apply(api.SyncResponse{}))
	if writes != 0 {
		t.Fatalf("%d writes without a change", writes)
	}
	have := a.log.Len()
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(n.admin, a.id.ID()) })
	if err := a.apply(api.SyncResponse{Entries: n.log.Since(have)}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("got %v", err)
	}
	if writes != 1 || n.onDisk(dir) != n.log.Len() || n.told(a) != n.log.Len() {
		t.Fatalf("%d writes, %d of %d changes on disk, %d told", writes, n.onDisk(dir), n.log.Len(), n.told(a))
	}
	// What the disk has is not written again, however often enforcing fails.
	if err := a.flush(); !errors.Is(err, ErrRevoked) || writes != 1 {
		t.Fatalf("%v after %d writes", err, writes)
	}
}

// What peers say is saved without holding the device up, too. A disk that
// refuses does not keep a change from the log systems: they hear of it, and the
// next try saves it.
func TestDiskThatRefuses(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	dir, dirB := n.join("a"), n.join("b")
	n.refresh()
	full := errors.New("no space left on device")
	var refuse error
	wrote := map[string]int{}
	a := n.idle(dir, func(a *Agent, file string) error {
		if !a.mu.TryLock() {
			t.Errorf("the device waits while %s is written", file)
			return nil
		}
		a.mu.Unlock()
		wrote[file]++
		return refuse
	})
	have := a.log.Len()
	refuse = full
	if err := a.apply(api.SyncResponse{Entries: n.log.Since(have)}); !errors.Is(err, full) {
		t.Fatalf("got %v", err)
	}
	if n.onDisk(dir) != have || n.told(a) != n.log.Len() || len(a.peers) != 1 {
		t.Fatalf("%d on disk, %d of %d told, %d peers", n.onDisk(dir), n.told(a), n.log.Len(), len(a.peers))
	}
	refuse = nil
	n.ok(a.flush())
	if n.onDisk(dir) != n.log.Len() || wrote[fileLog] != 2 {
		t.Fatalf("%d of %d on disk after %d writes", n.onDisk(dir), n.log.Len(), wrote[fileLog])
	}

	id, err := dirB.LoadIdentity()
	n.ok(err)
	said, err := trust.SignAnnouncement(id.Key(), trust.Announcement{Network: n.log.ID(), Time: time.Now().UnixMilli(), Entries: 1})
	n.ok(err)
	for range 2 { // the second time it is nothing new
		n.ok(a.apply(api.SyncResponse{Announcements: []trust.Signed{said}}))
		if wrote[fileEndpoints] != 1 {
			t.Fatalf("what b said was written %d times", wrote[fileEndpoints])
		}
	}
	var saved []trust.Signed
	n.ok(dir.Load(fileEndpoints, &saved))
	if len(saved) != 1 || trust.EntryHash(saved[0]) != trust.EntryHash(said) {
		t.Fatalf("saved %d announcements", len(saved))
	}
}
