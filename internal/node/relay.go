package node

import (
	"log/slog"
	"slices"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// A device that an admin made a relay carries packets between two devices
// that cannot reach each other directly. It does so only if it was started to:
// the admin's signature says that the others may send through it, and
// whoever runs it says that it will.

// carry makes the paths match the relays in the log: this device keeps a
// path to every relay, to send through, and a relay to every device, to carry
// for it. None of that involves WireGuard, which only knows the devices the
// rules connect this one to. Callers hold a.mu.
func (a *Agent) carry(self trust.Device) {
	now := time.Now()
	signed := a.log.IsRelay(self.Identity)
	carrying := signed && a.opt.Relay
	var relays []trust.Key
	for _, d := range a.log.Relays() {
		if d.Identity != self.Identity && !d.Expired(now) {
			relays = append(relays, d.Identity)
		}
	}
	if carrying != a.carrying {
		if carrying {
			slog.Info("this device is a relay: it carries packets between devices that cannot reach each other")
		} else {
			slog.Info("this device no longer carries packets for others")
		}
	} else if signed && !a.opt.Relay && !a.askedToCarry {
		slog.Warn("an admin made this device a relay, and it was not started to be one; start it with 'knk up --relay' to carry for others")
	}
	a.carrying, a.askedToCarry = carrying, signed
	a.bind.Relaying(carrying)
	a.bind.SetRelays(relays)
	for id, p := range a.peers {
		relay := slices.Contains(relays, id)
		want := !p.device.Expired(now) && (carrying || relay)
		switch {
		case p.linked:
			p.hop = false
		case want && !p.hop:
			a.bind.AddPeer(id, p.device.IP)
			if p.signed.Payload != nil {
				a.bind.SetCandidates(id, p.announced.ProbeKey, p.announced.Endpoints)
			}
			p.hop = true
		case !want && p.hop:
			a.bind.RemovePeer(id)
			p.hop = false
		}
		if p.linked || p.hop {
			// One that is no relay itself is only carried for: it comes here.
			a.bind.PathOnly(id, !p.linked, !relay)
		}
	}
}

// carryNothing is carry for a device that is no member now.
func (a *Agent) carryNothing() {
	a.carrying = false
	a.bind.Relaying(false)
	a.bind.SetRelays(nil)
}

// RelayStatus says how this device stands as a relay, and which it can use.
type RelayStatus struct {
	// Signed means an admin made this device a relay, and On that it was
	// started to be one. It carries only with both.
	Signed bool `json:"signed,omitempty"`
	On     bool `json:"on,omitempty"`
	// Devices is how many it has carried for in the last half minute, and
	// Packets how many packets since it started.
	Devices int    `json:"devices,omitempty"`
	Packets uint64 `json:"packets,omitempty"`
	// Others are the relays this device may send through.
	Others []RelayPeer `json:"others,omitempty"`
}

// RelayPeer is a relay as this device sees it.
type RelayPeer struct {
	Name string `json:"name"`
	// Reached means this device has a direct path to it, which sending
	// through it takes.
	Reached   bool    `json:"reached"`
	RTTMillis float64 `json:"rtt_ms,omitempty"`
}

// relayStatus is nil in a network without relays. Callers hold a.mu.
func (a *Agent) relayStatus() *RelayStatus {
	now := time.Now()
	s := &RelayStatus{Signed: a.log.IsRelay(a.id.ID()), On: a.opt.Relay}
	if a.carrying {
		s.Devices, s.Packets = a.bind.Carrying()
	}
	for _, d := range a.log.Relays() {
		if d.Identity == a.id.ID() || d.Expired(now) {
			continue
		}
		st := a.bind.Status(d.Identity)
		s.Others = append(s.Others, RelayPeer{Name: d.Name, Reached: st.Direct.IsValid(), RTTMillis: float64(st.RTT.Microseconds()) / 1000})
	}
	if !s.Signed && len(s.Others) == 0 {
		return nil
	}
	return s
}
