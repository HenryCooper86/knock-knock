package trust

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
)

// MaxRelays is how many devices may be relays. Every device keeps a path to
// each of them, and tries each for every device it cannot reach directly.
const MaxRelays = 8

// RelaysSince is the first version of knock that knows a device as a relay.
// An older one does not read the change that makes one, and stops taking
// changes there.
const RelaysSince = "0.4.0"

// SetRelay makes a device a relay, or stops it being one. A relay carries
// packets between two devices that cannot reach each other directly, in place
// of a server. The packets are encrypted between those two, so it cannot read
// or change them; it sees who talks to whom, when and how much. The device
// has to agree as well: it carries nothing unless it is started to.
type SetRelay struct {
	Device Key  `json:"device"`
	On     bool `json:"on"`
}

func (l *Log) checkRelay(c SetRelay) error {
	d, ok := l.devices[c.Device]
	switch {
	case !ok:
		return errors.New("no such device")
	case c.On && l.relays[c.Device]:
		return fmt.Errorf("%s is a relay already", d.Name)
	case !c.On && !l.relays[c.Device]:
		return fmt.Errorf("%s is not a relay", d.Name)
	case c.On && d.Guest != nil:
		return errors.New("a guest cannot be a relay: it is not one of this network's devices")
	case c.On && len(l.relays) >= MaxRelays:
		return fmt.Errorf("there are %d relays already, and that is the most; take one away first", MaxRelays)
	}
	return nil
}

// CheckRelay reports whether c could be signed now.
func (l *Log) CheckRelay(c SetRelay) error { return l.checkRelay(c) }

// IsRelay reports whether an admin made the device a relay.
func (l *Log) IsRelay(k Key) bool { return l.relays[k] }

// Relays returns the devices that an admin made relays, by address.
func (l *Log) Relays() []Device {
	out := make([]Device, 0, len(l.relays))
	for k := range l.relays {
		out = append(out, l.devices[k])
	}
	slices.SortFunc(out, func(a, b Device) int { return a.IP.Compare(b.IP) })
	return out
}

// SignSetRelay makes a device a relay, or stops it being one.
func (l *Log) SignSetRelay(admin ed25519.PrivateKey, k Key, on bool) (Signed, error) {
	return l.signNext(admin, payload{change: change{SetRelay: &SetRelay{Device: k, On: on}}})
}
