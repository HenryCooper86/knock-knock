package path

import (
	"testing"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

func TestSealerDirections(t *testing.T) {
	idA := trust.Key{1}
	a, b, m := ProbeKey(trust.NewSigningKey()), ProbeKey(trust.NewSigningKey()), ProbeKey(trust.NewSigningKey())
	must := func(s *sealer, err error) *sealer {
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	ab, ba := must(newSealer(idA, a, PublicProbeKey(b))), must(newSealer(trust.Key{2}, b, PublicProbeKey(a)))
	pkt := ab.seal(ping, txID{7}, receipt{3: {9}})
	if k, ok := probeSender(pkt); !ok || k != idA {
		t.Fatal("sender")
	}
	if typ, id, r, ok := ba.open(pkt); !ok || r != (receipt{3: {9}}) || typ != ping || id != (txID{7}) {
		t.Fatal("peer cannot open")
	}
	// Reflected to its sender, relabelled as coming from the peer.
	if _, _, _, ok := ab.open(pkt); ok {
		t.Fatal("accepted its own probe")
	}
	if _, _, _, ok := must(newSealer(trust.Key{3}, m, PublicProbeKey(a))).open(pkt); ok {
		t.Fatal("a third party can open it")
	}
	pkt[len(pkt)-1] ^= 1
	if _, _, _, ok := ba.open(pkt); ok {
		t.Fatal("accepted a modified probe")
	}
	if _, err := newSealer(idA, a, trust.Key{}); err == nil {
		t.Fatal("accepted a low-order key")
	}
}
