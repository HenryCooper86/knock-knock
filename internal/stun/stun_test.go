package stun

import (
	"encoding/hex"
	"net/netip"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	id := TxID{1, 2, 3}
	for _, s := range []string{"203.0.113.9:54321", "[2001:db8::7]:1"} {
		want := netip.MustParseAddrPort(s)
		got, addr, err := ParseResponse(Respond(Request(id), want))
		if err != nil || got != id || addr != want {
			t.Fatalf("%v %v %v", got, addr, err)
		}
	}
}

// Response from RFC 5769 section 2.2, an independent implementation's output.
func TestRFCVector(t *testing.T) {
	b, _ := hex.DecodeString("0101003c2112a442b7e7a701bc34d686fa87dfae" +
		"8022000b7465737420766563746f7220" + "002000080001a147e112a643" +
		"000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7" + "80280004c07d4c96")
	_, addr, err := ParseResponse(b)
	if err != nil || addr.String() != "192.0.2.1:32853" {
		t.Fatalf("%v %v", addr, err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(Request(TxID{}))
	f.Add(Respond(Request(TxID{}), netip.MustParseAddrPort("1.2.3.4:5")))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseResponse(b)
		if r := Respond(b, netip.MustParseAddrPort("[::1]:5")); len(r) > 44 {
			t.Fatal("amplifies")
		}
	})
}
