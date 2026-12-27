// Package stun implements the part of RFC 8489 needed to learn a public
// address: binding requests and XOR-MAPPED-ADDRESS responses.
package stun

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	headerLen   = 20
	cookie      = 0x2112A442
	request     = 0x0001
	success     = 0x0101
	xorMapped   = 0x0020
	family4     = 1
	family6     = 2
	maxDatagram = 1500
)

// TxID matches a response to its request.
type TxID [12]byte

// Is reports whether b looks like a STUN message. WireGuard messages never do.
func Is(b []byte) bool {
	return len(b) >= headerLen && b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:]) == cookie
}

func header(typ uint16, attrs int, id TxID) []byte {
	b := make([]byte, headerLen, headerLen+attrs)
	binary.BigEndian.PutUint16(b, typ)
	binary.BigEndian.PutUint16(b[2:], uint16(attrs))
	binary.BigEndian.PutUint32(b[4:], cookie)
	copy(b[8:], id[:])
	return b
}

// Request builds a binding request.
func Request(id TxID) []byte { return header(request, 0, id) }

// Respond answers a binding request received from addr, or returns nil.
func Respond(b []byte, addr netip.AddrPort) []byte {
	if !Is(b) || len(b) > maxDatagram || binary.BigEndian.Uint16(b) != request {
		return nil
	}
	id := TxID(b[8:20])
	ip := addr.Addr().Unmap()
	raw, family := ip.AsSlice(), byte(family4)
	if ip.Is6() {
		family = family6
	}
	out := header(success, 8+len(raw), id)
	out = binary.BigEndian.AppendUint16(out, xorMapped)
	out = binary.BigEndian.AppendUint16(out, uint16(4+len(raw)))
	out = append(out, 0, family)
	out = binary.BigEndian.AppendUint16(out, addr.Port()^(cookie>>16))
	return append(out, xor(raw, id)...)
}

// xor masks an address with the cookie and transaction ID, both ways.
func xor(ip []byte, id TxID) []byte {
	mask := append(binary.BigEndian.AppendUint32(nil, cookie), id[:]...)
	out := make([]byte, len(ip))
	for i := range ip {
		out[i] = ip[i] ^ mask[i]
	}
	return out
}

// ParseResponse extracts the public address from a success response.
func ParseResponse(b []byte) (id TxID, addr netip.AddrPort, err error) {
	if !Is(b) || binary.BigEndian.Uint16(b) != success {
		return id, addr, errors.New("not a STUN success response")
	}
	id = TxID(b[8:20])
	n := int(binary.BigEndian.Uint16(b[2:]))
	if len(b) < headerLen+n {
		return id, addr, errors.New("truncated STUN message")
	}
	for a := b[headerLen : headerLen+n]; len(a) >= 4; {
		typ, size := binary.BigEndian.Uint16(a), int(binary.BigEndian.Uint16(a[2:]))
		if len(a) < 4+size {
			break
		}
		if v := a[4 : 4+size]; typ == xorMapped && (size == 8 && v[1] == family4 || size == 20 && v[1] == family6) {
			ip, _ := netip.AddrFromSlice(xor(v[4:], id))
			return id, netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(v[2:])^(cookie>>16)), nil
		}
		a = a[min(len(a), 4+(size+3)&^3):]
	}
	return id, addr, errors.New("STUN response has no address")
}
