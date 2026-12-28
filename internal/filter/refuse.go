package filter

import (
	"encoding/binary"
	"net/netip"
)

const (
	tcpFIN, tcpSYN, tcpRST, tcpACK = 0x01, 0x02, 0x04, 0x10
	// "Communication administratively prohibited": a filter said no.
	icmpUnreachable, icmpProhibited = 3, 13
	icmpEcho                        = 8
)

// refusal builds the answer to b, a packet that self tried to send and may
// not: for TCP a reset, so that connecting fails with "connection refused",
// and for anything else the message a firewall sends, "prohibited". It comes
// with room bytes in front, as a tunnel wants its packets.
//
// There is no answer to what was not a question: a packet of another
// machine's, one to many machines, a later fragment, a reset, or a message
// about an error.
func refusal(b []byte, self netip.Addr, room int) []byte {
	if len(b) < 20 || b[0]>>4 != 4 {
		return nil
	}
	hl := int(b[0]&15) * 4
	total := int(binary.BigEndian.Uint16(b[2:]))
	if hl < 20 || total < hl || total > len(b) {
		return nil
	}
	src, dst := [4]byte(b[12:16]), [4]byte(b[16:20])
	to := netip.AddrFrom4(dst)
	if netip.AddrFrom4(src) != self || to.IsMulticast() || to == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || to.IsUnspecified() {
		return nil
	}
	if binary.BigEndian.Uint16(b[6:])&0x1fff != 0 {
		return nil
	}
	body := b[hl:total]
	var payload []byte
	proto := byte(protoICMP)
	switch b[9] {
	case protoTCP:
		if payload = reset(body, dst, src); payload == nil {
			return nil
		}
		proto = protoTCP
	case protoICMP:
		if len(body) < 8 || body[0] != icmpEcho {
			return nil
		}
		fallthrough
	default:
		// The message carries the start of the packet it is about, which is
		// how the system finds the program to tell.
		quoted := b[:min(total, hl+8)]
		payload = make([]byte, 8+len(quoted))
		payload[0], payload[1] = icmpUnreachable, icmpProhibited
		copy(payload[8:], quoted)
		binary.BigEndian.PutUint16(payload[2:], ^checksum(0, payload))
	}
	out := make([]byte, room+20+len(payload))
	ip := out[room:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(ip[6:], 0x4000) // not to be split
	ip[8], ip[9] = 64, proto
	// It comes from where the packet was going: that is where the door is shut.
	copy(ip[12:], dst[:])
	copy(ip[16:], src[:])
	binary.BigEndian.PutUint16(ip[10:], ^checksum(0, ip[:20]))
	copy(ip[20:], payload)
	return out
}

// reset builds the TCP segment that ends the connection seg belongs to, from
// the address from to the address to, or nil if seg is itself a reset.
func reset(seg []byte, from, to [4]byte) []byte {
	if len(seg) < 20 {
		return nil
	}
	flags := seg[13]
	off := int(seg[12]>>4) * 4
	if flags&tcpRST != 0 || off < 20 || off > len(seg) {
		return nil
	}
	out := make([]byte, 20)
	copy(out[0:2], seg[2:4]) // the ports change places
	copy(out[2:4], seg[0:2])
	out[12] = 5 << 4
	if flags&tcpACK != 0 {
		// It takes the place of what the other side expected next.
		copy(out[4:8], seg[8:12])
		out[13] = tcpRST
	} else {
		// It acknowledges everything the segment held; SYN and FIN count as one each.
		n := uint32(len(seg) - off)
		if flags&tcpSYN != 0 {
			n++
		}
		if flags&tcpFIN != 0 {
			n++
		}
		binary.BigEndian.PutUint32(out[8:], binary.BigEndian.Uint32(seg[4:8])+n)
		out[13] = tcpRST | tcpACK
	}
	// The checksum also covers both addresses, the protocol and the length.
	pseudo := uint32(checksum(0, from[:])) + uint32(checksum(0, to[:])) + protoTCP + uint32(len(out))
	binary.BigEndian.PutUint16(out[16:], ^checksum(pseudo, out))
	return out
}

// checksum is the Internet checksum of b before it is inverted, carried on
// from start.
func checksum(start uint32, b []byte) uint16 {
	s := start
	for ; len(b) >= 2; b = b[2:] {
		s += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}
