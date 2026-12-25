package gateway

import (
	"encoding/binary"
	"net/netip"
)

// Hand-made packets, for what an ordinary connection cannot send.

func sum(parts ...[]byte) uint16 {
	var n uint32
	for _, b := range parts {
		for i := 0; i+1 < len(b); i += 2 {
			n += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			n += uint32(b[len(b)-1]) << 8
		}
	}
	for n>>16 != 0 {
		n = n>>16 + n&0xffff
	}
	return ^uint16(n)
}

// segment fills in the checksum of a TCP, UDP or ICMPv6 message.
func segment(src, dst netip.Addr, proto byte, at int, b []byte) []byte {
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[:], uint16(len(b)))
	binary.BigEndian.PutUint16(tail[2:], uint16(proto))
	binary.BigEndian.PutUint16(b[at:], sum(src.AsSlice(), dst.AsSlice(), tail[:], b))
	return b
}

func tcpSYN(src, dst netip.Addr) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b, 40000)
	binary.BigEndian.PutUint16(b[2:], 80)
	b[7], b[12], b[13], b[14] = 1, 5<<4, 2, 4
	return segment(src, dst, 6, 16, b)
}

func udpTo(src, dst netip.Addr) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b, 40001)
	binary.BigEndian.PutUint16(b[2:], 80)
	b[5] = 12
	return segment(src, dst, 17, 6, b)
}

func ping(src, dst netip.Addr) (proto byte, b []byte) {
	if dst.Is6() {
		return 58, segment(src, dst, 58, 2, []byte{128, 0, 0, 0, 0, 7, 0, 1})
	}
	b = []byte{8, 0, 0, 0, 0, 7, 0, 1}
	binary.BigEndian.PutUint16(b[2:], sum(b))
	return 1, b
}

func ip4(src, dst netip.Addr, proto byte, body, options []byte, fragment uint16) []byte {
	h := make([]byte, 20, 60)
	h = append(h, options...)
	h[0] = 0x40 | byte(len(h)/4)
	binary.BigEndian.PutUint16(h[2:], uint16(len(h)+len(body)))
	h[5] = 77
	binary.BigEndian.PutUint16(h[6:], fragment)
	h[8], h[9] = 64, proto
	copy(h[12:], src.AsSlice())
	copy(h[16:], dst.AsSlice())
	binary.BigEndian.PutUint16(h[10:], sum(h))
	return append(h, body...)
}

func ip6(src, dst netip.Addr, next byte, body []byte) []byte {
	h := make([]byte, 40)
	h[0] = 6 << 4
	binary.BigEndian.PutUint16(h[4:], uint16(len(body)))
	h[6], h[7] = next, 64
	copy(h[8:], src.AsSlice())
	copy(h[24:], dst.AsSlice())
	return append(h, body...)
}

func ip(src, dst netip.Addr, proto byte, body []byte) []byte {
	if dst.Is6() {
		return ip6(src, dst, proto, body)
	}
	return ip4(src, dst, proto, body, nil, 0)
}

// plain is one packet of each kind.
func plain(src, dst netip.Addr) [][]byte {
	proto, echo := ping(src, dst)
	return [][]byte{ip(src, dst, 6, tcpSYN(src, dst)), ip(src, dst, 17, udpTo(src, dst)), ip(src, dst, proto, echo)}
}

// sourceRouted asks the allowed machine to pass the packet on to another.
func sourceRouted(src, via, dst netip.Addr) [][]byte {
	syn := tcpSYN(src, dst)
	if dst.Is4() {
		var out [][]byte
		for _, kind := range []byte{0x83, 0x89} { // loose and strict
			options := append(append([]byte{kind, 7, 4}, dst.AsSlice()...), 0)
			out = append(out, ip4(src, via, 6, syn, options, 0))
		}
		return out
	}
	old := append(append([]byte{6, 2, 0, 1, 0, 0, 0, 0}, dst.AsSlice()...), syn...)
	segments := append(append(append([]byte{6, 4, 4, 1, 1, 0, 0, 0}, dst.AsSlice()...), via.AsSlice()...), syn...)
	return [][]byte{ip6(src, via, 43, old), ip6(src, via, 43, segments)}
}

func fragments(src, dst netip.Addr) [][]byte {
	syn := append(tcpSYN(src, dst), make([]byte, 4)...)
	if dst.Is4() {
		return [][]byte{ip4(src, dst, 6, syn[:8], nil, 0x2000), ip4(src, dst, 6, syn[8:], nil, 1)}
	}
	part := func(offset uint16, more byte, body []byte) []byte {
		return ip6(src, dst, 44, append([]byte{6, 0, byte(offset >> 5), byte(offset<<3) | more, 0, 0, 0, 99}, body...))
	}
	return [][]byte{part(0, 1, syn[:8]), part(1, 0, syn[8:])}
}
