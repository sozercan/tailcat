// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"encoding/binary"
	"math/bits"
	"runtime"

	"github.com/tailscale/wireguard-go/device"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/types/ipproto"
	"tailscale.com/wgengine/filter"
)

const (
	// smallPathMTU is the smallest path MTU at which TCP through the tunnel
	// has to work. It is the least that IPv6 allows, and the MTU of
	// Tailscale's own interface, which tailcat may run over.
	smallPathMTU = header.IPv6MinimumMTU // 1280

	// smallPathTunnelMTU is the largest tunnel packet that fits in one
	// packet of smallPathMTU bytes, over IPv4 or IPv6, after the outer IP,
	// UDP and WireGuard headers. WireGuard pads what it encrypts to a
	// multiple of 16 bytes, so round down to one.
	smallPathTunnelMTU = (smallPathMTU -
		header.IPv6MinimumSize - // 40; IPv4's 20 leaves 20 to spare
		header.UDPMinimumSize - // 8
		device.MessageTransportSize) / // 32: 16 of header, 16 of tag
		device.PaddingMultiple * device.PaddingMultiple // 1200

	// maxSendMSS is the TCP MSS that makes segments with IPv6 in the tunnel
	// fit in smallPathTunnelMTU. Like any MSS it doesn't allow for TCP
	// options, which gVisor deducts itself.
	maxSendMSS = smallPathTunnelMTU -
		header.IPv6MinimumSize - // 40
		header.TCPMinimumSize // 20; leaves 1140
)

// clampSendMSS limits the TCP segments that this side sends to maxSendMSS, by
// lowering the MSS in the SYNs and SYN-ACKs that arrive from peers. The
// peers' own segments keep their size.
//
// It works around magicsock on Linux, which sends WireGuard packets in UDP
// GSO batches. The kernel refuses a batch with EMSGSIZE if its packets are
// larger than the path MTU, whereas it fragments single packets, and
// magicsock then drops the whole batch without falling back to single
// packets. So over a path with an MTU below 1344, such as through a VPN, a
// bulk transfer barely moves. Other systems, including Android, send single
// packets and don't need this.
//
// The limit doesn't depend on the path's MTU, because that isn't known when it
// matters. A connection's MSS is fixed as it opens, but the path can shrink
// later, and the kernel only learns of a small MTU beyond the first hop once a
// large packet has been refused there, if a router reports it at all.
//
// It must be called before tun starts.
func clampSendMSS(tun *tstun.Wrapper) {
	if runtime.GOOS != "linux" {
		return
	}
	next := tun.PreFilterPacketInboundFromWireGuard
	tun.PreFilterPacketInboundFromWireGuard = func(p *packet.Parsed, tun *tstun.Wrapper) filter.Response {
		if p.IPProto == ipproto.TCP && p.TCPFlags&packet.TCPSyn != 0 {
			clampMSSOption(p.Transport(), maxSendMSS)
		}
		if next != nil {
			return next(p, tun)
		}
		return filter.Accept
	}
}

// clampMSSOption lowers any MSS option above limit in the TCP segment seg to
// limit, in place, and updates the segment's checksum to match. It leaves a
// segment without an MSS option alone, as gVisor then assumes an MSS of 536.
//
// The segment comes from the network, so nothing in it can be trusted.
func clampMSSOption(seg []byte, limit uint16) {
	if len(seg) < header.TCPMinimumSize {
		return
	}
	end := int(header.TCP(seg).DataOffset())
	if end > len(seg) {
		return
	}
	for i := header.TCPMinimumSize; i < end; {
		switch seg[i] {
		case header.TCPOptionEOL:
			return
		case header.TCPOptionNOP:
			i++
			continue
		}
		if i+2 > end {
			return
		}
		size := int(seg[i+1])
		if size < 2 || i+size > end {
			return
		}
		if seg[i] == header.TCPOptionMSS && size == header.TCPOptionMSSLength {
			val := seg[i+2 : i+4]
			if was := binary.BigEndian.Uint16(val); was > limit {
				binary.BigEndian.PutUint16(val, limit)
				updateTCPChecksum(seg, i+2, was, limit)
			}
		}
		i += size
	}
}

// updateTCPChecksum updates the checksum of the TCP segment seg for a change
// of the 16-bit value at offset off from was to now, as in RFC 1624.
func updateTCPChecksum(seg []byte, off int, was, now uint16) {
	if off%2 != 0 {
		// The value straddles two of the words that the checksum adds up.
		was, now = bits.ReverseBytes16(was), bits.ReverseBytes16(now)
	}
	tcp := header.TCP(seg)
	sum := uint32(^tcp.Checksum()) + uint32(^was) + uint32(now)
	sum = sum&0xffff + sum>>16
	sum = sum&0xffff + sum>>16
	tcp.SetChecksum(^uint16(sum))
}
