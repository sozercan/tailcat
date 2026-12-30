// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
	"tailscale.com/wgengine/filter"
)

// maxSizeListener is a [nettype.PacketListener] that records the size of the
// largest datagram its sockets send.
type maxSizeListener struct {
	nettype.PacketListener
	max atomic.Int64
}

func (l *maxSizeListener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	pc, err := l.PacketListener.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return maxSizeConn{pc.(udpPacketConn), l}, nil
}

// udpPacketConn is what magicsock expects of a UDP socket.
type udpPacketConn interface {
	net.PacketConn
	nettype.PacketConn
}

type maxSizeConn struct {
	udpPacketConn
	l *maxSizeListener
}

func (c maxSizeConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	for n := int64(len(b)); ; {
		old := c.l.max.Load()
		if n <= old || c.l.max.CompareAndSwap(old, n) {
			return c.udpPacketConn.WriteToUDPAddrPort(b, addr)
		}
	}
}

// TestSmallPathMTU checks that TCP through the tunnel sends no UDP datagrams
// larger than a path with an MTU of 1280 carries, neither from the side that
// opens the connection nor from the one that accepts it. On Linux, magicsock
// loses larger ones; see [clampSendMSS].
func TestSmallPathMTU(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux limits its segments")
	}
	t.Parallel()
	synctest.Test(t, testSmallPathMTU)
}

func testSmallPathMTU(t *testing.T) {
	const size = 256 << 10
	mn := newMemNetForTest(t)
	var fromServer, fromClient maxSizeListener
	fromServer.PacketListener = &mn.nw
	fromClient.PacketListener = &mn.nw

	s := mn.newServer(t, "server")
	s.testNet.packetListener = &fromServer
	s.OnTCP = func(uint16) func(net.Conn) {
		return func(c net.Conn) {
			defer c.Close()
			io.CopyN(io.Discard, c, size)
			c.Write(make([]byte, size))
		}
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	c := mn.newClient(t, s, key.NewNode(), "client")
	c.testNet.packetListener = &fromClient
	PingForTest(t, s, c)

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	// Wait until both sides send directly, as the test can't see the sizes
	// of what goes over DERP.
	for {
		_, err := c.DiscoPing(ctx)
		if ctx.Err() != nil {
			t.Fatalf("no direct path: %v", err)
		}
		if ps := s.Status().Peer[c.PublicKey()]; err == nil && ps != nil && ps.CurAddr != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	conn, err := c.DialTCPPort(ctx, 80)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, conn); n != size || err != nil {
		t.Fatalf("read %d bytes, %v; want %d", n, err, size)
	}

	const limit = 1280 - header.IPv6MinimumSize - header.UDPMinimumSize
	for _, side := range []struct {
		name string
		l    *maxSizeListener
	}{{"client", &fromClient}, {"server", &fromServer}} {
		got := side.l.max.Load()
		if got < 1000 {
			t.Errorf("largest datagram from the %s is %d bytes; the transfer wasn't direct", side.name, got)
		}
		if got > limit {
			t.Errorf("largest datagram from the %s is %d bytes; want at most %d", side.name, got, limit)
		}
	}
}

// tcpPacketForTest returns an IPv4 or IPv6 packet holding a TCP segment with
// the given flags, options (padded to a multiple of 4 bytes) and payload, and
// with valid checksums.
func tcpPacketForTest(v6 bool, flags header.TCPFlags, opts, payload []byte) []byte {
	opts = append(bytes.Clone(opts), make([]byte, -len(opts)&3)...)
	segLen := header.TCPMinimumSize + len(opts) + len(payload)
	src, dst := tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
	ipLen := header.IPv4MinimumSize
	if v6 {
		src, dst = tcpip.AddrFrom16([16]byte{0: 0xfd, 15: 1}), tcpip.AddrFrom16([16]byte{0: 0xfd, 15: 2})
		ipLen = header.IPv6MinimumSize
	}
	b := make([]byte, ipLen+segLen)
	if v6 {
		header.IPv6(b).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(segLen),
			TransportProtocol: header.TCPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           src,
			DstAddr:           dst,
		})
	} else {
		header.IPv4(b).Encode(&header.IPv4Fields{
			TotalLength: uint16(len(b)),
			TTL:         64,
			Protocol:    uint8(header.TCPProtocolNumber),
			SrcAddr:     src,
			DstAddr:     dst,
		})
		header.IPv4(b).SetChecksum(^header.IPv4(b).CalculateChecksum())
	}
	tcp := header.TCP(b[ipLen:])
	tcp.Encode(&header.TCPFields{
		SrcPort:    1234,
		DstPort:    80,
		SeqNum:     0x01020304,
		DataOffset: uint8(header.TCPMinimumSize + len(opts)),
		Flags:      flags,
		WindowSize: 0xffff,
	})
	copy(tcp[header.TCPMinimumSize:], opts)
	copy(tcp[tcp.DataOffset():], payload)
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(segLen))
	tcp.SetChecksum(^tcp.CalculateChecksum(checksum.Checksum(payload, pseudo)))
	return b
}

func TestClampMSSOption(t *testing.T) {
	const (
		eol = header.TCPOptionEOL
		nop = header.TCPOptionNOP
		mss = header.TCPOptionMSS
	)
	tests := []struct {
		name string
		opts []byte
		want []byte // nil if unchanged
	}{
		{name: "none"},
		{name: "large", opts: []byte{mss, 4, 0x04, 0xc4}, want: []byte{mss, 4, 0x04, 0x74}},
		{name: "largest", opts: []byte{mss, 4, 0xff, 0xff}, want: []byte{mss, 4, 0x04, 0x74}},
		{name: "one-over", opts: []byte{mss, 4, 0x04, 0x75}, want: []byte{mss, 4, 0x04, 0x74}},
		{name: "at-limit", opts: []byte{mss, 4, 0x04, 0x74}},
		{name: "small", opts: []byte{mss, 4, 0x02, 0x18}},
		{name: "zero", opts: []byte{mss, 4, 0, 0}},
		{
			name: "after-others", // window scale, SACK permitted
			opts: []byte{3, 3, 7, 4, 2, nop, mss, 4, 0x05, 0xb4, eol},
			want: []byte{3, 3, 7, 4, 2, nop, mss, 4, 0x04, 0x74, eol},
		},
		{
			name: "odd-offset",
			opts: []byte{nop, mss, 4, 0x05, 0xb4, nop, nop, nop},
			want: []byte{nop, mss, 4, 0x04, 0x74, nop, nop, nop},
		},
		{
			name: "after-unknown",
			opts: []byte{254, 5, 1, 2, 3, mss, 4, 0x05, 0xb4},
			want: []byte{254, 5, 1, 2, 3, mss, 4, 0x04, 0x74},
		},
		{
			name: "twice", // gVisor uses the last one
			opts: []byte{mss, 4, 0x05, 0xb4, mss, 4, 0x05, 0xb5},
			want: []byte{mss, 4, 0x04, 0x74, mss, 4, 0x04, 0x74},
		},
		{name: "after-end", opts: []byte{eol, mss, 4, 0x05, 0xb4}},
		{name: "wrong-length", opts: []byte{mss, 3, 0x05, 0xb4}},
		{name: "zero-length", opts: []byte{mss, 0, 0x05, 0xb4}},
		{name: "unknown-zero-length", opts: []byte{254, 0, mss, 4, 0x05, 0xb4}},
		{name: "past-end", opts: []byte{nop, nop, mss, 4}},
		{name: "kind-only", opts: []byte{nop, nop, nop, mss}},
		{name: "unknown-past-end", opts: []byte{254, 200, mss, 4, 0x05, 0xb4}},
	}
	for _, v6 := range []bool{false, true} {
		for _, tt := range tests {
			for _, payload := range []string{"", "odd"} {
				b := tcpPacketForTest(v6, header.TCPFlagSyn, tt.opts, []byte(payload))
				want := bytes.Clone(b)
				if tt.want != nil {
					want = tcpPacketForTest(v6, header.TCPFlagSyn, tt.want, []byte(payload))
				}
				var p packet.Parsed
				p.Decode(b)
				clampMSSOption(p.Transport(), 1140)
				if !bytes.Equal(b, want) {
					t.Errorf("%s, v6=%v, payload %q:\n got %x\nwant %x", tt.name, v6, payload, b, want)
				}
			}
		}
	}
}

// TestClampSendMSS checks which packets the hook that [clampSendMSS] installs
// changes, and that it leaves the verdict to a hook that was there before.
func TestClampSendMSS(t *testing.T) {
	if runtime.GOOS != "linux" {
		var tun tstun.Wrapper
		clampSendMSS(&tun)
		if tun.PreFilterPacketInboundFromWireGuard != nil {
			t.Error("installed a hook; want none")
		}
		return
	}
	var plain, chained tstun.Wrapper
	clampSendMSS(&plain)
	chained.PreFilterPacketInboundFromWireGuard = func(*packet.Parsed, *tstun.Wrapper) filter.Response {
		return filter.Drop
	}
	clampSendMSS(&chained)

	opts := []byte{header.TCPOptionMSS, 4, 0x05, 0xb4}
	clamped := []byte{header.TCPOptionMSS, 4, 0x04, 0x74}
	for _, v6 := range []bool{false, true} {
		for _, tt := range []struct {
			flags header.TCPFlags
			want  []byte
		}{
			{header.TCPFlagSyn, clamped},
			{header.TCPFlagSyn | header.TCPFlagAck, clamped},
			{header.TCPFlagAck, opts},
		} {
			want := tcpPacketForTest(v6, tt.flags, tt.want, nil)
			for _, tun := range []struct {
				w    *tstun.Wrapper
				want filter.Response
			}{{&plain, filter.Accept}, {&chained, filter.Drop}} {
				var p packet.Parsed
				p.Decode(tcpPacketForTest(v6, tt.flags, opts, nil))
				if got := tun.w.PreFilterPacketInboundFromWireGuard(&p, tun.w); got != tun.want {
					t.Errorf("v6=%v, flags %v: verdict %v; want %v", v6, tt.flags, got, tun.want)
				}
				if got := p.Buffer(); !bytes.Equal(got, want) {
					t.Errorf("v6=%v, flags %v:\n got %x\nwant %x", v6, tt.flags, got, want)
				}
			}
		}
	}
}

// FuzzClampMSSOption checks that no segment makes [clampMSSOption] panic,
// that it changes nothing but the MSS and checksum, that a valid checksum
// stays valid, and that gVisor then reads an MSS within the limit.
func FuzzClampMSSOption(f *testing.F) {
	for _, opts := range [][]byte{
		nil,
		{2, 4, 0x05, 0xb4},
		{1, 2, 4, 0x05, 0xb4},
		{2, 4, 0x05, 0xb4, 2, 4, 0x05, 0xb4},
		{254, 0, 2, 4, 0xff, 0xff},
		{1, 1, 2, 4},
	} {
		f.Add(tcpPacketForTest(true, header.TCPFlagSyn, opts, nil)[header.IPv6MinimumSize:])
	}
	f.Fuzz(func(t *testing.T, seg []byte) {
		const limit = 1140
		got := bytes.Clone(seg)
		clampMSSOption(got, limit)
		if len(seg) < header.TCPMinimumSize || int(header.TCP(seg).DataOffset()) > len(seg) || header.TCP(seg).DataOffset() < header.TCPMinimumSize {
			if !bytes.Equal(got, seg) {
				t.Fatalf("changed a malformed segment:\n got %x\nfrom %x", got, seg)
			}
			return
		}
		if a, b := checksum.Checksum(seg, 0), checksum.Checksum(got, 0); a != b && a%0xffff != b%0xffff {
			t.Errorf("sum over the segment went from %#x to %#x\n got %x\nfrom %x", a, b, got, seg)
		}
		end := int(header.TCP(seg).DataOffset())
		if !bytes.Equal(got[:header.TCPChecksumOffset], seg[:header.TCPChecksumOffset]) || !bytes.Equal(got[end:], seg[end:]) {
			t.Errorf("changed more than the options and checksum:\n got %x\nfrom %x", got, seg)
		}
		before := header.ParseSynOptions(header.TCP(seg).Options(), false)
		after := header.ParseSynOptions(header.TCP(got).Options(), false)
		before.MSS = min(before.MSS, limit)
		if after != before {
			t.Errorf("options read as %+v; want %+v\n got %x\nfrom %x", after, before, got, seg)
		}
	})
}
