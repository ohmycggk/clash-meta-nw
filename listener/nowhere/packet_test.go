package nowhere

import (
	"net"
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/nowhere/core/wire"
)

// nw3TestPacketMetadata is the metadata a socket-mode datagram was decoded
// from: it is only used as the WriteBack(nil) fallback target.
func nw3TestPacketMetadata(addr string, port uint16) *C.Metadata {
	return &C.Metadata{
		NetWork: C.UDP,
		DstIP:   netip.MustParseAddr(addr),
		DstPort: port,
	}
}

// TestV3SocketPacketWriteBack covers the answer path of a socket-mode portal
// packet: the source address must be prefixed to every answer, a nil address
// must fall back to the packet's own target, and answers that cannot be framed
// are dropped without ending the association.
func TestV3SocketPacketWriteBack(t *testing.T) {
	readTarget := func(t *testing.T, pipe *v3PacketPipe) wire.Target {
		t.Helper()
		select {
		case body := <-pipe.out:
			target, offset, err := wire.DecodeTarget(body)
			if err != nil {
				t.Fatalf("DecodeTarget: %v", err)
			}
			if string(body[offset:]) != "pong" {
				t.Fatalf("payload = %q, want %q", body[offset:], "pong")
			}
			return target
		default:
			t.Fatal("WriteBack queued no datagram")
			return wire.Target{}
		}
	}

	t.Run("explicit source address wins", func(t *testing.T) {
		pipe := newV3PacketPipe()
		packet := &v3SocketPacket{pc: pipe, metadata: nw3TestPacketMetadata("203.0.113.10", 80)}
		n, err := packet.WriteBack([]byte("pong"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.7:5353")))
		if err != nil || n != 4 {
			t.Fatalf("WriteBack = (%d, %v), want (4, nil)", n, err)
		}
		target := readTarget(t, pipe)
		if !target.IsIP() || target.Addr != netip.MustParseAddr("198.51.100.7") || target.Port != 5353 {
			t.Fatalf("framed target = %+v, want 198.51.100.7:5353", target)
		}
	})

	t.Run("nil address falls back to the packet target", func(t *testing.T) {
		pipe := newV3PacketPipe()
		packet := &v3SocketPacket{pc: pipe, metadata: nw3TestPacketMetadata("203.0.113.10", 80)}
		n, err := packet.WriteBack([]byte("pong"), nil)
		if err != nil || n != 4 {
			t.Fatalf("WriteBack = (%d, %v), want (4, nil)", n, err)
		}
		target := readTarget(t, pipe)
		if !target.IsIP() || target.Addr != netip.MustParseAddr("203.0.113.10") || target.Port != 80 {
			t.Fatalf("framed target = %+v, want 203.0.113.10:80", target)
		}
	})

	t.Run("non-nil invalid source is dropped without metadata fallback", func(t *testing.T) {
		var typedNil *net.UDPAddr
		for _, tc := range []struct {
			name string
			addr net.Addr
		}{
			{"zero port", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 0}},
			{"invalid domain", nw3TestInvalidAddr("bad_domain:53")},
			{"typed nil", typedNil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pipe := newV3PacketPipe()
				packet := &v3SocketPacket{pc: pipe, metadata: nw3TestPacketMetadata("203.0.113.10", 80)}
				if n, err := packet.WriteBack([]byte("pong"), tc.addr); n != 0 || err != nil {
					t.Fatalf("WriteBack = (%d, %v), want (0, nil)", n, err)
				}
				select {
				case body := <-pipe.out:
					t.Fatalf("invalid-source answer queued %v", body)
				default:
				}
				if n, err := packet.WriteBack([]byte("pong"), nil); n != 4 || err != nil {
					t.Fatalf("WriteBack(nil) after drop = (%d, %v), want (4, nil)", n, err)
				}
				if target := readTarget(t, pipe); target.Port != 80 {
					t.Fatalf("fallback target after drop = %+v, want port 80", target)
				}
			})
		}
	})

	t.Run("unframeable answer is dropped and the pipe stays usable", func(t *testing.T) {
		pipe := newV3PacketPipe()
		// Neither a usable address nor metadata: the answer cannot be framed,
		// so WriteBack reports success-with-drop and queues nothing.
		packet := &v3SocketPacket{pc: pipe}
		n, err := packet.WriteBack([]byte("pong"), nil)
		if err != nil || n != 0 {
			t.Fatalf("WriteBack = (%d, %v), want (0, nil)", n, err)
		}
		select {
		case body := <-pipe.out:
			t.Fatalf("dropped answer queued %v", body)
		default:
		}
	})

	t.Run("oversized answer is dropped and the pipe stays usable", func(t *testing.T) {
		pipe := newV3PacketPipe()
		packet := &v3SocketPacket{pc: pipe, metadata: nw3TestPacketMetadata("203.0.113.10", 80)}
		n, err := packet.WriteBack(make([]byte, wire.MaxUDPPacket), nil)
		if err != nil || n != wire.MaxUDPPacket {
			t.Fatalf("WriteBack(oversize) = (%d, %v), want (%d, nil)", n, err, wire.MaxUDPPacket)
		}
		select {
		case body := <-pipe.out:
			t.Fatalf("oversized answer queued %d bytes", len(body))
		default:
		}
	})

	t.Run("closed pipe reports net.ErrClosed", func(t *testing.T) {
		pipe := newV3PacketPipe()
		conn := pipe.netConn()
		_ = conn.Close()
		packet := &v3SocketPacket{pc: pipe, metadata: nw3TestPacketMetadata("203.0.113.10", 80)}
		if _, err := packet.WriteBack([]byte("pong"), nil); err != net.ErrClosed {
			t.Fatalf("WriteBack on a closed pipe = %v, want net.ErrClosed", err)
		}
	})
}

type nw3TestInvalidAddr string

func (a nw3TestInvalidAddr) Network() string { return "udp" }
func (a nw3TestInvalidAddr) String() string  { return string(a) }

// TestV3PacketConnWritePacket keeps the target and socket packet paths
// separate: target mode accepts a zero-length bare payload, while socket mode
// requires a valid encoded target and queues its decoded metadata with the
// copied payload. Drops never enter either queue.
func TestV3PacketConnWritePacket(t *testing.T) {
	packetWriter := func(t *testing.T, conn net.Conn) interface {
		WritePacket([]byte) (bool, error)
	} {
		t.Helper()
		pw, ok := conn.(interface {
			WritePacket([]byte) (bool, error)
		})
		if !ok {
			t.Fatalf("v3PacketConn %T does not implement WritePacket", conn)
		}
		return pw
	}
	ipTarget := mustNw3PacketTestTarget(t, "198.51.100.7", 5353)
	prefix, err := wire.AppendTarget(nil, ipTarget)
	if err != nil {
		t.Fatal(err)
	}
	frame := func(payload []byte) []byte {
		return append(append([]byte(nil), prefix...), payload...)
	}
	checkSocket := func(t *testing.T, pipe *v3PacketPipe, want []byte) {
		t.Helper()
		select {
		case pkt := <-pipe.socketIn:
			if pkt == nil || pkt.pc != pipe || pkt.metadata == nil {
				t.Fatalf("queued socket packet = %+v, want pipe and metadata", pkt)
			}
			if pkt.metadata.NetWork != C.UDP || pkt.metadata.Type != C.NOWHERE {
				t.Fatalf("queued metadata = %+v, want Nowhere UDP", pkt.metadata)
			}
			if !pkt.metadata.DstIP.IsValid() || pkt.metadata.DstIP != ipTarget.Addr || pkt.metadata.DstPort != ipTarget.Port {
				t.Fatalf("queued destination = %v:%d, want %s", pkt.metadata.DstIP, pkt.metadata.DstPort, ipTarget.HostPort())
			}
			if string(pkt.data) != string(want) {
				t.Fatalf("queued payload = %q, want %q", pkt.data, want)
			}
		default:
			t.Fatal("WritePacket queued no socket packet")
		}
		select {
		case pkt := <-pipe.socketIn:
			t.Fatalf("unexpected extra socket packet %+v", pkt)
		default:
		}
	}

	t.Run("target", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body []byte
			want bool
		}{
			{"empty payload", nil, true},
			{"payload", []byte("dns query"), true},
			{"boundary", make([]byte, wire.MaxUDPPacket), true},
			{"oversize", make([]byte, wire.MaxUDPPacket+1), false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pipe := newV3PacketPipe()
				conn := pipe.netConn()
				t.Cleanup(func() { _ = conn.Close() })
				written, err := packetWriter(t, conn).WritePacket(tc.body)
				if err != nil || written != tc.want {
					t.Fatalf("WritePacket = (%v, %v), want (%v, nil)", written, err, tc.want)
				}
				if tc.want {
					select {
					case body := <-pipe.in:
						if string(body) != string(tc.body) {
							t.Fatalf("queued payload = %q, want %q", body, tc.body)
						}
					default:
						t.Fatal("WritePacket queued no target payload")
					}
				}
				select {
				case body := <-pipe.in:
					t.Fatalf("unexpected target payload %v", body)
				default:
				}
			})
		}

		t.Run("Write accepts empty payload", func(t *testing.T) {
			pipe := newV3PacketPipe()
			conn := pipe.netConn()
			t.Cleanup(func() { _ = conn.Close() })
			if n, err := conn.Write(nil); n != 0 || err != nil {
				t.Fatalf("Write(nil) = (%d, %v), want (0, nil)", n, err)
			}
			select {
			case body := <-pipe.in:
				if len(body) != 0 {
					t.Fatalf("queued empty payload has %d bytes", len(body))
				}
			default:
				t.Fatal("Write(nil) queued no datagram")
			}
		})
	})

	t.Run("socket", func(t *testing.T) {
		boundaryPayload := make([]byte, wire.MaxUDPPacket-len(prefix))
		for _, tc := range []struct {
			name    string
			body    []byte
			payload []byte
			want    bool
		}{
			{"address and payload", frame([]byte("dns query")), []byte("dns query"), true},
			{"address and empty payload", frame(nil), nil, true},
			{"boundary", frame(boundaryPayload), boundaryPayload, true},
			{"invalid address", []byte{0xff, 0xff}, nil, false},
			{"truncated address", []byte{0x01, 192}, nil, false},
			{"zero port", []byte{0x01, 192, 0, 2, 1, 0, 0}, nil, false},
			{"empty domain", []byte{0x03, 0x00, 0x00, 53}, nil, false},
			{"invalid domain", []byte{0x03, 0x03, 'a', ' ', 'b', 0, 53}, nil, false},
			{"truncated ipv6", []byte{0x04, 0, 0}, nil, false},
			{"oversize", make([]byte, wire.MaxUDPPacket+1), nil, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pipe := newV3PacketPipe()
				conn := pipe.netSocketConn(&v3Upstream{})
				t.Cleanup(func() { _ = conn.Close() })
				written, err := packetWriter(t, conn).WritePacket(tc.body)
				if err != nil || written != tc.want {
					t.Fatalf("WritePacket = (%v, %v), want (%v, nil)", written, err, tc.want)
				}
				if tc.want {
					checkSocket(t, pipe, tc.payload)
				} else {
					select {
					case pkt := <-pipe.socketIn:
						t.Fatalf("dropped socket packet was queued %+v", pkt)
					default:
					}
				}
			})
		}

		t.Run("payload is copied", func(t *testing.T) {
			pipe := newV3PacketPipe()
			conn := pipe.netSocketConn(&v3Upstream{})
			t.Cleanup(func() { _ = conn.Close() })
			body := frame([]byte("dns query"))
			if written, err := packetWriter(t, conn).WritePacket(body); err != nil || !written {
				t.Fatalf("WritePacket = (%v, %v), want (true, nil)", written, err)
			}
			body[len(prefix)] = 'X'
			checkSocket(t, pipe, []byte("dns query"))
		})

		t.Run("Write delegates and reports consumed drops", func(t *testing.T) {
			pipe := newV3PacketPipe()
			conn := pipe.netSocketConn(&v3Upstream{})
			t.Cleanup(func() { _ = conn.Close() })
			body := frame([]byte("dns query"))
			if n, err := conn.Write(body); n != len(body) || err != nil {
				t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(body))
			}
			checkSocket(t, pipe, []byte("dns query"))

			invalid := []byte{0xff, 0xff}
			if n, err := conn.Write(invalid); n != len(invalid) || err != nil {
				t.Fatalf("Write(invalid) = (%d, %v), want (%d, nil)", n, err, len(invalid))
			}
			select {
			case pkt := <-pipe.socketIn:
				t.Fatalf("Write(invalid) queued %+v", pkt)
			default:
			}
		})

		t.Run("mapped ipv6 target retains codec contract", func(t *testing.T) {
			pipe := newV3PacketPipe()
			conn := pipe.netSocketConn(&v3Upstream{})
			t.Cleanup(func() { _ = conn.Close() })
			mapped := netip.MustParseAddr("::ffff:192.0.2.7")
			target, err := wire.NewIPTarget(mapped, 53)
			if err != nil {
				t.Fatal(err)
			}
			body, err := wire.AppendTarget(nil, target)
			if err != nil {
				t.Fatal(err)
			}
			body = append(body, []byte("mapped")...)
			if written, err := packetWriter(t, conn).WritePacket(body); err != nil || !written {
				t.Fatalf("WritePacket(mapped) = (%v, %v), want (true, nil)", written, err)
			}
			select {
			case pkt := <-pipe.socketIn:
				if pkt.metadata.DstIP != mapped || pkt.metadata.DstPort != 53 {
					t.Fatalf("mapped destination = %s:%d, want %s", pkt.metadata.DstIP, pkt.metadata.DstPort, mapped)
				}
				if string(pkt.data) != "mapped" {
					t.Fatalf("mapped payload = %q", pkt.data)
				}
			default:
				t.Fatal("valid mapped IPv6 datagram was dropped")
			}
		})
	})
}

func mustNw3PacketTestTarget(t *testing.T, host string, port uint16) wire.Target {
	t.Helper()
	target, err := wire.NewIPTarget(netip.MustParseAddr(host), port)
	if err != nil {
		t.Fatal(err)
	}
	return target
}
