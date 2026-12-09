package outbound

import (
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	nwtransport "github.com/metacubex/mihomo/transport/nowhere"
	"github.com/metacubex/mihomo/transport/nowhere/core/wire"
)

// datagramConn mirrors the connected datagram socket the vendored Vector hands
// back: one Read moves exactly one payload and carries no source address.
type datagramConn struct {
	net.Conn
	payload []byte
}

func (c *datagramConn) Read(p []byte) (int, error) {
	return copy(p, c.payload), nil
}

// ReadFrom must never report a nil net.Addr. Mihomo's tunnel demands a
// *net.UDPAddr there: a nil makes handleUDPToLocal fall back to the NAT key and
// log "server return a [<nil>] ... wrongly implemented server" once per
// datagram, which drowns the kernel log of a busy UDP client.
func TestNw3UDPPacketConnReadFromReportsAddr(t *testing.T) {
	tests := []struct {
		name     string
		metadata *C.Metadata
		target   nwtransport.Nw3Target
		want     string
	}{
		{
			name:     "resolved domain reports the dial address",
			metadata: &C.Metadata{NetWork: C.UDP, Host: "example.com", DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: 443},
			target:   mustDomainTarget(t, "example.com", 443),
			want:     "203.0.113.9:443",
		},
		{
			name:     "unresolved domain falls back to the target port",
			metadata: &C.Metadata{NetWork: C.UDP, Host: "example.com", DstPort: 443},
			target:   mustDomainTarget(t, "example.com", 443),
			want:     "0.0.0.0:443",
		},
		{
			name:     "ip target survives missing metadata ip",
			metadata: &C.Metadata{NetWork: C.UDP, DstPort: 53},
			target:   mustIPTarget(t, "192.0.2.7", 53),
			want:     "192.0.2.7:53",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pc := newNw3UDPPacketConn(&datagramConn{payload: []byte("quic")}, test.metadata, test.target)

			n, addr, err := pc.ReadFrom(make([]byte, 64))
			if err != nil {
				t.Fatalf("ReadFrom: %v", err)
			}
			if n != len("quic") {
				t.Fatalf("ReadFrom n = %d, want %d", n, len("quic"))
			}

			udpAddr, ok := addr.(*net.UDPAddr)
			if !ok || udpAddr == nil {
				t.Fatalf("ReadFrom addr = %v (%T), want *net.UDPAddr", addr, addr)
			}
			if got := udpAddr.AddrPort(); got != netip.MustParseAddrPort(test.want) {
				t.Fatalf("ReadFrom addr = %v, want %v", got, test.want)
			}
		})
	}
}

func mustDomainTarget(t *testing.T, host string, port uint16) nwtransport.Nw3Target {
	t.Helper()
	target, err := nwtransport.NewNw3DomainTarget(host, port)
	if err != nil {
		t.Fatalf("domain target %s: %v", host, err)
	}
	return target
}

func mustIPTarget(t *testing.T, addr string, port uint16) nwtransport.Nw3Target {
	t.Helper()
	target, err := nwtransport.NewNw3IPTarget(netip.MustParseAddr(addr), port)
	if err != nil {
		t.Fatalf("ip target %s: %v", addr, err)
	}
	return target
}

// nw3ScriptedConn stands in for the vendored Vector socket: every Read yields
// one complete wire body and every Write is captured for inspection.
type nw3ScriptedConn struct {
	net.Conn
	reads  [][]byte
	writes [][]byte
}

// nw3SocketTestAddr supplies arbitrary host-stack address strings to the
// socket-mode conversion path.
type nw3SocketTestAddr string

func (a nw3SocketTestAddr) Network() string { return "test" }
func (a nw3SocketTestAddr) String() string  { return string(a) }

func (c *nw3ScriptedConn) Read(p []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, io.EOF
	}
	body := c.reads[0]
	c.reads = c.reads[1:]
	return copy(p, body), nil
}

func (c *nw3ScriptedConn) Write(p []byte) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), p...))
	return len(p), nil
}

// TestNw3SocketPacketConnWriteToFramesAddress pins the 3.6.1 socket-mode body
// shape: every datagram is the destination address followed by the payload.
func TestNw3SocketPacketConnWriteToFramesAddress(t *testing.T) {
	metadata := &C.Metadata{NetWork: C.UDP, Host: "example.com", DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: 443}
	conn := &nw3ScriptedConn{}
	pc := newNw3SocketPacketConn(conn, metadata)

	payload := []byte("dns query")
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 5353}
	if n, err := pc.WriteTo(payload, addr); err != nil {
		t.Fatalf("WriteTo: %v", err)
	} else if n != len(payload) {
		t.Fatalf("WriteTo n = %d, want %d", n, len(payload))
	}
	if len(conn.writes) != 1 {
		t.Fatalf("writes = %d, want 1", len(conn.writes))
	}
	target, offset, err := wire.DecodeTarget(conn.writes[0])
	if err != nil {
		t.Fatalf("DecodeTarget: %v", err)
	}
	if got, want := target.HostPort(), "203.0.113.10:5353"; got != want {
		t.Fatalf("framed target = %s, want %s", got, want)
	}
	if got := string(conn.writes[0][offset:]); got != string(payload) {
		t.Fatalf("framed payload = %q, want %q", got, payload)
	}

	// A nil address falls back to the flow metadata, which still carries the
	// original domain so the Portal resolves it.
	if _, err := pc.WriteTo(payload, nil); err != nil {
		t.Fatalf("WriteTo(nil addr): %v", err)
	}
	target, _, err = wire.DecodeTarget(conn.writes[1])
	if err != nil {
		t.Fatalf("DecodeTarget: %v", err)
	}
	if target.IsIP() || target.Host != "example.com" || target.Port != 443 {
		t.Fatalf("fallback target = %+v, want example.com:443 domain", target)
	}
}

// TestNw3SocketPacketConnWriteToDropsInvalidAddr verifies that an invalid
// non-nil destination drops only its datagram and never falls back to the flow's
// initial target. A typed-nil UDP address is non-nil as a net.Addr and must be
// dropped the same way.
func TestNw3SocketPacketConnWriteToDropsInvalidAddr(t *testing.T) {
	conn := &nw3ScriptedConn{}
	metadata := &C.Metadata{NetWork: C.UDP, Host: "example.com", DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: 443}
	pc := newNw3SocketPacketConn(conn, metadata)
	payload := []byte("dns query")

	for _, tc := range []struct {
		name string
		addr net.Addr
	}{
		{"udp port zero", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 0}},
		{"invalid domain", nw3SocketTestAddr("bad host:443")},
		{"typed nil udp", (*net.UDPAddr)(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, err := pc.WriteTo(payload, tc.addr)
			if err != nil || n != len(payload) {
				t.Fatalf("WriteTo = (%d, %v), want (%d, nil)", n, err, len(payload))
			}
			if len(conn.writes) != 0 {
				t.Fatalf("writes = %d, want invalid datagram to be dropped", len(conn.writes))
			}
		})
	}

	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5353}
	if n, err := pc.WriteTo(payload, addr); err != nil || n != len(payload) {
		t.Fatalf("WriteTo(valid) = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if len(conn.writes) != 1 {
		t.Fatalf("writes = %d, want 1 after valid datagram", len(conn.writes))
	}
	target, offset, err := wire.DecodeTarget(conn.writes[0])
	if err != nil {
		t.Fatalf("DecodeTarget: %v", err)
	}
	if got, want := target.HostPort(), "192.0.2.1:5353"; got != want {
		t.Fatalf("framed target = %s, want %s", got, want)
	}
	if got := string(conn.writes[0][offset:]); got != string(payload) {
		t.Fatalf("framed payload = %q, want %q", got, payload)
	}
}

// TestNw3SocketPacketConnWriteToNilUsesConstructorFallback pins the fallback
// destination captured when the packet connection is created.
func TestNw3SocketPacketConnWriteToNilUsesConstructorFallback(t *testing.T) {
	conn := &nw3ScriptedConn{}
	metadata := &C.Metadata{NetWork: C.UDP, Host: "example.com", DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: 443}
	pc := newNw3SocketPacketConn(conn, metadata)

	metadata.Host = "changed.example"
	metadata.DstIP = netip.MustParseAddr("198.51.100.99")
	metadata.DstPort = 8443
	payload := []byte("dns query")
	if n, err := pc.WriteTo(payload, nil); err != nil || n != len(payload) {
		t.Fatalf("WriteTo(nil) = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if len(conn.writes) != 1 {
		t.Fatalf("writes = %d, want 1", len(conn.writes))
	}
	target, _, err := wire.DecodeTarget(conn.writes[0])
	if err != nil {
		t.Fatalf("DecodeTarget: %v", err)
	}
	if target.IsIP() || target.Host != "example.com" || target.Port != 443 {
		t.Fatalf("fallback target = %+v, want constructor-time example.com:443 domain", target)
	}
}

// TestNw3SocketPacketConnWriteToDropsOversize checks the no-fragmentation rule:
// a body longer than one Nowhere 3 datagram is dropped silently so the
// association survives, while a body that just fits is sent.
func TestNw3SocketPacketConnWriteToDropsOversize(t *testing.T) {
	conn := &nw3ScriptedConn{}
	pc := newNw3SocketPacketConn(conn, &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 53})
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}

	target, err := nwtransport.Nw3TargetFromAddr(addr)
	if err != nil {
		t.Fatalf("Nw3TargetFromAddr: %v", err)
	}
	framing, err := wire.AppendTarget(nil, target)
	if err != nil {
		t.Fatalf("AppendTarget: %v", err)
	}

	fit := make([]byte, wire.MaxUDPPacket-len(framing))
	if n, err := pc.WriteTo(fit, addr); err != nil || n != len(fit) {
		t.Fatalf("WriteTo(max size) = (%d, %v), want (%d, nil)", n, err, len(fit))
	}
	if len(conn.writes) != 1 || len(conn.writes[0]) != wire.MaxUDPPacket {
		t.Fatalf("writes = %d, last len = %d, want one %d-byte body", len(conn.writes), len(conn.writes[len(conn.writes)-1]), wire.MaxUDPPacket)
	}

	over := make([]byte, wire.MaxUDPPacket-len(framing)+1)
	if n, err := pc.WriteTo(over, addr); err != nil || n != len(over) {
		t.Fatalf("WriteTo(oversized) = (%d, %v), want (%d, nil)", n, err, len(over))
	}
	if len(conn.writes) != 1 {
		t.Fatalf("writes = %d, want echo of the oversized datagram to be dropped", len(conn.writes))
	}
}

// TestNw3SocketPacketConnReadFromDecodesAddress covers the two source-address
// shapes the Portal can send back. A domain target has no address of its own,
// so ReadFrom has to keep reporting the *net.UDPAddr the tunnel expects.
func TestNw3SocketPacketConnReadFromDecodesAddress(t *testing.T) {
	payload := []byte("answer")

	t.Run("ip target", func(t *testing.T) {
		body, err := wire.AppendTarget(nil, mustIPTarget(t, "203.0.113.10", 5353))
		if err != nil {
			t.Fatalf("AppendTarget: %v", err)
		}
		body = append(body, payload...)
		pc := newNw3SocketPacketConn(&nw3ScriptedConn{reads: [][]byte{body}}, &C.Metadata{NetWork: C.UDP, DstPort: 443})

		n, addr, err := pc.ReadFrom(make([]byte, 64))
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if got := string(payload[:n]); got != string(payload) {
			t.Fatalf("payload = %q, want %q", got, payload)
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			t.Fatalf("addr = %T, want *net.UDPAddr", addr)
		}
		if got, want := udpAddr.AddrPort(), netip.MustParseAddrPort("203.0.113.10:5353"); got != want {
			t.Fatalf("addr = %v, want %v", got, want)
		}
	})

	t.Run("domain target with resolved metadata", func(t *testing.T) {
		body, err := wire.AppendTarget(nil, mustDomainTarget(t, "example.com", 443))
		if err != nil {
			t.Fatalf("AppendTarget: %v", err)
		}
		body = append(body, payload...)
		metadata := &C.Metadata{NetWork: C.UDP, Host: "example.com", DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: 443}
		pc := newNw3SocketPacketConn(&nw3ScriptedConn{reads: [][]byte{body}}, metadata)

		if _, addr, err := pc.ReadFrom(make([]byte, 64)); err != nil {
			t.Fatalf("ReadFrom: %v", err)
		} else if got, want := addr.(*net.UDPAddr).AddrPort(), netip.MustParseAddrPort("203.0.113.9:443"); got != want {
			t.Fatalf("addr = %v, want %v", got, want)
		}
	})

	t.Run("domain target without resolved metadata", func(t *testing.T) {
		body, err := wire.AppendTarget(nil, mustDomainTarget(t, "example.com", 443))
		if err != nil {
			t.Fatalf("AppendTarget: %v", err)
		}
		body = append(body, payload...)
		pc := newNw3SocketPacketConn(&nw3ScriptedConn{reads: [][]byte{body}}, &C.Metadata{NetWork: C.UDP, Host: "example.com", DstPort: 443})

		if _, addr, err := pc.ReadFrom(make([]byte, 64)); err != nil {
			t.Fatalf("ReadFrom: %v", err)
		} else if got, want := addr.(*net.UDPAddr).AddrPort(), netip.MustParseAddrPort("0.0.0.0:443"); got != want {
			t.Fatalf("addr = %v, want %v", got, want)
		}
	})

	t.Run("domain target uses constructor fallback ip and reply port", func(t *testing.T) {
		body, err := wire.AppendTarget(nil, mustDomainTarget(t, "reply.example", 5353))
		if err != nil {
			t.Fatalf("AppendTarget: %v", err)
		}
		body = append(body, payload...)
		metadata := &C.Metadata{NetWork: C.UDP, Host: "example.com", DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: 443}
		pc := newNw3SocketPacketConn(&nw3ScriptedConn{reads: [][]byte{body}}, metadata)

		metadata.Host = "changed.example"
		metadata.DstIP = netip.MustParseAddr("198.51.100.99")
		metadata.DstPort = 8443
		if _, addr, err := pc.ReadFrom(make([]byte, 64)); err != nil {
			t.Fatalf("ReadFrom: %v", err)
		} else if got, want := addr.(*net.UDPAddr).AddrPort(), netip.MustParseAddrPort("203.0.113.9:5353"); got != want {
			t.Fatalf("addr = %v, want constructor fallback IP with reply target port %v", got, want)
		}
	})

	t.Run("truncated read is truncated not failed", func(t *testing.T) {
		body, err := wire.AppendTarget(nil, mustIPTarget(t, "192.0.2.1", 53))
		if err != nil {
			t.Fatalf("AppendTarget: %v", err)
		}
		body = append(body, []byte("0123456789")...)
		pc := newNw3SocketPacketConn(&nw3ScriptedConn{reads: [][]byte{body}}, &C.Metadata{NetWork: C.UDP, DstPort: 53})

		buf := make([]byte, 4)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if n != len(buf) || string(buf) != "0123" {
			t.Fatalf("ReadFrom = (%d, %q), want (4, \"0123\")", n, buf)
		}
	})

	t.Run("malformed body is skipped", func(t *testing.T) {
		body, err := wire.AppendTarget(nil, mustIPTarget(t, "192.0.2.1", 53))
		if err != nil {
			t.Fatalf("AppendTarget: %v", err)
		}
		body = append(body, payload...)
		conn := &nw3ScriptedConn{reads: [][]byte{{0xff, 0xff}, body}}
		pc := newNw3SocketPacketConn(conn, &C.Metadata{NetWork: C.UDP, DstPort: 53})

		n, addr, err := pc.ReadFrom(make([]byte, 64))
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if got := string(payload[:n]); got != string(payload) {
			t.Fatalf("payload = %q, want %q", got, payload)
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			t.Fatalf("addr = %T, want *net.UDPAddr", addr)
		}
		if got, want := udpAddr.AddrPort(), netip.MustParseAddrPort("192.0.2.1:53"); got != want {
			t.Fatalf("addr = %v, want %v", got, want)
		}
	})
}

// TestNewNowhereUDPMode covers the outbound wiring of the new option: an
// omitted value has to land as socket mode (the zero value of the type is
// also socket, so this guards against a Config left unassigned) and an invalid
// value has to fail construction with the wire wording.
func TestNewNowhereUDPMode(t *testing.T) {
	base := NowhereOption{
		Name: "nw-udp-mode", Server: "127.0.0.1", Port: 443,
		Password: "0123456789abcdef0123456789abcdef", Net: "tcp", UDP: true,
	}

	for _, tc := range []struct {
		raw  string
		want wire.UDPMode
	}{
		{"", wire.UDPSocket},
		{"socket", wire.UDPSocket},
		{"target", wire.UDPTarget},
	} {
		option := base
		option.UDPMode = tc.raw
		client, err := NewNowhere(option)
		if err != nil {
			t.Fatalf("NewNowhere(udp-mode=%q): %v", tc.raw, err)
		}
		if client.udpMode != tc.want {
			_ = client.Close()
			t.Fatalf("NewNowhere(udp-mode=%q).udpMode = %v, want %v", tc.raw, client.udpMode, tc.want)
		}
		if err := client.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}

	option := base
	option.UDPMode = "Socket"
	_, err := NewNowhere(option)
	if err == nil {
		t.Fatal("NewNowhere accepted udp-mode=Socket")
	}
	if !strings.Contains(err.Error(), "udp must be socket or target") {
		t.Fatalf("NewNowhere error = %v, want the wire wording", err)
	}
}
