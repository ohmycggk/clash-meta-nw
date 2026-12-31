package outbound

import (
	"bufio"
	"context"
	stdtls "crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	nwtransport "github.com/metacubex/mihomo/transport/nowhere"
	"github.com/metacubex/mihomo/transport/nowhere/core/qio"
	"github.com/metacubex/mihomo/transport/nowhere/core/wire"

	"github.com/metacubex/tls"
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

const nw3OutboundTestPassword = "0123456789abcdef0123456789abcdef"

type nw3OutboundTLSRequest struct {
	peer *nw3OutboundTLSPeer
	kind wire.FlowKind
}

type nw3OutboundTLSPeer struct {
	id      int
	raw     net.Conn
	conn    *stdtls.Conn
	authed  chan struct{}
	reply   chan wire.SetupResult
	closed  chan struct{}
	closeMu sync.Once
}

func (p *nw3OutboundTLSPeer) close() {
	p.closeMu.Do(func() {
		_ = p.conn.Close()
		close(p.closed)
	})
}

// nw3OutboundTLSPortal is a deliberately small authenticated Portal. It stops
// after AuthFrame just like the real Portal, so Ember can retain a connection
// before its first FlowRequest. Requests and replies are controlled by tests.
type nw3OutboundTLSPortal struct {
	listener net.Listener
	creds    *wire.Credentials
	cert     stdtls.Certificate
	requests chan nw3OutboundTLSRequest
	peers    chan *nw3OutboundTLSPeer
	done     chan struct{}
	accepted atomic.Int32
	peersMu  sync.Mutex
	seen     map[int]*nw3OutboundTLSPeer
	wg       sync.WaitGroup
}

func newNw3OutboundTLSPortal(t *testing.T) *nw3OutboundTLSPortal {
	t.Helper()
	certPEM, keyPEM, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatalf("NewRandomTLSKeyPair: %v", err)
	}
	cert, err := stdtls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	creds, err := wire.NewCredentials(nw3OutboundTestPassword)
	if err != nil {
		t.Fatalf("NewCredentials: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	p := &nw3OutboundTLSPortal{
		listener: listener, creds: creds, cert: cert,
		requests: make(chan nw3OutboundTLSRequest, 16), peers: make(chan *nw3OutboundTLSPeer, 16), done: make(chan struct{}), seen: make(map[int]*nw3OutboundTLSPeer),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	t.Cleanup(func() {
		_ = p.listener.Close()
		close(p.done)
		p.wg.Wait()
	})
	return p
}

func (p *nw3OutboundTLSPortal) acceptLoop() {
	defer p.wg.Done()
	for {
		raw, err := p.listener.Accept()
		if err != nil {
			return
		}
		peer := &nw3OutboundTLSPeer{
			id:  int(p.accepted.Add(1)) - 1,
			raw: raw,
			conn: stdtls.Server(raw, &stdtls.Config{
				Certificates: []stdtls.Certificate{p.cert},
				MinVersion:   stdtls.VersionTLS13,
				MaxVersion:   stdtls.VersionTLS13,
				NextProtos:   []string{wire.ALPN},
			}),
			authed: make(chan struct{}), reply: make(chan wire.SetupResult, 1), closed: make(chan struct{}),
		}
		p.peersMu.Lock()
		p.seen[peer.id] = peer
		p.peersMu.Unlock()
		p.peers <- peer
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer peer.close()
			_ = peer.conn.SetDeadline(time.Now().Add(10 * time.Second))
			if err := peer.conn.Handshake(); err != nil {
				return
			}
			state := peer.conn.ConnectionState()
			exporter, err := state.ExportKeyingMaterial(wire.ExporterLabel, nil, wire.ExporterLen)
			if err != nil || len(exporter) != wire.ExporterLen {
				return
			}
			var exp wire.Exporter
			copy(exp[:], exporter)
			if _, err := wire.ReadAuthFrame(peer.conn, p.creds, wire.AuthTLS, exp); err != nil {
				return
			}
			close(peer.authed)
			kind, _, ok, err := wire.ReadFlowRequestWithMode(peer.conn, wire.UDPSocket)
			if err != nil || !ok {
				return
			}
			select {
			case p.requests <- nw3OutboundTLSRequest{peer: peer, kind: kind}:
			case <-peer.closed:
			case <-p.done:
				return
			}
			select {
			case result := <-peer.reply:
				_ = wire.WriteSetupResult(peer.conn, result)
			case <-peer.closed:
			case <-p.done:
				return
			}
			// An active flow is a byte stream. Keep consuming until the client
			// closes it so the handler also observes Close's socket cleanup.
			_, _ = io.Copy(io.Discard, peer.conn)
		}()
	}
}

func (p *nw3OutboundTLSPortal) port(t *testing.T) int {
	t.Helper()
	return p.listener.Addr().(*net.TCPAddr).Port
}

func (p *nw3OutboundTLSPortal) nextRequest(t *testing.T, wantPeer int) nw3OutboundTLSRequest {
	t.Helper()
	select {
	case request := <-p.requests:
		if wantPeer >= 0 && request.peer.id != wantPeer {
			t.Fatalf("FlowRequest arrived on peer %d, want reused peer %d", request.peer.id, wantPeer)
		}
		return request
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for FlowRequest on peer %d", wantPeer)
		return nw3OutboundTLSRequest{}
	}
}

func (p *nw3OutboundTLSPortal) waitPeer(t *testing.T, id int) *nw3OutboundTLSPeer {
	t.Helper()
	var peer *nw3OutboundTLSPeer
	for {
		p.peersMu.Lock()
		peer = p.seen[id]
		p.peersMu.Unlock()
		if peer != nil {
			break
		}
		select {
		case peer := <-p.peers:
			p.peersMu.Lock()
			p.seen[peer.id] = peer
			p.peersMu.Unlock()
			_ = peer
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for TLS peer %d", id)
		}
	}
	select {
	case <-peer.authed:
	case <-time.After(3 * time.Second):
		t.Fatalf("TLS peer %d was not authenticated", id)
		return nil
	}
	if id > 0 {
		// AuthFrame has no acknowledgement. Give the authenticated connection
		// time to cross prepareTLS's return and enter Ember's speculative read;
		// merely observing the server's AuthFrame read races publication.
		time.Sleep(100 * time.Millisecond)
	}
	return peer
}

func newNw3OutboundTLSTestClient(t *testing.T, port int) *Nowhere {
	t.Helper()
	off := false // Morph is irrelevant to session reuse and avoids prelude work.
	client, err := NewNowhere(NowhereOption{
		Name: "nw3-ember-test", Server: "127.0.0.1", Port: port,
		Password: nw3OutboundTestPassword, Net: nwtransport.NowhereNetTCP,
		SkipCertVerify: true, Morph: &off, UDP: true,
	})
	if err != nil {
		t.Fatalf("NewNowhere: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func nw3OutboundOpenTCP(t *testing.T, client *Nowhere) C.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, &C.Metadata{Host: "example.com", DstPort: 80})
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	return conn
}

func nw3OutboundPrimeTCP(t *testing.T, portal *nw3OutboundTLSPortal, client *Nowhere) *nw3OutboundTLSPeer {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		conn, err := client.DialContext(context.Background(), &C.Metadata{Host: "example.com", DstPort: 80})
		if err == nil {
			_ = conn.Close()
		}
		done <- err
	}()
	request := portal.nextRequest(t, 0)
	request.peer.reply <- wire.SetupReady
	if err := <-done; err != nil {
		t.Fatalf("initial DialContext: %v", err)
	}
	return request.peer
}

func TestNw3TCPDefaultEmberReusesStandbyAcrossTCPAndUDP(t *testing.T) {
	portal := newNw3OutboundTLSPortal(t)
	client := newNw3OutboundTLSTestClient(t, portal.port(t))
	nw3OutboundPrimeTCP(t, portal, client)
	portal.waitPeer(t, 1)

	// No second FlowRequest has been written, yet the default adapter must
	// prepare an authenticated standby. Its later request proves reuse.
	udpDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		pc, err := client.ListenPacketContext(ctx, &C.Metadata{Host: "127.0.0.1", DstPort: 53})
		if err == nil {
			_ = pc.Close()
		}
		udpDone <- err
	}()
	udpRequest := portal.nextRequest(t, 1)
	if udpRequest.kind != wire.FlowUDP {
		t.Fatalf("standby FlowStart = %v, want UDP", udpRequest.kind)
	}
	udpRequest.peer.reply <- wire.SetupReady
	if err := <-udpDone; err != nil {
		t.Fatalf("standby UDP association: %v", err)
	}
}

func TestNw3TCPEmberInvalidRequestRetriesColdOnce(t *testing.T) {
	portal := newNw3OutboundTLSPortal(t)
	client := newNw3OutboundTLSTestClient(t, portal.port(t))
	nw3OutboundPrimeTCP(t, portal, client)
	portal.waitPeer(t, 1)

	done := make(chan error, 1)
	go func() {
		conn, err := client.DialContext(context.Background(), &C.Metadata{Host: "example.com", DstPort: 80})
		if err == nil {
			_ = conn.Close()
		}
		done <- err
	}()
	claimed := portal.nextRequest(t, 1)
	claimed.peer.reply <- wire.SetupInvalidRequest

	// The stale claimed standby must be replaced by exactly one cold retry.
	// The retry receives a request without counting a second demand credit.
	retry := portal.nextRequest(t, -1)
	if retry.peer.id <= claimed.peer.id {
		t.Fatalf("cold retry reused rejected peer %d", retry.peer.id)
	}
	retry.peer.reply <- wire.SetupReady
	if err := <-done; err != nil {
		t.Fatalf("cold retry after INVALID_REQUEST: %v", err)
	}
	select {
	case extra := <-portal.requests:
		t.Fatalf("unexpected extra retry on peer %d", extra.peer.id)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestNw3TCPCloseReclaimsActiveAndEmberStandby(t *testing.T) {
	portal := newNw3OutboundTLSPortal(t)
	client := newNw3OutboundTLSTestClient(t, portal.port(t))
	nw3OutboundPrimeTCP(t, portal, client)
	portal.waitPeer(t, 1)

	// Open one flow on the standby and leave it active. Close must reclaim it.
	done := make(chan C.Conn, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, err := client.DialContext(ctx, &C.Metadata{Host: "example.com", DstPort: 80})
		if err != nil {
			done <- nil
			return
		}
		done <- conn
	}()
	active := portal.nextRequest(t, 1)
	active.peer.reply <- wire.SetupReady
	var activeConn C.Conn
	select {
	case activeConn = <-done:
		if activeConn == nil {
			t.Fatal("active DialContext failed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("active DialContext did not finish")
	}

	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Active TLS flows belong to their callers; Client.Close reclaims the
	// service-owned Ember inventory and QUIC sessions, not application conns.
	_ = activeConn.Close()
	select {
	case <-active.peer.closed:
	case <-time.After(time.Second):
		t.Fatalf("active flow peer %d stayed open after its conn closed", active.peer.id)
	}
	if _, err := client.DialContext(context.Background(), &C.Metadata{Host: "example.com", DstPort: 80}); err == nil {
		t.Fatal("DialContext succeeded after Close")
	}

	idlePortal := newNw3OutboundTLSPortal(t)
	idleClient := newNw3OutboundTLSTestClient(t, idlePortal.port(t))
	baseline := runtime.NumGoroutine()
	nw3OutboundPrimeTCP(t, idlePortal, idleClient)
	standby := idlePortal.waitPeer(t, 1)
	if err := idleClient.Close(); err != nil {
		t.Fatalf("idle Close: %v", err)
	}
	select {
	case <-standby.closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not reclaim the idle Ember standby")
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > baseline+2 && time.Now().Before(deadline) {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseline+2 {
		t.Fatalf("Close leaked Ember goroutines: got %d, baseline %d", got, baseline)
	}
}

type nw3OutboundQUICRequest struct {
	peer *nw3OutboundQUICPeer
	kind wire.FlowKind
}

type nw3OutboundQUICPeer struct {
	id      int
	conn    qio.Conn
	streams []qio.Stream
}

type nw3OutboundTrackingListener struct {
	qio.Listener
	accepted atomic.Int32
	releases atomic.Int32
}

func (l *nw3OutboundTrackingListener) Accept(ctx context.Context) (qio.Conn, error) {
	conn, err := l.Listener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return &nw3OutboundTrackingConn{Conn: conn, releases: &l.releases}, nil
}

type nw3OutboundTrackingConn struct {
	qio.Conn
	releases *atomic.Int32
}

func (c *nw3OutboundTrackingConn) ReleasePreAuth() { c.releases.Add(1) }

// TestNw3QUICFirstConcurrentFlowsShareColdSession verifies 3.7.1's publication
// point: stream 1's FlowRequest is visible while stream 0 still has no
// SetupResult, and both flows use one physical QUIC connection.
func TestNw3QUICFirstConcurrentFlowsShareColdSession(t *testing.T) {
	certPEM, keyPEM, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatalf("NewRandomTLSKeyPair: %v", err)
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listener, err := nwtransport.ListenNowhereQUIC(ctx, packetConn, &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13, NextProtos: []string{wire.ALPN},
	}, nil, nil, "", 0)
	if err != nil {
		t.Fatalf("ListenNowhereQUIC: %v", err)
	}
	tracked := &nw3OutboundTrackingListener{Listener: listener}
	defer func() { _ = tracked.Close(); _ = packetConn.Close() }()

	requests := make(chan nw3OutboundQUICRequest, 4)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := tracked.Accept(ctx)
		if err != nil {
			serverErr <- err
			return
		}
		tracked.accepted.Add(1)
		first, err := conn.AcceptStream(ctx)
		if err != nil {
			serverErr <- fmt.Errorf("authentication stream: %w", err)
			return
		}
		if first.ID() != 0 {
			serverErr <- fmt.Errorf("authentication stream: id=%d err=%v", first.ID(), err)
			return
		}
		exporter, err := conn.Exporter()
		if err != nil || len(exporter) != wire.ExporterLen {
			serverErr <- fmt.Errorf("exporter: len=%d err=%v", len(exporter), err)
			return
		}
		var exp wire.Exporter
		copy(exp[:], exporter)
		creds, _ := wire.NewCredentials(nw3OutboundTestPassword)
		reader := bufio.NewReader(first)
		if _, err := wire.ReadAuthFrame(reader, creds, wire.AuthQUIC, exp); err != nil {
			serverErr <- err
			return
		}
		conn.(qio.PreAuth).ReleasePreAuth()
		peer := &nw3OutboundQUICPeer{id: 0, conn: conn}
		for i := 0; i < 2; i++ {
			stream := first
			if len(peer.streams) == 1 {
				stream, err = conn.AcceptStream(ctx)
				if err != nil {
					serverErr <- err
					return
				}
			}
			peer.streams = append(peer.streams, stream)
			kind, _, ok, err := wire.ReadFlowRequestWithMode(readerForStream(reader, stream, len(peer.streams) == 1), wire.UDPSocket)
			if err != nil || !ok {
				serverErr <- fmt.Errorf("FlowRequest: ok=%v err=%v", ok, err)
				return
			}
			requests <- nw3OutboundQUICRequest{peer: peer, kind: kind}
		}
		// Both requests are now visible. Only now acknowledge either flow.
		for _, stream := range peer.streams {
			_ = wire.WriteSetupResult(stream, wire.SetupReady)
		}
		serverErr <- nil
		<-ctx.Done()
		_ = conn.CloseWithError(0, "")
	}()

	off := false
	client, err := NewNowhere(NowhereOption{
		Name: "nw3-quic-cold-test", Server: "127.0.0.1", Port: packetConn.LocalAddr().(*net.UDPAddr).Port,
		Password: nw3OutboundTestPassword, Net: nwtransport.NowhereNetUDP,
		SkipCertVerify: true, Morph: &off, UDP: true,
	})
	if err != nil {
		t.Fatalf("NewNowhere: %v", err)
	}
	defer func() { _ = client.Close() }()

	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			dialCtx, dialCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer dialCancel()
			conn, err := client.DialContext(dialCtx, &C.Metadata{Host: "example.com", DstPort: 80})
			if err == nil {
				_ = conn.Close()
			}
			results <- err
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case request := <-requests:
			if request.peer.id != 0 || request.kind != wire.FlowTCP {
				t.Fatalf("request = peer %d kind %v, want peer 0 TCP", request.peer.id, request.kind)
			}
		case err := <-serverErr:
			if err == nil {
				serverErr = nil
				continue
			}
			t.Fatalf("QUIC Portal: %v", err)
		case <-time.After(3 * time.Second):
			t.Fatal("second FlowRequest waited for the first SetupResult")
		}
	}
	for i := 0; i < 2; i++ {
		if err := <-results; err != nil {
			t.Fatalf("concurrent DialContext: %v", err)
		}
	}
	if serverErr != nil {
		if err := <-serverErr; err != nil {
			t.Fatalf("QUIC Portal: %v", err)
		}
	}
	if got := tracked.accepted.Load(); got != 1 {
		t.Fatalf("accepted QUIC connections = %d, want 1", got)
	}
	if got := tracked.releases.Load(); got != 1 {
		t.Fatalf("ReleasePreAuth calls = %d, want 1", got)
	}
}

func readerForStream(first *bufio.Reader, stream qio.Stream, firstStream bool) *bufio.Reader {
	if firstStream {
		return first
	}
	return bufio.NewReader(stream)
}
