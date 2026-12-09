package nowhere_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	nwlisten "github.com/metacubex/mihomo/listener/nowhere"
	nwtransport "github.com/metacubex/mihomo/transport/nowhere"
)

const (
	nw3CompatIOTimeout      = 5 * time.Second
	nw3CompatMismatchWait   = time.Second
	nw3CompatMismatchDial   = 2 * time.Second
	nw3CompatFullConeTarget = "127.0.0.1:5353"
)

// TestNowhereV350ClassicTargetUDPModeEndToEnd covers the classic Nowhere 3.5
// target-mode shape on both carriers. TCP ignores the UDP mode, while each UDP
// association carries bare payloads for one target. The empty datagram is sent
// between two non-empty datagrams on the same PacketConn so a zero-length drop
// cannot be hidden by a later echo.
func TestNowhereV350ClassicTargetUDPModeEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name    string
		netName string
		cipher  string
		grade   string
	}{
		{name: "tcp/full-chacha-target", netName: nwtransport.NowhereNetTCP, cipher: "chacha", grade: "full"},
		{name: "quic/full-chacha-target", netName: nwtransport.NowhereNetUDP, cipher: "chacha", grade: "full"},
		{name: "tcp/core-aes-target", netName: nwtransport.NowhereNetTCP, cipher: "aes", grade: "core"},
		{name: "quic/core-aes-target", netName: nwtransport.NowhereNetUDP, cipher: "aes", grade: "core"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := startNw3TestServerWithUDPMode(t, tc.netName, true, tc.cipher, tc.grade, "target")
			client := newNw3TestClientWithUDPMode(t, port, tc.netName, true, tc.cipher, tc.grade, "target")

			t.Run("tcp-and-nonempty-udp", func(t *testing.T) {
				testNw3Forwarding(t, client)
			})
			t.Run("empty-udp-datagram", func(t *testing.T) {
				testNw3CompatTargetUDPDatagrams(t, client)
			})
		})
	}
}

func testNw3CompatTargetUDPDatagrams(t *testing.T, client *outbound.Nowhere) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := client.ListenPacketContext(ctx, &C.Metadata{Host: "127.0.0.1", DstPort: 5353})
	if err != nil {
		t.Fatalf("ListenPacketContext: %v", err)
	}
	defer func() { _ = pc.Close() }()
	_ = pc.SetDeadline(time.Now().Add(nw3CompatIOTimeout))

	destination := netip.MustParseAddrPort(nw3CompatFullConeTarget)
	for _, payload := range [][]byte{
		[]byte("before empty datagram"),
		{},
		[]byte("after empty datagram"),
	} {
		// Target mode is the legacy connected association: WriteTo ignores the
		// address and ReadFrom always reports the target selected at open time.
		n, err := pc.WriteTo(payload, nil)
		if err != nil {
			t.Fatalf("WriteTo(%d bytes): %v", len(payload), err)
		}
		if n != len(payload) {
			t.Fatalf("WriteTo(%d bytes) = %d, want %d", len(payload), n, len(payload))
		}

		buf := make([]byte, len(payload)+1)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom after %d-byte datagram: %v", len(payload), err)
		}
		if !bytes.Equal(buf[:n], payload) {
			t.Fatalf("UDP echo after %d-byte datagram = %q, want %q", len(payload), buf[:n], payload)
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			t.Fatalf("ReadFrom address = %T (%v), want *net.UDPAddr", addr, addr)
		}
		if got := udpAddr.AddrPort(); got != destination {
			t.Fatalf("ReadFrom address after %d-byte datagram = %s, want %s", len(payload), got, destination)
		}
	}
}

// TestNowhereV3SocketEmptyUDPDatagram verifies that an address-only socket-mode
// body is a real empty UDP datagram on both carriers, not a malformed packet.
func TestNowhereV3SocketEmptyUDPDatagram(t *testing.T) {
	for _, netName := range []string{nwtransport.NowhereNetTCP, nwtransport.NowhereNetUDP} {
		t.Run(netName, func(t *testing.T) {
			port := startNw3TestServerWithUDPMode(t, netName, true, "chacha", "full", "socket")
			client := newNw3TestClientWithUDPMode(t, port, netName, true, "chacha", "full", "socket")

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			pc, err := client.ListenPacketContext(ctx, &C.Metadata{Host: "127.0.0.1", DstPort: 5353})
			if err != nil {
				t.Fatalf("ListenPacketContext: %v", err)
			}
			defer func() { _ = pc.Close() }()
			_ = pc.SetDeadline(time.Now().Add(nw3CompatIOTimeout))
			destination := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(nw3CompatFullConeTarget))
			for _, payload := range [][]byte{[]byte("before empty datagram"), {}, []byte("after empty datagram")} {
				if n, err := pc.WriteTo(payload, destination); err != nil || n != len(payload) {
					t.Fatalf("WriteTo(%d bytes) = (%d, %v), want (%d, nil)", len(payload), n, err, len(payload))
				}
				buf := make([]byte, len(payload)+1)
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					t.Fatalf("ReadFrom after %d-byte datagram: %v", len(payload), err)
				}
				if !bytes.Equal(buf[:n], payload) {
					t.Fatalf("socket UDP echo = %q, want %q", buf[:n], payload)
				}
				udpAddr, ok := addr.(*net.UDPAddr)
				if !ok || udpAddr.AddrPort() != destination.AddrPort() {
					t.Fatalf("socket UDP source = %v (%T), want %s", addr, addr, destination)
				}
			}
		})
	}
}

// TestNowhereUDPModeMismatchKeepsTCPWorking proves both mismatch directions on
// both carriers. The UDP mode is part of a UDP FlowStart only; it must not
// prevent TCP flows on the same client, including after a rejected UDP attempt.
func TestNowhereUDPModeMismatchKeepsTCPWorking(t *testing.T) {
	// A socket client talking to a target server waits for a Target that the
	// socket request never sends. Bound that setup wait so the negative remains
	// quick without weakening the assertion that no UDP reply crosses the pair.
	t.Setenv("NOW_FLOW_SETUP_TIMEOUT", "1s")

	for _, netName := range []string{nwtransport.NowhereNetTCP, nwtransport.NowhereNetUDP} {
		t.Run(netName, func(t *testing.T) {
			for _, modes := range [][2]string{
				{"socket", "target"},
				{"target", "socket"},
			} {
				name := fmt.Sprintf("server-%s-client-%s", modes[0], modes[1])
				t.Run(name, func(t *testing.T) {
					port := startNw3TestServerWithUDPMode(t, netName, true, "chacha", "full", modes[0])
					client := newNw3TestClientWithUDPMode(t, port, netName, true, "chacha", "full", modes[1])

					t.Run("tcp-before-udp-mismatch", func(t *testing.T) {
						testNw3CompatTCPEcho(t, client, "before UDP mode mismatch")
					})
					t.Run("udp-mismatch-fails", func(t *testing.T) {
						testNw3CompatUDPMismatchFails(t, client)
					})
					t.Run("tcp-after-udp-mismatch", func(t *testing.T) {
						testNw3CompatTCPEcho(t, client, "after UDP mode mismatch")
					})
				})
			}
		})
	}
}

func testNw3CompatTCPEcho(t *testing.T, client *outbound.Nowhere, label string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), nw3CompatIOTimeout)
	defer cancel()
	conn, err := client.DialContext(ctx, &C.Metadata{Host: "example.com", DstPort: 80})
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(nw3CompatIOTimeout))

	payload := []byte("nw3 compat TCP echo: " + label)
	n, err := conn.Write(payload)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("Write = %d, want %d", n, len(payload))
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(buf, payload) {
		t.Fatalf("TCP echo = %q, want %q", buf, payload)
	}
}

func testNw3CompatUDPMismatchFails(t *testing.T, client *outbound.Nowhere) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), nw3CompatMismatchDial)
	defer cancel()
	pc, err := client.ListenPacketContext(ctx, &C.Metadata{Host: "127.0.0.1", DstPort: 5353})
	if err != nil {
		t.Logf("mismatched UDP association was rejected at open: %v", err)
		return
	}
	defer func() { _ = pc.Close() }()
	_ = pc.SetDeadline(time.Now().Add(nw3CompatMismatchWait))

	payload := []byte("must not cross a UDP mode mismatch")
	n, err := pc.WriteTo(payload, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353})
	if err != nil {
		t.Logf("mismatched UDP write failed: %v", err)
		return
	}
	if n != len(payload) {
		t.Fatalf("mismatched UDP WriteTo = %d, want %d", n, len(payload))
	}

	buf := make([]byte, 2048)
	n, addr, err := pc.ReadFrom(buf)
	if err == nil {
		t.Fatalf("mismatched UDP received %d bytes from %v: %q", n, addr, buf[:n])
	}
	t.Logf("mismatched UDP read failed as expected: %v", err)
}

// nw3CompatUDPTarget is a real UDP responder whose replies originate on a
// different socket from the destination that received the request. This makes
// the source address observable: falling back to the request's target metadata
// is wrong even though both addresses are ordinary loopback UDP endpoints.
type nw3CompatUDPTarget struct {
	destination     *net.UDPConn
	source          *net.UDPConn
	destinationAddr netip.AddrPort
	sourceAddr      netip.AddrPort
	errors          chan error
	done            chan struct{}
}

func newNw3CompatUDPTarget(t *testing.T) *nw3CompatUDPTarget {
	t.Helper()

	listen := func() *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		return conn
	}
	destination := listen()
	source := listen()
	target := &nw3CompatUDPTarget{
		destination:     destination,
		source:          source,
		destinationAddr: destination.LocalAddr().(*net.UDPAddr).AddrPort(),
		sourceAddr:      source.LocalAddr().(*net.UDPAddr).AddrPort(),
		errors:          make(chan error, 1),
		done:            make(chan struct{}),
	}
	if target.destinationAddr == target.sourceAddr {
		_ = destination.Close()
		_ = source.Close()
		t.Fatal("test UDP destination and reply source unexpectedly share an address")
	}

	go func() {
		defer close(target.done)
		buf := make([]byte, 2048)
		for {
			n, client, err := destination.ReadFrom(buf)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					target.report(fmt.Errorf("destination ReadFrom: %w", err))
				}
				return
			}
			payload := append([]byte(nil), buf[:n]...)
			if _, err := source.WriteTo(payload, client); err != nil {
				target.report(fmt.Errorf("reply-source WriteTo: %w", err))
				return
			}
		}
	}()

	t.Cleanup(func() {
		_ = destination.Close()
		_ = source.Close()
		select {
		case <-target.done:
		case <-time.After(time.Second):
			t.Errorf("UDP responder did not stop after its sockets closed")
		}
	})
	return target
}

func (t *nw3CompatUDPTarget) report(err error) {
	select {
	case t.errors <- err:
	default:
	}
}

// nw3CompatUDPRelayTunnel plays the tunnel side of the endpoint pair. Its UDP
// path is deliberately a real unconnected socket: it forwards to the requested
// destination, reads the kernel-reported source of the reply, and passes that
// source to WriteBack just as the core Direct upstream does.
type nw3CompatUDPRelayTunnel struct {
	fakeTunnel
	errors chan error
}

func (t *nw3CompatUDPRelayTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	defer packet.Drop()
	if metadata == nil || metadata.UDPAddr() == nil {
		t.report(errors.New("UDP packet has no destination metadata"))
		return
	}
	relay, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.report(fmt.Errorf("relay ListenPacket: %w", err))
		return
	}
	defer func() { _ = relay.Close() }()
	_ = relay.SetDeadline(time.Now().Add(nw3CompatIOTimeout))

	payload := packet.Data()
	n, err := relay.WriteTo(payload, metadata.UDPAddr())
	if err != nil {
		t.report(fmt.Errorf("relay WriteTo: %w", err))
		return
	}
	if n != len(payload) {
		t.report(fmt.Errorf("relay WriteTo = %d, want %d", n, len(payload)))
		return
	}
	buf := make([]byte, 64*1024)
	n, source, err := relay.ReadFrom(buf)
	if err != nil {
		t.report(fmt.Errorf("relay ReadFrom: %w", err))
		return
	}
	if _, err := packet.WriteBack(buf[:n], source); err != nil {
		t.report(fmt.Errorf("packet WriteBack: %w", err))
	}
}

func (t *nw3CompatUDPRelayTunnel) report(err error) {
	select {
	case t.errors <- err:
	default:
	}
}

func startNw3CompatSocketServer(t *testing.T, tunnel C.Tunnel) int {
	t.Helper()

	server, err := nwlisten.New(LC.NowhereServer{
		Enable:               true,
		Listen:               "127.0.0.1:0",
		Password:             testNw3Password,
		Certificate:          testCertificate,
		PrivateKey:           testPrivateKey,
		CongestionController: "bbr",
		Net:                  nwtransport.NowhereNetUDP,
		Morph:                true,
		Cipher:               "chacha",
		Grade:                "full",
		UDPMode:              "socket",
	}, inbound.NewListenConfig(), tunnel)
	if err != nil {
		t.Fatalf("nowhere.New: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })

	addrList := server.AddrList()
	if len(addrList) != 1 {
		t.Fatalf("AddrList = %v, want one address", addrList)
	}
	_, portStr, err := net.SplitHostPort(addrList[0])
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addrList[0], err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("port %q: %v", portStr, err)
	}
	return port
}

// TestNowhereV3QUICSocketFullConeRealSourceAddresses sends several datagrams to
// distinct real UDP targets through one PacketConn before reading any reply.
// Every target answers from its own second socket, so each ReadFrom must report
// that actual source address rather than the destination cached at open time.
func TestNowhereV3QUICSocketFullConeRealSourceAddresses(t *testing.T) {
	targets := make([]*nw3CompatUDPTarget, 3)
	for i := range targets {
		targets[i] = newNw3CompatUDPTarget(t)
	}
	tunnel := &nw3CompatUDPRelayTunnel{errors: make(chan error, 16)}
	port := startNw3CompatSocketServer(t, tunnel)
	client := newNw3TestClientWithUDPMode(t, port, nwtransport.NowhereNetUDP, true, "chacha", "full", "socket")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := client.ListenPacketContext(ctx, &C.Metadata{Host: "127.0.0.1", DstPort: 5353})
	if err != nil {
		t.Fatalf("ListenPacketContext: %v", err)
	}
	defer func() { _ = pc.Close() }()
	_ = pc.SetDeadline(time.Now().Add(nw3CompatIOTimeout))

	wantByPayload := make(map[string]*nw3CompatUDPTarget, len(targets))
	for i, target := range targets {
		payload := fmt.Sprintf("quic socket target %d", i)
		wantByPayload[payload] = target
		n, err := pc.WriteTo([]byte(payload), net.UDPAddrFromAddrPort(target.destinationAddr))
		if err != nil {
			t.Fatalf("WriteTo(%s): %v", target.destinationAddr, err)
		}
		if n != len(payload) {
			t.Fatalf("WriteTo(%s) = %d, want %d", target.destinationAddr, n, len(payload))
		}
	}

	seen := make(map[string]bool, len(targets))
	buf := make([]byte, 2048)
	for range targets {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case relayErr := <-tunnel.errors:
				t.Fatalf("ReadFrom: %v (relay error: %v)", err, relayErr)
			default:
				t.Fatalf("ReadFrom: %v", err)
			}
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			t.Fatalf("ReadFrom address = %T (%v), want *net.UDPAddr", addr, addr)
		}
		payload := string(buf[:n])
		target, ok := wantByPayload[payload]
		if !ok {
			t.Fatalf("unexpected or duplicate UDP reply %q from %s", payload, udpAddr.AddrPort())
		}
		if seen[payload] {
			t.Fatalf("duplicate UDP reply %q from %s", payload, udpAddr.AddrPort())
		}
		seen[payload] = true
		if got := udpAddr.AddrPort(); got != target.sourceAddr {
			t.Fatalf("reply %q source = %s, want real source %s (destination %s)", payload, got, target.sourceAddr, target.destinationAddr)
		}
		if got := udpAddr.AddrPort(); got == target.destinationAddr {
			t.Fatalf("reply %q used destination %s as its source", payload, got)
		}
	}
	if len(seen) != len(targets) {
		t.Fatalf("received %d distinct replies, want %d", len(seen), len(targets))
	}
	for _, target := range targets {
		select {
		case err := <-target.errors:
			t.Fatalf("UDP responder for %s: %v", target.destinationAddr, err)
		default:
		}
	}
	select {
	case err := <-tunnel.errors:
		t.Fatalf("UDP relay: %v", err)
	default:
	}
}
