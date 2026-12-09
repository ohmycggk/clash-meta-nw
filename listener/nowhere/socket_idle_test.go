package nowhere_test

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	nwlisten "github.com/metacubex/mihomo/listener/nowhere"
	nwruntime "github.com/metacubex/mihomo/transport/nowhere/core/runtime"
	"github.com/metacubex/mihomo/transport/nowhere/core/wire"
)

type nw3SocketIdleTunnel struct {
	C.Tunnel
	received atomic.Int32
	packet   chan struct{}
}

func (t *nw3SocketIdleTunnel) HandleUDPPacket(packet C.UDPPacket, _ *C.Metadata) {
	t.received.Add(1)
	select {
	case t.packet <- struct{}{}:
	default:
	}
	packet.Drop()
}

// TestNowhereV3SocketInvalidPacketsDoNotRefreshIdle drives a real socket-mode
// UDP flow through a Portal and Egress. After one valid packet, it continuously
// injects malformed address bodies directly at the wire layer. Those packets
// must be consumed as drops, keeping the flow alive only until the short
// NOW_UDP_IDLE_TIMEOUT expires.
func TestNowhereV3SocketInvalidPacketsDoNotRefreshIdle(t *testing.T) {
	const idle = 300 * time.Millisecond
	t.Setenv(nwruntime.EnvUDPIdleTimeout, idle.String())

	portal, err := nwlisten.New(LC.NowhereServer{
		Enable:      true,
		Listen:      "127.0.0.1:0",
		Password:    testNw3Password,
		Certificate: testCertificate,
		PrivateKey:  testPrivateKey,
		Net:         "tcp",
		UDPMode:     "socket",
		Egress:      true,
	}, inbound.NewListenConfig(), fakeTunnel{})
	if err != nil {
		t.Fatalf("nowhere.New: %v", err)
	}
	defer func() { _ = portal.Close() }()
	addrs := portal.AddrList()
	if len(addrs) != 1 {
		t.Fatalf("AddrList = %v, want one address", addrs)
	}
	_, portText, err := net.SplitHostPort(addrs[0])
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	tunnel := &nw3SocketIdleTunnel{packet: make(chan struct{}, 1)}
	egress, err := nwlisten.NewEgress(context.Background(), LC.NowhereEgress{
		Enable:         true,
		Server:         "127.0.0.1",
		Port:           port,
		Password:       testNw3Password,
		Net:            "tcp",
		UDPMode:        "socket",
		SkipCertVerify: true,
	}, tunnel)
	if err != nil {
		t.Fatalf("nowhere.NewEgress: %v", err)
	}
	if err := egress.Start(); err != nil {
		t.Fatalf("Egress.Start: %v", err)
	}
	defer func() { _ = egress.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("dial Portal: %v", err)
	}
	tlsConn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		NextProtos:         []string{wire.ALPN},
	})
	defer func() { _ = tlsConn.Close() }()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	state := tlsConn.ConnectionState()
	keyingMaterial, err := state.ExportKeyingMaterial(wire.ExporterLabel, nil, wire.ExporterLen)
	if err != nil || len(keyingMaterial) != wire.ExporterLen {
		t.Fatalf("ExportKeyingMaterial = %d bytes, %v", len(keyingMaterial), err)
	}
	var exporter wire.Exporter
	copy(exporter[:], keyingMaterial)
	creds, err := wire.NewCredentials(testNw3Password)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteAuthFrame(tlsConn, creds, wire.RoleVector, wire.AuthTLS, exporter); err != nil {
		t.Fatalf("WriteAuthFrame: %v", err)
	}
	if err := wire.WriteFlowRequestWithMode(tlsConn, wire.FlowUDP, wire.UDPSocket, wire.Target{}); err != nil {
		t.Fatalf("WriteFlowRequest: %v", err)
	}
	result, err := wire.ReadSetupResult(tlsConn)
	if err != nil || result != wire.SetupReady {
		t.Fatalf("ReadSetupResult = %v, %v; want READY", result, err)
	}
	_ = tlsConn.SetDeadline(time.Time{})

	validTarget, err := wire.NewIPTarget(netip.MustParseAddr("127.0.0.1"), 53)
	if err != nil {
		t.Fatal(err)
	}
	validBody, err := wire.AppendTarget(nil, validTarget)
	if err != nil {
		t.Fatal(err)
	}
	validBody = append(validBody, "valid"...)
	if err := wire.WriteUoT(tlsConn, validBody); err != nil {
		t.Fatalf("write valid datagram: %v", err)
	}
	select {
	case <-tunnel.packet:
	case <-time.After(2 * time.Second):
		t.Fatal("Egress did not receive the valid socket datagram")
	}
	if got := tunnel.received.Load(); got != 1 {
		t.Fatalf("Egress received %d datagrams, want the one valid packet", got)
	}
	tunnel.received.Store(0)

	readDone := make(chan error, 1)
	go func() {
		_, err := wire.ReadUoT(tlsConn)
		readDone <- err
	}()
	invalidBody := []byte{0xff, 0xff, 0x00}
	ticker := time.NewTicker(idle / 10)
	defer ticker.Stop()
	timeout := time.NewTimer(3 * idle)
	defer timeout.Stop()
	attempts := 0
	for {
		select {
		case err := <-readDone:
			if err == nil {
				t.Fatal("idle flow returned a datagram instead of closing")
			}
			if attempts < 3 {
				t.Fatalf("only %d invalid packets were injected before close", attempts)
			}
			if got := tunnel.received.Load(); got != 0 {
				t.Fatalf("Egress received %d invalid datagrams, want 0", got)
			}
			return
		case <-ticker.C:
			attempts++
			// A write error is expected once the idle flow closes; the read
			// side observes the same close and completes the assertion.
			_ = wire.WriteUoT(tlsConn, invalidBody)
		case <-timeout.C:
			t.Fatalf("invalid packets refreshed the UDP idle timer (%d attempts)", attempts)
		}
	}
}
