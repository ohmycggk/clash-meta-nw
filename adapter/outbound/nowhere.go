package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"

	stdtls "crypto/tls"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	nwtransport "github.com/metacubex/mihomo/transport/nowhere"
	"github.com/metacubex/mihomo/transport/nowhere/core/morph"
	"github.com/metacubex/mihomo/transport/nowhere/core/qio"
	"github.com/metacubex/mihomo/transport/nowhere/core/vector"
	"github.com/metacubex/mihomo/transport/nowhere/core/wire"

	"github.com/metacubex/tls"
)

// Nowhere is the Nowhere 3.7.1 (nw3) proxy outbound. It speaks exactly one
// transport per endpoint: TLS over TCP or QUIC, pinned to TLS 1.3 and ALPN nw3.
// TCP enables the Vector's demand-driven Ember standby pool by default. QUIC
// decouples the first flow's setup result from session publication, so concurrent
// cold flows share the authenticated session without waiting on one another.
// Core Morph supplies TCP writev on the TLS carrier. Nowhere 2 keeps its own
// outbound in nowhere_v2.go; the two stacks share no handshake.
type Nowhere struct {
	*Base
	option *NowhereOption

	client  *vector.Client
	udpMode wire.UDPMode
}

// DialContext implements C.ProxyAdapter.
func (n *Nowhere) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	target, err := nw3Destination(metadata)
	if err != nil {
		return nil, err
	}
	conn, err := n.client.OpenTCP(ctx, target)
	if err != nil {
		return nil, err
	}
	return NewConn(conn, n), nil
}

// ListenPacketContext implements C.ProxyAdapter. The two Nowhere 3.6 UDP wire
// formats also differ in where the initial destination is resolved: socket mode
// resolves it locally with ResolveUDP, while target mode passes the domain to
// the Portal unresolved. The vendored Vector returns a datagram-oriented
// net.Conn (one Read/Write moves exactly one datagram), which is what
// NewPacketConn expects.
//
// Socket mode sends the address with every datagram (full-cone, one association
// may talk to many destinations) while target mode binds the flow to the single
// destination dialled here (legacy 3.5 shape).
func (n *Nowhere) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if metadata == nil {
		return nil, errors.New("nowhere: nil destination metadata")
	}
	if n.udpMode == wire.UDPSocket {
		// socket mode has no dial target to hand the Portal, and the read path
		// reports the datagram source, so the first destination must be
		// resolved locally instead.
		if err := n.ResolveUDP(ctx, metadata); err != nil {
			return nil, err
		}
		pc, err := n.client.OpenUDP(ctx)
		if err != nil {
			return nil, err
		}
		return NewPacketConn(N.NewThreadSafePacketConn(newNw3SocketPacketConn(pc, metadata)), n), nil
	}
	target, err := nw3Destination(metadata)
	if err != nil {
		return nil, err
	}
	pc, err := n.client.OpenUDPTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	return NewPacketConn(N.NewThreadSafePacketConn(newNw3UDPPacketConn(pc, metadata, target)), n), nil
}

// newNw3UDPPacketConn binds the address ReadFrom reports exactly once, at dial
// time, so the read path never has to touch the metadata again.
func newNw3UDPPacketConn(pc net.Conn, metadata *C.Metadata, target nwtransport.Nw3Target) *nw3UDPPacketConn {
	return &nw3UDPPacketConn{Conn: pc, remote: nw3ReadAddr(metadata, target)}
}

// nw3UDPPacketConn presents the vendored Vector's connected datagram socket
// (one Read/Write moves exactly one payload) as a net.PacketConn, so Mihomo's
// packet machinery can drive it. The flow is bound to a single target, so
// ReadFrom always reports that flow's address and WriteTo ignores the address.
type nw3UDPPacketConn struct {
	net.Conn
	remote net.Addr
}

func (c *nw3UDPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(p)
	return n, c.remote, err
}

// nw3ReadAddr is the address every successful ReadFrom reports. Mihomo's tunnel
// demands a *net.UDPAddr here: a nil net.Addr makes handleUDPToLocal fall back
// to the NAT key and log "wrongly implemented server" for every single
// datagram. The dial address is what that NAT key and the write-back expect, so
// a domain target reports the IP the flow was actually dialled to rather than
// the unresolved name.
func nw3ReadAddr(metadata *C.Metadata, target nwtransport.Nw3Target) *net.UDPAddr {
	if metadata != nil && metadata.DstIP.IsValid() {
		return net.UDPAddrFromAddrPort(metadata.AddrPort())
	}
	if target.Addr.IsValid() {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(target.Addr, target.Port))
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.IPv4Unspecified(), target.Port))
}

func (c *nw3UDPPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Conn.Write(p)
}

var _ net.PacketConn = (*nw3UDPPacketConn)(nil)

// nw3SocketBufferPool recycles the wire bodies socket mode moves in both
// directions. A body is the address followed by the payload and the vendored
// Vector drops anything longer than wire.MaxUDPPacket, so a smaller buffer
// cannot be used on either side.
var nw3SocketBufferPool = sync.Pool{
	New: func() any { return new([wire.MaxUDPPacket]byte) },
}

// newNw3SocketPacketConn presents the vendored Vector's addressed datagram
// socket (one Read/Write moves exactly one wire body, address included) as a
// net.PacketConn.
func newNw3SocketPacketConn(pc net.Conn, metadata *C.Metadata) *nw3SocketPacketConn {
	fallbackTarget, _ := nw3Destination(metadata)
	var fallbackIP netip.Addr
	if metadata != nil {
		fallbackIP = metadata.DstIP.Unmap()
	}
	return &nw3SocketPacketConn{Conn: pc, fallbackTarget: fallbackTarget, fallbackIP: fallbackIP}
}

// nw3SocketPacketConn is the Nowhere 3.6 socket-mode counterpart of
// nw3UDPPacketConn. It is not bound to one destination: every datagram carries
// its own address prefix, which is what makes the association full-cone. The
// fallback values are snapshots so later metadata mutations cannot retarget a
// packet or change the address reported for a domain reply.
type nw3SocketPacketConn struct {
	net.Conn
	fallbackTarget nwtransport.Nw3Target
	fallbackIP     netip.Addr
}

func (c *nw3SocketPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	var target nwtransport.Nw3Target
	var err error
	if addr == nil {
		target = c.fallbackTarget
	} else {
		target, err = nwtransport.Nw3TargetFromAddr(addr)
		if err != nil {
			// A non-nil invalid address must never be routed to the initial
			// target. Drop only this datagram and preserve the association.
			return len(p), nil
		}
	}
	bp := nw3SocketBufferPool.Get().(*[wire.MaxUDPPacket]byte)
	defer nw3SocketBufferPool.Put(bp)
	buf, err := wire.AppendTarget(bp[:0], target)
	if err != nil {
		return 0, err
	}
	if len(buf)+len(p) > wire.MaxUDPPacket {
		// Nowhere 3 has no UDP fragmentation: an oversized datagram is dropped
		// rather than failed, so the caller keeps its association.
		return len(p), nil
	}
	buf = append(buf, p...)
	if _, err := c.Conn.Write(buf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *nw3SocketPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bp := nw3SocketBufferPool.Get().(*[wire.MaxUDPPacket]byte)
	defer nw3SocketBufferPool.Put(bp)
	buf := bp[:]
	for {
		n, err := c.Conn.Read(buf)
		if err != nil {
			return 0, nil, err
		}
		target, offset, err := wire.DecodeTarget(buf[:n])
		if err != nil {
			// One malformed reply must not tear down Mihomo's UDP association.
			continue
		}
		from, err := nwtransport.Nw3AddrFromTarget(target)
		if err != nil {
			// A domain source address has no address before resolution, and the
			// receiving side needs a *net.UDPAddr to route the datagram back.
			fallbackIP := c.fallbackIP
			if !fallbackIP.IsValid() {
				fallbackIP = netip.IPv4Unspecified()
			}
			from = net.UDPAddrFromAddrPort(netip.AddrPortFrom(fallbackIP, target.Port))
		}
		return copy(p, buf[offset:n]), from, nil
	}
}

var _ net.PacketConn = (*nw3SocketPacketConn)(nil)

// SupportUOT implements C.ProxyAdapter. The vendored Vector carries a UDP
// association over the same carrier, so UoT is always available.
func (n *Nowhere) SupportUOT() bool {
	return true
}

// ProxyInfo implements C.ProxyAdapter.
func (n *Nowhere) ProxyInfo() C.ProxyInfo {
	info := n.Base.ProxyInfo()
	info.DialerProxy = n.option.DialerProxy
	return info
}

// Close implements C.ProxyAdapter. Vector.Close cancels Ember preparation and
// hard-closes its standby sockets, then closes every QUIC stream and session.
func (n *Nowhere) Close() error {
	if n.client != nil {
		return n.client.Close()
	}
	return nil
}

// nw3Destination converts Mihomo metadata to the typed Nowhere 3 target. A
// non-IP-literal Host always wins over an already-resolved DstIP so the
// original domain reaches the Portal as a Domain Target; the Portal resolves
// it.
func nw3Destination(metadata *C.Metadata) (nwtransport.Nw3Target, error) {
	if metadata == nil {
		return nwtransport.Nw3Target{}, errors.New("nowhere: nil destination metadata")
	}
	if metadata.Host != "" {
		if address, err := netip.ParseAddr(metadata.Host); err == nil {
			return nwtransport.NewNw3IPTarget(address.Unmap(), metadata.DstPort)
		}
		return nwtransport.NewNw3DomainTarget(metadata.Host, metadata.DstPort)
	}
	if metadata.DstIP.IsValid() {
		return nwtransport.NewNw3IPTarget(metadata.DstIP.Unmap(), metadata.DstPort)
	}
	return nwtransport.Nw3Target{}, errors.New("nowhere: empty destination")
}

// NewNowhere builds the Nowhere 3 outbound. The transport is resolved first
// so the Nowhere 2 knobs can be rejected before any socket work.
func NewNowhere(option NowhereOption) (*Nowhere, error) {
	if option.Password == "" {
		return nil, fmt.Errorf("nowhere %s: missing password", option.Name)
	}
	if option.Port <= 0 {
		return nil, fmt.Errorf("nowhere %s: invalid port %d", option.Name, option.Port)
	}
	if err := nwtransport.ValidateNowhereServiceKey(option.Password); err != nil {
		return nil, fmt.Errorf("nowhere %s: %w", option.Name, err)
	}
	netName, err := nwtransport.NowhereNet(option.Net)
	if err != nil {
		return nil, fmt.Errorf("nowhere %s: %w", option.Name, err)
	}
	morphCipher, err := nwtransport.ParseNowhereMorphCipher(option.Cipher)
	if err != nil {
		return nil, fmt.Errorf("nowhere %s: %w", option.Name, err)
	}
	morphGrade, err := nwtransport.ParseNowhereMorphGrade(option.Grade)
	if err != nil {
		return nil, fmt.Errorf("nowhere %s: %w", option.Name, err)
	}
	// udp-mode is validated even when udp: false: the wire format is stated by
	// the configuration, not by whether this profile happens to relay UDP.
	udpMode, err := nwtransport.ParseNowhereUDPMode(option.UDPMode)
	if err != nil {
		return nil, fmt.Errorf("nowhere %s: %w", option.Name, err)
	}
	if err := validateNowhereOutbound(option); err != nil {
		return nil, fmt.Errorf("nowhere %s: %w", option.Name, err)
	}

	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	serverName := option.Server
	if option.SNI != "" {
		serverName = option.SNI
	}

	base := NewBase(BaseOption{
		Name:         option.Name,
		Addr:         addr,
		Type:         C.Nowhere,
		ProviderName: option.ProviderName,
		UDP:          option.UDP,
		TFO:          option.TFO,
		MPTCP:        option.MPTCP,
		Interface:    option.Interface,
		RoutingMark:  option.RoutingMark,
		Prefer:       option.IPVersion,
	})
	hostDialer := option.NewDialer(base.DialOptions())
	morphEnabled := nwtransport.ResolveNowhereMorph(option.Morph, true)

	// The QUIC packet socket is sealed below QUIC on the host side; the TCP
	// transport is wrapped inside the vendored Vector, so only QUIC needs the
	// keys here.
	var morphKeys *morph.Keys
	datagramOverhead := 0
	if netName == nwtransport.NowhereNetUDP && morphEnabled {
		morphKeys, err = nwtransport.Nw3MorphKeysWithOptions(option.Password, morphCipher, morphGrade)
		if err != nil {
			return nil, fmt.Errorf("nowhere %s: %w", option.Name, err)
		}
		datagramOverhead = nwtransport.NowhereMorphDatagramOverhead
	}
	cfg := vector.Config{
		SharedKey:        option.Password,
		Morph:            morphEnabled,
		MorphCipher:      morphCipher,
		MorphGrade:       morphGrade,
		UDPMode:          udpMode,
		DatagramOverhead: datagramOverhead,
	}
	switch netName {
	case nwtransport.NowhereNetTCP:
		// Ember is demand-driven: no background dial starts until a real TLS
		// FlowRequest has been flushed. QUIC keeps Ember disabled.
		cfg.Ember = true
		cfg.PortalAddr = addr
		cfg.DialTCP = func(ctx context.Context, dialAddr string) (net.Conn, error) {
			return hostDialer.DialContext(ctx, "tcp", dialAddr)
		}
		tlsConfig, err := nw3ClientTLSConfig(option, serverName)
		if err != nil {
			return nil, err
		}
		cfg.TLS = tlsConfig
	default:
		quicTLSConfig, err := nw3QUICClientTLSConfig(option, serverName)
		if err != nil {
			return nil, err
		}
		packetDialer := nwtransport.NewSourceBoundDialer(nwtransport.DialPolicy{}, hostDialer)
		cc := orDefault(option.CongestionController, "bbr")
		cwnd := orInt(option.CWND, 32)
		cfg.DialQUIC = func(ctx context.Context) (qio.Conn, error) {
			return nwtransport.DialNowhereQUIC(
				ctx,
				packetDialer,
				addr,
				quicTLSConfig.Clone(),
				nil,
				morphKeys,
				cc,
				cwnd,
			)
		}
	}
	client, err := vector.New(cfg)
	if err != nil {
		return nil, err
	}

	return &Nowhere{Base: base, option: &option, client: client, udpMode: udpMode}, nil
}

// validateNowhereOutbound rejects the Nowhere 2 outbound fields. Nowhere 3
// uses one transport with fixed pooling, so up/down, mux, pool, the warm-dial
// knobs and the TLS-engine knobs (uTLS fingerprint, ECH) have no meaning here.
func validateNowhereOutbound(option NowhereOption) error {
	nw3, err := nwtransport.SelectNowhereStack(option.ALPN)
	if err != nil {
		return err
	}
	if !nw3 {
		return errors.New("alpn selects the Nowhere 2 stack; omit alpn or set it to nw3")
	}
	if option.Up != "" || option.Down != "" {
		return errors.New("up and down are Nowhere 2 options; set alpn to nw2 or remove them")
	}
	if option.Mux != nil {
		return errors.New("mux is a Nowhere 2 option; set alpn to nw2 or remove it")
	}
	if option.Pool != nil {
		return errors.New("pool is a Nowhere 2 option; set alpn to nw2 or remove it")
	}
	if option.PrewarmOnStart {
		return errors.New("prewarm-on-start is a Nowhere 2 option; set alpn to nw2 or remove it")
	}
	if option.MaxConcurrentDials != nil {
		return errors.New("max-concurrent-dials is a Nowhere 2 option; set alpn to nw2 or remove it")
	}
	if option.WarmBackoffInitial != nil || option.WarmBackoffMax != nil {
		return errors.New("warm backoff is a Nowhere 2 option; set alpn to nw2 or remove warm-backoff-initial and warm-backoff-max")
	}
	if option.Fingerprint != "" {
		return errors.New("fingerprint is a Nowhere 2 option; set alpn to nw2 or remove it")
	}
	if option.ClientFingerprint != "" {
		return errors.New("client-fingerprint is a Nowhere 2 option; set alpn to nw2 or remove it")
	}
	if len(option.ECHOpts.Config) > 0 {
		return errors.New("ech-opts is a Nowhere 2 option; set alpn to nw2 or remove it")
	}
	return nil
}

// nw3ClientTLSConfig is the standard-library client config the vendored Vector
// uses for the TCP carrier. Mihomo's effectiveTLS builds a metacubex/tls config
// (uTLS, ECH), so the nw3 client cannot reuse it: the two types are not
// convertible and Nowhere 3 pins TLS 1.3 with ALPN nw3 anyway.
func nw3ClientTLSConfig(option NowhereOption, serverName string) (*stdtls.Config, error) {
	pin, err := nwtransport.Nw3ParseCertificatePin(option.Pin)
	if err != nil {
		return nil, err
	}
	option.Pin = pin
	tlsConfig := &stdtls.Config{
		ServerName:         serverName,
		MinVersion:         stdtls.VersionTLS13,
		MaxVersion:         stdtls.VersionTLS13,
		NextProtos:         []string{nwtransport.NowhereALPN},
		ClientSessionCache: nil,
		InsecureSkipVerify: option.SkipCertVerify,
	}
	if pin != "" {
		verifier, err := nwtransport.Nw3PeerCertificatePinVerifier(pin)
		if err != nil {
			return nil, err
		}
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyPeerCertificate = verifier
	}
	return tlsConfig, nil
}

// nw3QUICClientTLSConfig is the metacubex/tls counterpart Mihomo's QUIC stack
// speaks. It mirrors nw3ClientTLSConfig: same pins, same TLS 1.3 / ALPN nw3, no
// session resumption.
func nw3QUICClientTLSConfig(option NowhereOption, serverName string) (*tls.Config, error) {
	pin, err := nwtransport.Nw3ParseCertificatePin(option.Pin)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		NextProtos:         []string{nwtransport.NowhereALPN},
		ClientSessionCache: nil,
		InsecureSkipVerify: option.SkipCertVerify,
	}
	if pin != "" {
		verifier, err := nwtransport.Nw3PeerCertificatePinVerifier(pin)
		if err != nil {
			return nil, err
		}
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyPeerCertificate = verifier
	}
	return tlsConfig, nil
}
