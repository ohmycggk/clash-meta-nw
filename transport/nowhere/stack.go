package nowhere

import (
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/metacubex/mihomo/transport/nowhere/core/morph"
	nw2wire "github.com/metacubex/mihomo/transport/nowhere/core/nw2/wire"
	"github.com/metacubex/mihomo/transport/nowhere/core/wire"
)

// SelectNowhereStack reports which protocol stack one endpoint runs. An omitted
// ALPN, or a single value of NowhereALPN, selects Nowhere 3. Exactly nw2
// selects Nowhere 2. An empty name, more than one name, or any other protocol
// name is rejected.
func SelectNowhereStack(alpn []string) (nw3 bool, err error) {
	if len(alpn) == 0 {
		return true, nil
	}
	if len(alpn) != 1 {
		return false, errNowhereALPNCount()
	}
	if length := len(alpn[0]); length == 0 || length > 255 {
		return false, errNowhereALPNLength(length)
	}
	switch alpn[0] {
	case NowhereALPN:
		return true, nil
	case nw2wire.DefaultALPN:
		return false, nil
	default:
		return false, errNowhereALPNName(alpn[0])
	}
}

// ResolveNowhereMorph applies the per-stack Morph default: Nowhere 2 leaves the
// transform off, Nowhere 3 turns it on. An explicit value always wins.
func ResolveNowhereMorph(raw *bool, nw3 bool) bool {
	if raw != nil {
		return *raw
	}
	return nw3
}

// Nowhere 3 speaks exactly one transport per endpoint. tcp is TLS over TCP and
// udp is QUIC. Empty means tcp.
const (
	NowhereNetTCP = "tcp"
	NowhereNetUDP = "udp"
)

// NowhereNet resolves the single Nowhere 3 transport.
func NowhereNet(raw string) (string, error) {
	switch raw {
	case "", NowhereNetTCP:
		return NowhereNetTCP, nil
	case NowhereNetUDP:
		return NowhereNetUDP, nil
	default:
		return "", errNowhereNet(raw)
	}
}

// NowhereALPN is the only protocol identifier an nw3 carrier offers or
// accepts. The vendored stack pins it and never negotiates or falls back.
const NowhereALPN = wire.ALPN

// NowhereMorphDatagramOverhead is the 12-byte unmasked nonce prefix Morph UDP
// prepends to every QUIC datagram below QUIC. Subtracting it from the QUIC
// datagram budget keeps fragmented UDP payloads inside the path MTU.
const NowhereMorphDatagramOverhead = 12

// ParseNowhereMorphCipher resolves the Nowhere 3.6 Morph cipher option. An
// empty string selects the default AES-128-CTR cipher; any non-empty value must
// be strictly "chacha" or "aes" (case-sensitive).
func ParseNowhereMorphCipher(raw string) (morph.Cipher, error) {
	if raw == "" {
		return morph.CipherAES, nil
	}
	return morph.ParseCipher(raw)
}

// ParseNowhereMorphGrade resolves the Nowhere 3.6 Morph grade option. An empty
// string selects the default Core Morph grade; any non-empty value must be
// strictly "full" or "core" (case-sensitive).
func ParseNowhereMorphGrade(raw string) (morph.Grade, error) {
	if raw == "" {
		return morph.GradeCore, nil
	}
	return morph.ParseGrade(raw)
}

// ValidateNowhereServiceKey enforces the nw3 shared-key rule: exactly 32
// lowercase hexadecimal characters. Nowhere 2 accepts 32–64, so the check has
// to live at the nw3 boundary rather than in the shared credential helper.
func ValidateNowhereServiceKey(key string) error {
	return wire.ValidateServiceKey(key)
}

// Nw3Target is a Nowhere 3 destination. Port zero is invalid.
type Nw3Target = wire.Target

// Nw3UDPMode selects the request shape for a Nowhere 3 UDP Flow.
type Nw3UDPMode = wire.UDPMode

// ParseNowhereUDPMode resolves the Nowhere 3.6 udp-mode option. An empty string
// selects the default socket mode; any non-empty value must be strictly
// "socket" or "target" (case-sensitive).
func ParseNowhereUDPMode(raw string) (wire.UDPMode, error) {
	if raw == "" {
		return wire.UDPSocket, nil
	}
	mode, err := wire.ParseUDPMode(raw)
	if err != nil {
		return 0, fmt.Errorf("nowhere: %w", err)
	}
	return mode, nil
}

// NewNw3IPTarget constructs an IP target. The 3.7.1 codec preserves an
// IPv4-mapped IPv6 address as a 16-byte IPv6 target; host address conversion
// callers retain their existing explicit Unmap contract.
func NewNw3IPTarget(addr netip.Addr, port uint16) (Nw3Target, error) {
	return wire.NewIPTarget(addr, port)
}

// NewNw3DomainTarget constructs an ASCII/IDNA domain target.
func NewNw3DomainTarget(host string, port uint16) (Nw3Target, error) {
	return wire.NewDomainTarget(host, port)
}

// Nw3TargetFromAddr converts a host-stack address into a Nowhere 3 target.
// IPv4-mapped IPv6 addresses are unmapped and IPv6 zones dropped, because the
// nw3 wire target carries an address and a port only.
func Nw3TargetFromAddr(addr net.Addr) (Nw3Target, error) {
	if addr == nil {
		return Nw3Target{}, errNowhereAddr("<nil>")
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil || a.Port <= 0 || a.Port > 65535 {
			return Nw3Target{}, errNowhereAddr("<nil>")
		}
		return NewNw3IPTarget(a.AddrPort().Addr().Unmap().WithZone(""), uint16(a.Port))
	case *net.TCPAddr:
		if a == nil || a.Port <= 0 || a.Port > 65535 {
			return Nw3Target{}, errNowhereAddr("<nil>")
		}
		return NewNw3IPTarget(a.AddrPort().Addr().Unmap().WithZone(""), uint16(a.Port))
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return Nw3Target{}, errNowhereAddr(addr.String())
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return Nw3Target{}, errNowhereAddr(addr.String())
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return NewNw3IPTarget(ip.Unmap().WithZone(""), uint16(n))
	}
	return NewNw3DomainTarget(host, uint16(n))
}

// Nw3AddrFromTarget converts an IP target into a host-stack UDP address. A
// domain target has no address before resolution, so the caller decides the
// fallback.
func Nw3AddrFromTarget(t Nw3Target) (net.Addr, error) {
	if !t.IsIP() {
		return nil, errNowhereAddr(t.HostPort())
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(t.Addr.Unmap().WithZone(""), t.Port)), nil
}

// Nw3MorphKeys derives the Nowhere 3 Morph keys using the default AES-128-CTR
// cipher and the default Core Morph grade. The nw2 and nw3 key schedules are
// different, so the nw2 helper must not be reused here.
func Nw3MorphKeys(password string) *morph.Keys {
	keys := morph.Derive([]byte(password))
	return &keys
}

// Nw3MorphKeysWithCipher derives the Nowhere 3.6 Morph keys for the selected
// cipher (ChaCha20-IETF or AES-128-CTR) using the default Core Morph grade.
func Nw3MorphKeysWithCipher(password string, cipher morph.Cipher) (*morph.Keys, error) {
	keys, err := morph.DeriveWithCipher([]byte(password), cipher)
	if err != nil {
		return nil, err
	}
	return &keys, nil
}

// Nw3MorphKeysWithOptions derives the Nowhere 3.6 Morph keys for the selected
// cipher (ChaCha20-IETF or AES-128-CTR) and masking grade (full or core).
func Nw3MorphKeysWithOptions(password string, cipher morph.Cipher, grade morph.Grade) (*morph.Keys, error) {
	keys, err := morph.DeriveWithOptions([]byte(password), cipher, grade)
	if err != nil {
		return nil, err
	}
	return &keys, nil
}

// Nw3PeerCertificatePinVerifier builds a leaf-certificate pin verifier for the
// nw3 client TLS config. A pin is a plain SHA-256 over the DER leaf, so the
// nw2 wire helpers are reused as-is.
func Nw3PeerCertificatePinVerifier(pin string) (func([][]byte, [][]*x509.Certificate) error, error) {
	return nw2wire.PeerCertificatePinVerifier(pin)
}

// Nw3ParseCertificatePin normalizes a pin value: empty or the literal "none"
// disables pinning, a real pin is validated here so a bad value fails at
// construction instead of the first dial.
func Nw3ParseCertificatePin(pin string) (string, error) {
	return nw2wire.ParseCertificatePin(pin)
}

// Nw3LeafCertificateSHA256Hex renders a leaf certificate as the lowercase hex
// users copy into a pin= value.
func Nw3LeafCertificateSHA256Hex(raw []byte) string {
	return nw2wire.LeafCertificateSHA256Hex(raw)
}

func errNowhereALPNCount() error {
	return fmt.Errorf("nowhere: alpn must contain exactly one value")
}

func errNowhereALPNLength(length int) error {
	return fmt.Errorf("nowhere: invalid alpn length %d", length)
}

func errNowhereALPNName(name string) error {
	return fmt.Errorf("nowhere: alpn must be nw3 or nw2, got %q", name)
}

func errNowhereNet(raw string) error {
	return fmt.Errorf("nowhere: net must be %s or %s, got %q", NowhereNetTCP, NowhereNetUDP, raw)
}

func errNowhereAddr(raw string) error {
	return fmt.Errorf("nowhere: cannot use %q as a udp address", raw)
}
