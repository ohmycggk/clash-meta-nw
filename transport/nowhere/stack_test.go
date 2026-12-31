package nowhere

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/transport/nowhere/core/wire"
)

// TestParseNowhereUDPMode pins the 3.6.1 default and the strict, case-sensitive
// option grammar. An omitted udp-mode is socket; everything else has to be one
// of the two literal lower-case words.
func TestParseNowhereUDPMode(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want wire.UDPMode
	}{
		{"", wire.UDPSocket},
		{"socket", wire.UDPSocket},
		{"target", wire.UDPTarget},
	} {
		got, err := ParseNowhereUDPMode(tc.raw)
		if err != nil {
			t.Fatalf("ParseNowhereUDPMode(%q): %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ParseNowhereUDPMode(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}

	for _, bad := range []string{"SOCKET", "Target", "SOCket", "sock", "udp", "none", " socket", "socket "} {
		got, err := ParseNowhereUDPMode(bad)
		if err == nil {
			t.Fatalf("ParseNowhereUDPMode(%q) = %v, want error", bad, got)
		}
		if !strings.Contains(err.Error(), "udp must be socket or target") {
			t.Fatalf("ParseNowhereUDPMode(%q) error = %v, want the wire wording", bad, err)
		}
	}
}

// nw3TestAddr is a host-stack address whose String is not host:port parseable
// by net.SplitHostPort, exercising the domain branch of Nw3TargetFromAddr.
type nw3TestAddr string

func (a nw3TestAddr) Network() string { return "test" }
func (a nw3TestAddr) String() string  { return string(a) }

func TestNw3TargetFromAddr(t *testing.T) {
	t.Run("udp ipv4", func(t *testing.T) {
		target, err := Nw3TargetFromAddr(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 53})
		if err != nil {
			t.Fatalf("Nw3TargetFromAddr: %v", err)
		}
		if !target.IsIP() || target.Addr.String() != "192.0.2.7" || target.Port != 53 {
			t.Fatalf("target = %+v, want 192.0.2.7:53 ip", target)
		}
	})

	t.Run("tcp ipv4", func(t *testing.T) {
		target, err := Nw3TargetFromAddr(&net.TCPAddr{IP: net.IPv4(198, 51, 100, 9), Port: 443})
		if err != nil {
			t.Fatalf("Nw3TargetFromAddr: %v", err)
		}
		if !target.IsIP() || target.Addr.String() != "198.51.100.9" || target.Port != 443 {
			t.Fatalf("target = %+v, want 198.51.100.9:443 ip", target)
		}
	})

	t.Run("ipv4 mapped is unmapped", func(t *testing.T) {
		ip := net.ParseIP("192.0.2.7").To16()
		addr := &net.UDPAddr{IP: ip, Port: 53}

		target, err := Nw3TargetFromAddr(addr)
		if err != nil {
			t.Fatalf("Nw3TargetFromAddr: %v", err)
		}
		if !target.IsIP() || target.Addr.Is4In6() || target.Addr.String() != "192.0.2.7" {
			t.Fatalf("target = %+v, want unmapped 192.0.2.7", target)
		}
	})

	t.Run("ipv6 zone is dropped", func(t *testing.T) {
		target, err := Nw3TargetFromAddr(&net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0", Port: 53})
		if err != nil {
			t.Fatalf("Nw3TargetFromAddr: %v", err)
		}
		if !target.IsIP() || target.Addr.String() != "fe80::1" || target.Addr.Zone() != "" {
			t.Fatalf("target = %+v, want zone-free fe80::1", target)
		}
	})

	t.Run("hostport ip", func(t *testing.T) {
		target, err := Nw3TargetFromAddr(nw3TestAddr("203.0.113.5:8080"))
		if err != nil {
			t.Fatalf("Nw3TargetFromAddr: %v", err)
		}
		if !target.IsIP() || target.Addr.String() != "203.0.113.5" || target.Port != 8080 {
			t.Fatalf("target = %+v, want 203.0.113.5:8080 ip", target)
		}
	})

	t.Run("hostport domain", func(t *testing.T) {
		target, err := Nw3TargetFromAddr(nw3TestAddr("example.com:443"))
		if err != nil {
			t.Fatalf("Nw3TargetFromAddr: %v", err)
		}
		if target.IsIP() || target.Host != "example.com" || target.Port != 443 {
			t.Fatalf("target = %+v, want example.com:443 domain", target)
		}
	})

	for _, tc := range []struct {
		name string
		addr net.Addr
	}{
		{"nil", nil},
		{"missing port", nw3TestAddr("example.com")},
		{"bad port", nw3TestAddr("example.com:https")},
		{"port overflow", nw3TestAddr("example.com:70000")},
		{"port zero", nw3TestAddr("example.com:0")},
		{"invalid ip", &net.UDPAddr{Port: 53}},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			if _, err := Nw3TargetFromAddr(tc.addr); err == nil {
				t.Fatalf("Nw3TargetFromAddr(%v) = nil error, want error", tc.addr)
			}
		})
	}
}

func TestNw3TargetFromAddrTypedNil(t *testing.T) {
	for _, tc := range []struct {
		name string
		addr net.Addr
	}{
		{"udp", (*net.UDPAddr)(nil)},
		{"tcp", (*net.TCPAddr)(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Nw3TargetFromAddr(%T) panicked: %v", tc.addr, r)
				}
			}()
			if _, err := Nw3TargetFromAddr(tc.addr); err == nil {
				t.Fatalf("Nw3TargetFromAddr(%T) = nil error, want error", tc.addr)
			}
		})
	}
}

func TestNw3TargetFromAddrPortRange(t *testing.T) {
	for _, network := range []struct {
		name string
		addr func(int) net.Addr
	}{
		{"udp", func(port int) net.Addr {
			return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: port}
		}},
		{"tcp", func(port int) net.Addr {
			return &net.TCPAddr{IP: net.IPv4(198, 51, 100, 9), Port: port}
		}},
	} {
		t.Run(network.name, func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				port    int
				wantErr bool
			}{
				{"negative", -1, true},
				{"zero", 0, true},
				{"minimum", 1, false},
				{"maximum", 65535, false},
				{"overflow", 65536, true},
				{"overflow wraps to valid", 65536 + 53, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					target, err := Nw3TargetFromAddr(network.addr(tc.port))
					if tc.wantErr {
						if err == nil {
							t.Fatalf("Nw3TargetFromAddr(%s port %d) = nil error, want error", network.name, tc.port)
						}
						return
					}
					if err != nil {
						t.Fatalf("Nw3TargetFromAddr(%s port %d): %v", network.name, tc.port, err)
					}
					if target.Port != uint16(tc.port) {
						t.Fatalf("target port = %d, want %d", target.Port, tc.port)
					}
				})
			}
		})
	}
}

func TestNw3AddrFromTarget(t *testing.T) {
	target, err := NewNw3IPTarget(netip.MustParseAddr("2001:db8::9"), 5353)
	if err != nil {
		t.Fatalf("NewNw3IPTarget: %v", err)
	}
	addr, err := Nw3AddrFromTarget(target)
	if err != nil {
		t.Fatalf("Nw3AddrFromTarget: %v", err)
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		t.Fatalf("Nw3AddrFromTarget = %T, want *net.UDPAddr", addr)
	}
	if got, want := udpAddr.AddrPort(), netip.MustParseAddrPort("[2001:db8::9]:5353"); got != want {
		t.Fatalf("addr = %v, want %v", got, want)
	}

	domain, err := NewNw3DomainTarget("example.com", 443)
	if err != nil {
		t.Fatalf("NewNw3DomainTarget: %v", err)
	}
	if _, err := Nw3AddrFromTarget(domain); err == nil {
		t.Fatal("Nw3AddrFromTarget(domain) = nil error, want error")
	}
}

func TestNw3MappedIPv6CodecAndHostUnmapContracts(t *testing.T) {
	mapped := netip.MustParseAddr("::ffff:192.0.2.7")
	target, err := NewNw3IPTarget(mapped, 53)
	if err != nil {
		t.Fatalf("NewNw3IPTarget(mapped): %v", err)
	}
	if target.Addr != mapped || !target.Addr.Is4In6() {
		t.Fatalf("NewNw3IPTarget changed the 3.7.1 mapped codec: %+v", target)
	}
	encoded, err := wire.AppendTarget(nil, target)
	if err != nil || len(encoded) != 19 || encoded[0] != 4 {
		t.Fatalf("mapped target encoding = %x, %v; want ATYP_IPV6", encoded, err)
	}
	hostTarget, err := Nw3TargetFromAddr(&net.UDPAddr{IP: net.ParseIP("192.0.2.7"), Port: 53})
	if err != nil {
		t.Fatalf("Nw3TargetFromAddr(mapped): %v", err)
	}
	if hostTarget.Addr != netip.MustParseAddr("192.0.2.7") || hostTarget.Addr.Is4In6() {
		t.Fatalf("host conversion lost its existing Unmap contract: %+v", hostTarget)
	}
}

// TestNw3TargetWireRoundTrip covers the socket-mode body framing both the
// outbound adapter and the Portal rely on: AppendTarget writes the address and
// DecodeTarget reports the payload offset.
func TestNw3TargetWireRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target Nw3Target
	}{
		{"ipv4", mustNw3IPTarget(t, "192.0.2.7", 53)},
		{"ipv6", mustNw3IPTarget(t, "2001:db8::7", 443)},
		{"domain", mustNw3DomainTarget(t, "example.com", 8443)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := []byte("nowhere")
			body, err := wire.AppendTarget(nil, tc.target)
			if err != nil {
				t.Fatalf("AppendTarget: %v", err)
			}
			body = append(body, payload...)

			got, offset, err := wire.DecodeTarget(body)
			if err != nil {
				t.Fatalf("DecodeTarget: %v", err)
			}
			if got != tc.target {
				t.Fatalf("DecodeTarget = %+v, want %+v", got, tc.target)
			}
			if string(body[offset:]) != string(payload) {
				t.Fatalf("payload = %q, want %q", body[offset:], payload)
			}
		})
	}
}

func mustNw3IPTarget(t *testing.T, raw string, port uint16) Nw3Target {
	t.Helper()
	target, err := NewNw3IPTarget(netip.MustParseAddr(raw), port)
	if err != nil {
		t.Fatalf("NewNw3IPTarget(%q): %v", raw, err)
	}
	return target
}

func mustNw3DomainTarget(t *testing.T, host string, port uint16) Nw3Target {
	t.Helper()
	target, err := NewNw3DomainTarget(host, port)
	if err != nil {
		t.Fatalf("NewNw3DomainTarget(%q): %v", host, err)
	}
	return target
}
