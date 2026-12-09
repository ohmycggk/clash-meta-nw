package convert_test

import (
	"encoding/base64"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	. "github.com/metacubex/mihomo/common/convert"

	"github.com/stretchr/testify/assert"
)

// https://v2.hysteria.network/zh/docs/developers/URI-Scheme/
func TestConvertsV2Ray_normal(t *testing.T) {
	hy2test := "hysteria2://letmein@example.com:8443/?insecure=1&obfs=salamander&obfs-password=gawrgura&pinSHA256=65b3acd7db555768304a16abb6f4366c1a0c0bb5cec81429617f0150d7d66726&sni=real.example.com&up=114&down=514&alpn=h3,h4#hy2test"

	expected := []map[string]interface{}{
		{
			"name":             "hy2test",
			"type":             "hysteria2",
			"server":           "example.com",
			"port":             "8443",
			"sni":              "real.example.com",
			"obfs":             "salamander",
			"obfs-password":    "gawrgura",
			"alpn":             []string{"h3", "h4"},
			"password":         "letmein",
			"up":               "114",
			"down":             "514",
			"skip-cert-verify": true,
			"fingerprint":      "65b3acd7db555768304a16abb6f4366c1a0c0bb5cec81429617f0150d7d66726",
		},
	}

	proxies, err := ConvertsV2Ray([]byte(hy2test))

	assert.Nil(t, err)
	assert.Equal(t, expected, proxies)

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2Ray_hysteria2PortHopping(t *testing.T) {
	uri := "hysteria2://letmein@example.com:443,5000-6000/?sni=example.com#hop"
	proxies, err := ConvertsV2Ray([]byte(uri))
	assert.Nil(t, err)
	assert.Equal(t, "example.com", proxies[0]["server"])
	assert.Equal(t, "443", proxies[0]["port"])
	assert.Equal(t, "443,5000-6000", proxies[0]["ports"])

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2Ray_hysteria2RealmScheme(t *testing.T) {
	uri := "hysteria2+realm://tok3n@rendezvous.example.com:8443/rid42?auth=letmein&stun=stun1:3478&stun=stun2:3478&sni=example.com#realm"
	proxies, err := ConvertsV2Ray([]byte(uri))
	assert.Nil(t, err)
	p := proxies[0]
	assert.Equal(t, "hysteria2", p["type"])
	assert.Equal(t, "letmein", p["password"])
	assert.Equal(t, map[string]any{
		"enable":       true,
		"server-url":   "https://rendezvous.example.com:8443",
		"token":        "tok3n",
		"realm-id":     "rid42",
		"stun-servers": []string{"stun1:3478", "stun2:3478"},
	}, p["realm-opts"])

	_, err = adapter.ParseProxy(p)
	assert.NoError(t, err)
}

func TestConvertsV2RayMieru(t *testing.T) {
	mierusTest := "mierus://user:pass@1.2.3.4?handshake-mode=HANDSHAKE_NO_WAIT&mtu=1400&multiplexing=MULTIPLEXING_HIGH&port=6666&port=9998-9999&port=6489&port=4896&profile=default&protocol=TCP&protocol=TCP&protocol=UDP&protocol=UDP&traffic-pattern=CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3"

	expected := []map[string]any{
		{
			"name":            "default:6666/TCP",
			"type":            "mieru",
			"server":          "1.2.3.4",
			"port":            6666,
			"transport":       "TCP",
			"udp":             true,
			"username":        "user",
			"password":        "pass",
			"multiplexing":    "MULTIPLEXING_HIGH",
			"handshake-mode":  "HANDSHAKE_NO_WAIT",
			"traffic-pattern": "CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3",
		},
		{
			"name":            "default:9998-9999/TCP",
			"type":            "mieru",
			"server":          "1.2.3.4",
			"port-range":      "9998-9999",
			"transport":       "TCP",
			"udp":             true,
			"username":        "user",
			"password":        "pass",
			"multiplexing":    "MULTIPLEXING_HIGH",
			"handshake-mode":  "HANDSHAKE_NO_WAIT",
			"traffic-pattern": "CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3",
		},
		{
			"name":            "default:6489/UDP",
			"type":            "mieru",
			"server":          "1.2.3.4",
			"port":            6489,
			"transport":       "UDP",
			"udp":             true,
			"username":        "user",
			"password":        "pass",
			"multiplexing":    "MULTIPLEXING_HIGH",
			"handshake-mode":  "HANDSHAKE_NO_WAIT",
			"traffic-pattern": "CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3",
		},
		{
			"name":            "default:4896/UDP",
			"type":            "mieru",
			"server":          "1.2.3.4",
			"port":            4896,
			"transport":       "UDP",
			"udp":             true,
			"username":        "user",
			"password":        "pass",
			"multiplexing":    "MULTIPLEXING_HIGH",
			"handshake-mode":  "HANDSHAKE_NO_WAIT",
			"traffic-pattern": "CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3",
		},
	}

	proxies, err := ConvertsV2Ray([]byte(mierusTest))

	assert.Nil(t, err)
	assert.Equal(t, expected, proxies)

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayMieruMinimal(t *testing.T) {
	mierusTest := "mierus://user:pass@example.com?port=443&protocol=TCP&profile=simple"

	expected := []map[string]any{
		{
			"name":      "simple:443/TCP",
			"type":      "mieru",
			"server":    "example.com",
			"port":      443,
			"transport": "TCP",
			"udp":       true,
			"username":  "user",
			"password":  "pass",
		},
	}

	proxies, err := ConvertsV2Ray([]byte(mierusTest))

	assert.Nil(t, err)
	assert.Equal(t, expected, proxies)

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayMieruFragment(t *testing.T) {
	mierusTest := "mierus://user:pass@example.com?port=443&protocol=TCP&profile=default#myproxy"

	proxies, err := ConvertsV2Ray([]byte(mierusTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "myproxy:443/TCP", proxies[0]["name"])

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayVlessRealityVisionTCPWithoutHeaderType(t *testing.T) {
	vlessTest := "vless://a1b2c3d4-eacc-4433-981b-7e5f9a8b@142.98.76.54:34888?encryption=none&security=reality&type=tcp&sni=github.io&fp=chrome&pbk=ppQ9FwLrLIa0AOrp1WvcyiaQ37vg2WSy_CD4bIdiTUw&sid=6ba85179f3a2b4c5&flow=xtls-rprx-vision#My-VLESS-Reality-Vision"

	proxies, err := ConvertsV2Ray([]byte(vlessTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "tcp", proxies[0]["network"])
	assert.Equal(t, "xtls-rprx-vision", proxies[0]["flow"])
	assert.Equal(t, "none", proxies[0]["encryption"])
	assert.Equal(t, "github.io", proxies[0]["servername"])
	assert.NotContains(t, proxies[0], "http-opts")
	assert.NotContains(t, proxies[0], "h2-opts")

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayRealityMLKEM768(t *testing.T) {
	const publicKey = "ppQ9FwLrLIa0AOrp1WvcyiaQ37vg2WSy_CD4bIdiTUw"
	tests := []struct {
		name, query, publicKey string
		want                   any
	}{
		{"absent", "", publicKey, nil},
		{"empty", "&support-x25519mlkem768=", publicKey, nil},
		{"true", "&support-x25519mlkem768=true", publicKey, true},
		{"one", "&support-x25519mlkem768=1", publicKey, true},
		{"false", "&support-x25519mlkem768=false", publicKey, false},
		{"zero", "&support-x25519mlkem768=0", publicKey, false},
		{"invalid", "&support-x25519mlkem768=invalid", publicKey, nil},
		{"no-public-key", "&support-x25519mlkem768=true", "", nil},
	}
	for _, scheme := range []string{"vless", "vmess"} {
		for _, tt := range tests {
			t.Run(scheme+"/"+tt.name, func(t *testing.T) {
				uri := scheme + "://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443" +
					"?security=reality&type=tcp&sid=00112233&pbk=" + tt.publicKey + tt.query
				for _, input := range []string{uri, base64.StdEncoding.EncodeToString([]byte(uri))} {
					proxies, err := ConvertsV2Ray([]byte(input))
					if !assert.NoError(t, err) || !assert.Len(t, proxies, 1) {
						return
					}
					if tt.publicKey == "" {
						assert.NotContains(t, proxies[0], "reality-opts")
					} else {
						expected := map[string]any{
							"public-key": tt.publicKey,
							"short-id":   "00112233",
						}
						if tt.want != nil {
							expected["support-x25519mlkem768"] = tt.want
						}
						assert.Equal(t, expected, proxies[0]["reality-opts"])
					}
					_, err = adapter.ParseProxy(proxies[0])
					assert.NoError(t, err)
				}
			})
		}
	}
}

func TestConvertsV2RayVlessTCPHTTPHeaderType(t *testing.T) {
	vlessTest := "vless://uuid@example.com:443?security=tls&type=tcp&headerType=http&host=cdn.example.com&path=%2Fedge&method=POST#vless-http"

	proxies, err := ConvertsV2Ray([]byte(vlessTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "http", proxies[0]["network"])
	assert.Equal(t, map[string]any{
		"method": "POST",
		"path":   []string{"/edge"},
		"headers": map[string]any{
			"Host": []string{"cdn.example.com"},
		},
	}, proxies[0]["http-opts"])
	assert.NotContains(t, proxies[0], "h2-opts")

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayVlessHTTPTransportUsesH2Opts(t *testing.T) {
	vlessTest := "vless://uuid@example.com:443?security=tls&type=http&host=cdn.example.com&path=%2Fgrpc#vless-h2"

	proxies, err := ConvertsV2Ray([]byte(vlessTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "h2", proxies[0]["network"])
	assert.Equal(t, map[string]any{
		"host": []string{"cdn.example.com"},
		"path": "/grpc",
	}, proxies[0]["h2-opts"])
	assert.NotContains(t, proxies[0], "http-opts")

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

// Regression test for MetaCubeX/mihomo#2738: the legacy v2rayN-style
// base64-JSON VMess parser must place `host` under h2-opts.host instead
// of stranding it inside a non-existent h2-opts.headers.Host key.
func TestConvertsV2RayVmessBase64H2Transport(t *testing.T) {
	// base64 payload decodes to:
	// {"v":"2","ps":"demo","add":"server.example.com","port":"443",
	//  "id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","scy":"auto",
	//  "net":"h2","type":"none","host":"cdn.example.com","path":"/grpc","tls":"tls"}
	vmessTest := "vmess://eyJ2IjoiMiIsInBzIjoiZGVtbyIsImFkZCI6InNlcnZlci5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6ImI4MzEzODFkLTYzMjQtNGQ1My1hZDRmLThjZGE0OGIzMDgxMSIsImFpZCI6IjAiLCJzY3kiOiJhdXRvIiwibmV0IjoiaDIiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJjZG4uZXhhbXBsZS5jb20iLCJwYXRoIjoiL2dycGMiLCJ0bHMiOiJ0bHMifQ=="

	proxies, err := ConvertsV2Ray([]byte(vmessTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "h2", proxies[0]["network"])
	assert.Equal(t, map[string]any{
		"host": []string{"cdn.example.com"},
		"path": "/grpc",
	}, proxies[0]["h2-opts"])
	assert.NotContains(t, proxies[0], "http-opts")

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

// `net: http` with `type != "http"` is remapped to h2 transport
// at converter.go's network-resolution step, so it must produce the
// same h2-opts shape as `net: h2`. Guards against regression if the
// remap rule is changed later.
func TestConvertsV2RayVmessBase64HTTPRemappedToH2Transport(t *testing.T) {
	// base64 payload decodes to:
	// {"v":"2","ps":"demo-http-remapped","add":"server.example.com","port":"443",
	//  "id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","scy":"auto",
	//  "net":"http","type":"none","host":"cdn.example.com","path":"/grpc","tls":"tls"}
	vmessTest := "vmess://eyJ2IjoiMiIsInBzIjoiZGVtby1odHRwLXJlbWFwcGVkIiwiYWRkIjoic2VydmVyLmV4YW1wbGUuY29tIiwicG9ydCI6IjQ0MyIsImlkIjoiYjgzMTM4MWQtNjMyNC00ZDUzLWFkNGYtOGNkYTQ4YjMwODExIiwiYWlkIjoiMCIsInNjeSI6ImF1dG8iLCJuZXQiOiJodHRwIiwidHlwZSI6Im5vbmUiLCJob3N0IjoiY2RuLmV4YW1wbGUuY29tIiwicGF0aCI6Ii9ncnBjIiwidGxzIjoidGxzIn0="

	proxies, err := ConvertsV2Ray([]byte(vmessTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "h2", proxies[0]["network"])
	assert.Equal(t, map[string]any{
		"host": []string{"cdn.example.com"},
		"path": "/grpc",
	}, proxies[0]["h2-opts"])
	assert.NotContains(t, proxies[0], "http-opts")

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

// TestConvertsV2RayNowhere covers the nowhere:// share-link import, mirroring
// Anywhere's ProxyConfiguration+URLParsing.parseNowhere.
func TestConvertsV2RayNowhere(t *testing.T) {
	// key=secret, up=down=tcp, pool=3, with SNI/ALPN/insecure/ECH.
	link := "nowhere://secret@example.com:2077?up=tcp&down=tcp&sni=real.example.com&alpn=nw2&pool=3&insecure=1&ech=ABCD1234#nw"

	expected := []map[string]any{
		{
			"name":             "nw",
			"type":             "nowhere",
			"server":           "example.com",
			"port":             "2077",
			"password":         "secret",
			"udp":              true,
			"up":               "tcp",
			"down":             "tcp",
			"sni":              "real.example.com",
			"alpn":             []string{"nw2"},
			"pool":             3,
			"skip-cert-verify": true,
			"ech-opts": map[string]any{
				"enable": true,
				"config": "ABCD1234",
			},
		},
	}

	proxies, err := ConvertsV2Ray([]byte(link))
	assert.Nil(t, err)
	assert.Equal(t, expected, proxies)

	// The converted map must parse into a real Nowhere outbound.
	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

// TestConvertsV2RayNowhereNW3 covers Nowhere 3 / 3.6 share links including
// net=tcp|udp, morph=0|1, grade=full|core, cipher=chacha|aes, sni, pin,
// insecure, and literal-key first-value query semantics.
func TestConvertsV2RayNowhereNW3(t *testing.T) {
	const nw3Key = "0123456789abcdef0123456789abcdef"
	const nw3Pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	t.Run("full grade udp core aes share link", func(t *testing.T) {
		link := "nowhere://" + nw3Key + "@example.com:2077?net=udp&morph=1&grade=core&cipher=aes&sni=edge.example.com&pin=" + nw3Pin + "#nw3-core-aes"
		proxies, err := ConvertsV2Ray([]byte(link))
		assert.NoError(t, err)
		assert.Equal(t, []map[string]any{
			{
				"name":     "nw3-core-aes",
				"type":     "nowhere",
				"server":   "example.com",
				"port":     "2077",
				"password": nw3Key,
				"udp":      true,
				"net":      "udp",
				"morph":    true,
				"grade":    "core",
				"cipher":   "aes",
				"sni":      "edge.example.com",
				"pin":      nw3Pin,
			},
		}, proxies)
		_, err = adapter.ParseProxy(proxies[0])
		assert.NoError(t, err)
	})

	t.Run("bare 32-hex key selects nw3 tcp", func(t *testing.T) {
		link := "nowhere://" + nw3Key + "@example.com:443#nw3-bare"
		proxies, err := ConvertsV2Ray([]byte(link))
		assert.NoError(t, err)
		assert.Len(t, proxies, 1)
		assert.Equal(t, "tcp", proxies[0]["net"])
		assert.NotContains(t, proxies[0], "up")
		assert.NotContains(t, proxies[0], "down")
		assert.NotContains(t, proxies[0], "alpn")
		_, err = adapter.ParseProxy(proxies[0])
		assert.NoError(t, err)
	})

	t.Run("morph=0 with valid grade and cipher and first-value duplicate wins", func(t *testing.T) {
		link := "nowhere://" + nw3Key + "@example.com:443?net=tcp&morph=0&grade=core&grade=invalid&cipher=aes&cipher=invalid&insecure=1#nw3-plain"
		proxies, err := ConvertsV2Ray([]byte(link))
		assert.NoError(t, err)
		assert.Len(t, proxies, 1)
		assert.Equal(t, false, proxies[0]["morph"])
		assert.Equal(t, "core", proxies[0]["grade"])
		assert.Equal(t, "aes", proxies[0]["cipher"])
		assert.Equal(t, true, proxies[0]["skip-cert-verify"])
		_, err = adapter.ParseProxy(proxies[0])
		assert.NoError(t, err)
	})

	t.Run("udp mode socket and target", func(t *testing.T) {
		// The share link spells the 3.6.1 UDP wire mode as udp=; the outbound
		// option it converts into is udp-mode, because udp: is the boolean UDP
		// switch. An omitted udp= leaves the option off so the default applies.
		link := "nowhere://" + nw3Key + "@example.com:443?net=tcp&udp=target&udp=invalid#nw3-udp-target"
		proxies, err := ConvertsV2Ray([]byte(link))
		assert.NoError(t, err)
		assert.Len(t, proxies, 1)
		assert.Equal(t, true, proxies[0]["udp"])
		assert.Equal(t, "target", proxies[0]["udp-mode"])
		_, err = adapter.ParseProxy(proxies[0])
		assert.NoError(t, err)

		proxies, err = ConvertsV2Ray([]byte("nowhere://" + nw3Key + "@example.com:443?udp=socket#nw3-udp-socket"))
		assert.NoError(t, err)
		assert.Len(t, proxies, 1)
		assert.Equal(t, "socket", proxies[0]["udp-mode"])
		_, err = adapter.ParseProxy(proxies[0])
		assert.NoError(t, err)

		proxies, err = ConvertsV2Ray([]byte("nowhere://" + nw3Key + "@example.com:443#nw3-udp-default"))
		assert.NoError(t, err)
		assert.Len(t, proxies, 1)
		assert.NotContains(t, proxies[0], "udp-mode")
	})

	t.Run("invalid nw3 links are rejected", func(t *testing.T) {
		for _, bad := range []string{
			// Non-32-hex key with nw3 net= or grade=
			"nowhere://secret@example.com:2077?net=tcp#bad-key",
			"nowhere://secret@example.com:2077?grade=core#bad-key-grade",
			// Invalid cipher or grade even when morph=0
			"nowhere://" + nw3Key + "@example.com:443?morph=0&cipher=AES#bad-cipher",
			"nowhere://" + nw3Key + "@example.com:443?cipher=#empty-cipher",
			"nowhere://" + nw3Key + "@example.com:443?morph=0&grade=CORE#bad-grade",
			"nowhere://" + nw3Key + "@example.com:443?grade=#empty-grade",
			// Invalid net
			"nowhere://" + nw3Key + "@example.com:443?net=quic#bad-net",
			// Invalid or empty udp mode
			"nowhere://" + nw3Key + "@example.com:443?udp=#empty-udp",
			"nowhere://" + nw3Key + "@example.com:443?udp=Target#bad-udp-mode",
			"nowhere://" + nw3Key + "@example.com:443?morph=0&udp=SOCKET#bad-udp-mode-morph-off",
			// Combining nw2 and nw3 params
			"nowhere://" + nw3Key + "@example.com:443?up=tcp&down=tcp&cipher=aes#mixed",
			"nowhere://" + nw3Key + "@example.com:443?up=tcp&down=tcp&grade=core#mixed-grade",
			"nowhere://" + nw3Key + "@example.com:443?alpn=nw2&net=udp#mixed-alpn",
			"nowhere://" + nw3Key + "@example.com:443?alpn=nw2&grade=core#mixed-alpn-grade",
			"nowhere://" + nw3Key + "@example.com:443?up=tcp&down=tcp&udp=socket#mixed-udp",
			"nowhere://" + nw3Key + "@example.com:443?alpn=nw2&udp=target#mixed-alpn-udp",
			// Invalid pin
			"nowhere://" + nw3Key + "@example.com:443?net=tcp&pin=nothex#bad-pin",
		} {
			proxies, err := ConvertsV2Ray([]byte(bad))
			if err == nil {
				assert.Empty(t, proxies, bad)
			}
		}
	})
}

func TestConvertsV2RayNowhereRejectsLegacyALPN(t *testing.T) {
	proxies, err := ConvertsV2Ray([]byte("nowhere://secret@example.com:2077?alpn=now/1#legacy-alpn"))
	assert.Error(t, err)
	assert.Empty(t, proxies)
}

func TestConvertsV2RayNowhereRejectsMultipleALPN(t *testing.T) {
	proxies, err := ConvertsV2Ray([]byte("nowhere://secret@example.com:2077?alpn=nw2,h3#invalid-alpn"))
	assert.Error(t, err)
	assert.Empty(t, proxies)
}

// TestConvertsV2RayNowhereAsymmetric covers the up=/down= asymmetric matrix.
func TestConvertsV2RayNowhereAsymmetric(t *testing.T) {
	// up=tcp, down=udp: TCP relay/UoT uplink over TLS/TCP, download over QUIC.
	link := "nowhere://secret@example.com:2077?up=tcp&down=udp#asym"
	proxies, err := ConvertsV2Ray([]byte(link))
	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "tcp", proxies[0]["up"])
	assert.Equal(t, "udp", proxies[0]["down"])
	assert.NotContains(t, proxies[0], "spec")
	// pool must not be emitted for a matrix containing UDP.
	_, hasPool := proxies[0]["pool"]
	assert.False(t, hasPool)

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

// TestConvertsV2RayNowhereMinimal covers the bare-minimum link and a default
// port when omitted.
func TestConvertsV2RayNowhereMinimal(t *testing.T) {
	link := "nowhere://k@host#bare"
	proxies, err := ConvertsV2Ray([]byte(link))
	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "bare", proxies[0]["name"])
	assert.Equal(t, "443", proxies[0]["port"])
	assert.Equal(t, "k", proxies[0]["password"])
	assert.NotContains(t, proxies[0], "key")

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayNowhereDecodesCredentialOnce(t *testing.T) {
	proxies, err := ConvertsV2Ray([]byte("nowhere://p%253A%40%E9%9B%AA@example.com:2077#encoded"))
	if err != nil || len(proxies) != 1 {
		t.Fatalf("ConvertsV2Ray failed to import encoded Nowhere credential")
	}
	credential, ok := proxies[0]["password"].(string)
	if !ok || credential != "p%3A@雪" {
		t.Fatalf("ConvertsV2Ray did not decode the Nowhere credential exactly once")
	}
	if _, exists := proxies[0]["key"]; exists {
		t.Fatalf("ConvertsV2Ray emitted the deprecated key alias")
	}
}

// TestConvertsV2RayNowhereRejectsPassword confirms a password component is
// dropped, matching the Nowhere credential model.
func TestConvertsV2RayNowhereRejectsPassword(t *testing.T) {
	link := "nowhere://key:pass@example.com:2077#bad"
	proxies, err := ConvertsV2Ray([]byte(link))
	// No nowhere proxy should be emitted; the converter returns an error since
	// the line yields zero proxies.
	if err == nil {
		assert.Empty(t, proxies)
	}
}

// TestConvertsV2RayNowhereRejectsOneSidedUpDown pins YAML/URI parity: only one
// of up/down is rejected rather than silently defaulting the other side.
func TestConvertsV2RayNowhereRejectsOneSidedUpDown(t *testing.T) {
	for _, link := range []string{
		"nowhere://secret@example.com:2077?up=tcp#one",
		"nowhere://secret@example.com:2077?down=udp#one",
	} {
		proxies, err := ConvertsV2Ray([]byte(link))
		if err == nil {
			assert.Empty(t, proxies, link)
		}
	}
}

// TestConvertsV2RayNowherePoolClamp covers tcp/tcp pool clamp and UDP ignore.
func TestConvertsV2RayNowherePoolClamp(t *testing.T) {
	proxies, err := ConvertsV2Ray([]byte("nowhere://secret@example.com:2077?up=tcp&down=tcp&pool=999#clamp"))
	assert.NoError(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, 256, proxies[0]["pool"])
	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)

	proxies, err = ConvertsV2Ray([]byte("nowhere://secret@example.com:2077?up=udp&down=udp&pool=5#ignore"))
	assert.NoError(t, err)
	assert.Len(t, proxies, 1)
	_, hasPool := proxies[0]["pool"]
	assert.False(t, hasPool)
	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

// TestConvertsV2RayNowhereNegativePool rejects negative pool without emitting.
func TestConvertsV2RayNowhereNegativePool(t *testing.T) {
	proxies, err := ConvertsV2Ray([]byte("nowhere://secret@example.com:2077?up=tcp&down=tcp&pool=-1#neg"))
	assert.NoError(t, err)
	assert.Len(t, proxies, 1)
	_, hasPool := proxies[0]["pool"]
	assert.False(t, hasPool)
}

func TestConvertsV2RayNowhereRejectsMixCarrier(t *testing.T) {
	// mix is not a carrier since Nowhere 2.2: the share link is skipped, so a
	// subscription holding nothing else reports a format error.
	_, err := ConvertsV2Ray([]byte("nowhere://secret@example.com:2077?up=mix&down=mix&mux=1#mix"))
	assert.Error(t, err)

	_, err = adapter.ParseProxy(map[string]any{
		"type": "nowhere", "name": "mix", "server": "example.com",
		"port": 2077, "password": "secret", "alpn": []string{"nw2"},
		"up": "mix", "down": "mix", "mux": 1,
	})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "must be tcp or udp")
}

func TestConvertsV2RayNowhereMorph(t *testing.T) {
	proxies, err := ConvertsV2Ray([]byte("nowhere://secret@example.com:2077?morph=1#morph"))
	assert.NoError(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, true, proxies[0]["morph"])
	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)

	proxies, err = ConvertsV2Ray([]byte("nowhere://secret@example.com:2077?morph=0#plain"))
	assert.NoError(t, err)
	assert.Len(t, proxies, 1)
	_, hasMorph := proxies[0]["morph"]
	assert.False(t, hasMorph)

	proxies, err = ConvertsV2Ray([]byte("nowhere://secret@example.com:2077?morph=2#bad"))
	if err == nil {
		assert.Empty(t, proxies)
	}
}

// httpupgrade is a ws-opts mode of the ws transport, not a network of its
// own, so links with type=httpupgrade must become network ws with
// v2ray-http-upgrade set.
func TestConvertsV2RayVlessHTTPUpgrade(t *testing.T) {
	for _, tt := range []struct {
		name     string
		link     string
		fastOpen bool
	}{
		{"without ed", "vless://uuid@example.com:443?security=tls&type=httpupgrade&host=cdn.example.com&path=%2Fup#vless-hu", false},
		{"with ed", "vless://uuid@example.com:443?security=tls&type=httpupgrade&host=cdn.example.com&path=%2Fup&ed=2048#vless-hu", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proxies, err := ConvertsV2Ray([]byte(tt.link))
			assert.Nil(t, err)
			assert.Len(t, proxies, 1)
			assert.Equal(t, "ws", proxies[0]["network"])

			wsOpts, ok := proxies[0]["ws-opts"].(map[string]any)
			assert.True(t, ok)
			assert.Equal(t, true, wsOpts["v2ray-http-upgrade"])
			assert.Equal(t, "/up", wsOpts["path"])
			assert.Equal(t, "cdn.example.com", wsOpts["headers"].(map[string]any)["Host"])
			if tt.fastOpen {
				assert.Equal(t, true, wsOpts["v2ray-http-upgrade-fast-open"])
			} else {
				assert.NotContains(t, wsOpts, "v2ray-http-upgrade-fast-open")
			}
			assert.NotContains(t, wsOpts, "max-early-data")

			_, err = adapter.ParseProxy(proxies[0])
			assert.NoError(t, err)
		})
	}
}

func TestConvertsV2RayVlessWSNotHTTPUpgrade(t *testing.T) {
	proxies, err := ConvertsV2Ray([]byte("vless://uuid@example.com:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws&ed=2048#vless-ws"))
	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "ws", proxies[0]["network"])
	wsOpts := proxies[0]["ws-opts"].(map[string]any)
	assert.NotContains(t, wsOpts, "v2ray-http-upgrade")
	assert.Equal(t, 2048, wsOpts["max-early-data"])
}

func TestConvertsV2RayVmessBase64HTTPUpgrade(t *testing.T) {
	for _, tt := range []struct {
		name     string
		path     string
		fastOpen bool
	}{
		{"without ed", "/up", false},
		{"with ed", "/up?ed=2048", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			payload := `{"v":"2","ps":"vmess-hu","add":"server.example.com","port":"443",` +
				`"id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","scy":"auto",` +
				`"net":"httpupgrade","type":"none","host":"cdn.example.com","path":"` + tt.path + `","tls":"tls"}`
			vmessTest := "vmess://" + base64.StdEncoding.EncodeToString([]byte(payload))

			proxies, err := ConvertsV2Ray([]byte(vmessTest))
			assert.Nil(t, err)
			assert.Len(t, proxies, 1)
			assert.Equal(t, "ws", proxies[0]["network"])

			wsOpts, ok := proxies[0]["ws-opts"].(map[string]any)
			assert.True(t, ok)
			assert.Equal(t, true, wsOpts["v2ray-http-upgrade"])
			assert.Equal(t, "/up", wsOpts["path"])
			assert.Equal(t, map[string]any{"Host": "cdn.example.com"}, wsOpts["headers"])
			if tt.fastOpen {
				assert.Equal(t, true, wsOpts["v2ray-http-upgrade-fast-open"])
			} else {
				assert.NotContains(t, wsOpts, "v2ray-http-upgrade-fast-open")
			}
			assert.NotContains(t, wsOpts, "max-early-data")

			_, err = adapter.ParseProxy(proxies[0])
			assert.NoError(t, err)
		})
	}
}

func TestConvertsV2RayTrojanHTTPUpgrade(t *testing.T) {
	proxies, err := ConvertsV2Ray([]byte("trojan://secret@example.com:443?security=tls&type=httpupgrade&host=cdn.example.com&path=%2Fup#trojan-hu"))
	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "ws", proxies[0]["network"])

	wsOpts, ok := proxies[0]["ws-opts"].(map[string]any)
	assert.True(t, ok)
	assert.Equal(t, true, wsOpts["v2ray-http-upgrade"])
	assert.Equal(t, "/up", wsOpts["path"])

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}
