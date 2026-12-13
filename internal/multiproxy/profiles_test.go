package multiproxy

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"changeme/internal/storage"
)

const syntheticKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

func TestNativeImport(t *testing.T) {
	wg := "[Interface]\nPrivateKey = " + syntheticKey + "\nAddress=10.10.0.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=" + syntheticKey + "\nAllowedIPs=0.0.0.0/0, ::/0\nEndpoint=192.0.2.1:51820\nPersistentKeepalive=25"
	ov := "client\ndev tun\nproto udp\nremote vpn.example.invalid 1194\nremote-cert-tls server\n<ca>\nSYNTHETIC\n</ca>\n<tls-auth>\nSYNTHETIC\n</tls-auth>\nkey-direction 1"
	for _, tc := range []struct{ name, input, protocol string }{
		{"wg", wg, "wireguard"}, {"ovpn", ov, "openvpn"},
		{"openconnect", `{"type":"openconnect","server":"https://vpn.example.invalid","username":"fixture","password":"fixture-password"}`, "openconnect"},
		{"hy2", "hy2://fixture-password@192.0.2.1:443?sni=example.invalid#hy2", "hysteria2"},
		{"tuic", "tuic://11111111-1111-4111-8111-111111111111:fixture-password@192.0.2.1:443?congestion_control=bbr#tuic", "tuic"},
		{"ss", "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:fixture-password")) + "@192.0.2.1:443#ss", "shadowsocks"},
		{"ss-legacy", "ss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-256-gcm:fixture-password@192.0.2.1:443")) + "#ss", "shadowsocks"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, e := ParseMixed(tc.input, func(string) ([]storage.Profile, error) { t.Fatal("unexpected legacy parser"); return nil, nil })
			if e != nil {
				t.Fatal(e)
			}
			if len(p) != 1 || p[0].Protocol != tc.protocol || !IsNative(p[0]) {
				t.Fatal("wrong protocol")
			}
			cfg, e := BuildConfig(p[0].OutboundJSON, 31080, 31081, "1.1.1.1", "", "")
			if e != nil {
				t.Fatal(e)
			}
			var c map[string]any
			if json.Unmarshal(cfg, &c) != nil {
				t.Fatal("invalid configuration")
			}
			if obj(c["route"])["final"] != Tag || strings.Contains(string(cfg), `"system":true`) {
				t.Fatal("unsafe routing")
			}
			if tc.name == "ovpn" {
				var m map[string]any
				_ = json.Unmarshal([]byte(p[0].OutboundJSON), &m)
				w := obj(obj(m["tls"])["control_wrap"])
				if w["type"] != "tls_auth" || w["direction"] != "client" {
					t.Fatal("incorrect tls-auth conversion")
				}
			}
		})
	}
}
func TestRejectUnsafeNativeImports(t *testing.T) {
	for _, s := range []string{
		`{"type":"openconnect","server":"https://vpn.example.invalid","username":"fixture","csd":{"wrapper_path":"/tmp/script"}}`,
		`{"type":"openconnect","server":"https://vpn.example.invalid","username":"fixture","system":true}`,
		`{"type":"hysteria2","server":"192.0.2.1","server_port":443,"password":"fixture","tls":{"enabled":true,"insecure":true}}`,
		"hy2://fixture@192.0.2.1:443?insecure=1",
		"[Interface]\nPostUp = echo rejected\n[Peer]",
		"client\nremote vpn.example.invalid 1194\nup /tmp/script",
		"ss://YWVzLTI1Ni1nY206Zml4dHVyZQ@192.0.2.1:443/?plugin=example",
	} {
		if _, e := ParseMixed(s, func(string) ([]storage.Profile, error) {
			t.Fatal("unsafe profile reached legacy parser")
			return nil, nil
		}); e == nil {
			t.Fatal("unsafe import accepted")
		}
	}
}
func TestMixedLegacySubscription(t *testing.T) {
	text := "hy2://fixture@192.0.2.1:443#test\nvless://fixture"
	count := 0
	p, e := ParseMixed(base64.StdEncoding.EncodeToString([]byte(text)), func(s string) ([]storage.Profile, error) {
		count++
		if s != "vless://fixture" {
			t.Fatal("unexpected legacy data")
		}
		return []storage.Profile{{Protocol: "vless"}}, nil
	})
	if e != nil || len(p) != 2 || count != 1 {
		t.Fatalf("mixed import failed: %v", e)
	}
}

func TestConvertXrayProfilesForMultiProxy(t *testing.T) {
	fixtures := []struct {
		name, protocol, raw, wantTransport string
	}{
		{
			name:     "VLESS REALITY",
			protocol: "vless",
			raw:      `{"protocol":"vless","tag":"fixture","settings":{"vnext":[{"address":"edge.example.invalid","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"cdn.example.invalid","fingerprint":"chrome","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"a1b2"}}}`,
		},
		{
			name:     "VLESS REALITY (Xray raw + password public key)",
			protocol: "vless",
			raw:      `{"protocol":"vless","settings":{"address":"edge.example.invalid","port":443,"id":"11111111-1111-4111-8111-111111111111","encryption":"none","flow":""},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"cdn.example.invalid","fingerprint":"chrome","password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"a1b2"}}}`,
		},
		{
			name:          "VMess WebSocket",
			protocol:      "vmess",
			raw:           `{"protocol":"vmess","settings":{"vnext":[{"address":"edge.example.invalid","port":8443,"users":[{"id":"11111111-1111-4111-8111-111111111111","security":"auto","alterId":0}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"cdn.example.invalid","alpn":["h2","http/1.1"],"fingerprint":"chrome"},"wsSettings":{"path":"/gateway","headers":{"Host":"cdn.example.invalid"}}}}`,
			wantTransport: "ws",
		},
		{
			name:          "Trojan gRPC",
			protocol:      "trojan",
			raw:           `{"protocol":"trojan","settings":{"servers":[{"address":"edge.example.invalid","port":443,"password":"fixture-secret"}]},"streamSettings":{"network":"grpc","security":"tls","tlsSettings":{"serverName":"cdn.example.invalid"},"grpcSettings":{"serviceName":"tunnel","multiMode":false}}}`,
			wantTransport: "grpc",
		},
		{
			name:     "Shadowsocks",
			protocol: "shadowsocks",
			raw:      `{"protocol":"shadowsocks","settings":{"servers":[{"address":"edge.example.invalid","port":8388,"method":"aes-256-gcm","password":"fixture-secret"}]}}`,
		},
	}
	for _, tc := range fixtures {
		t.Run(tc.name, func(t *testing.T) {
			p := storage.Profile{ID: "fixture", Name: tc.name, Protocol: tc.protocol, Server: "edge.example.invalid", Port: 443, OutboundJSON: tc.raw}
			out, err := ConvertXrayProfile(p)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(out), &m); err != nil {
				t.Fatal(err)
			}
			if str(m, "type") != tc.protocol {
				t.Fatalf("unexpected converted type: %s", str(m, "type"))
			}
			if err := Validate(m); err != nil {
				t.Fatalf("converted profile failed validation: %v", err)
			}
			if tc.name == "VLESS REALITY (Xray raw + password public key)" {
				tls := obj(m["tls"])
				reality := obj(tls["reality"])
				if str(reality, "public_key") != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
					t.Fatalf("Xray REALITY password was not normalized to sing-box public_key")
				}
				if m["transport"] != nil {
					t.Fatalf("Xray raw TCP transport should use the sing-box TCP default")
				}
			}
			if tc.wantTransport != "" && str(obj(m["transport"]), "type") != tc.wantTransport {
				t.Fatalf("expected %s transport", tc.wantTransport)
			}
			cfg, err := BuildConfig(out, 39108, 39109, "1.1.1.1", "", "")
			if err != nil {
				t.Fatalf("build config: %v", err)
			}
			if engine := os.Getenv("SPLITIX_TEST_ENGINE"); engine != "" {
				path := filepath.Join(t.TempDir(), "config.json")
				if err := os.WriteFile(path, cfg, 0600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(engine, "check", "-c", path)
				if b, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("sing-box rejected converted %s profile: %v: %s", tc.protocol, err, b)
				}
			}
		})
	}
}

func TestConvertXrayRejectsUnsafeOrUnsupportedOptions(t *testing.T) {
	fixtures := []string{
		`{"protocol":"vless","settings":{"vnext":[{"address":"edge.example.invalid","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"edge.example.invalid","allowInsecure":true}}}`,
		`{"protocol":"vless","settings":{"vnext":[{"address":"edge.example.invalid","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]},"streamSettings":{"network":"kcp","security":"none"}}`,
		`{"protocol":"vless","settings":{"vnext":[{"address":"edge.example.invalid","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]},"proxySettings":{"tag":"other"}}`,
	}
	for _, raw := range fixtures {
		if _, err := ConvertXrayProfile(storage.Profile{Protocol: "vless", OutboundJSON: raw}); err == nil {
			t.Fatal("unsafe or unsupported Xray option was silently accepted")
		}
	}
}
