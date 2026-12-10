//go:build linux

package multiproxy

import (
	"encoding/json"
	"testing"
)

// Uses the existing opt-in integration test harness and a generated local CA.
// Check each option group independently so unsupported engine fields fail with
// a useful test name. This is schema validation, not a remote VPN login.
func TestOVPNCompatEngine(t *testing.T) {
	bin := engine(t)
	ca, _, _ := certs(t)
	base := "client\ndev tun\nremote 127.0.0.1 1194\n<ca>\n" + ca + "\n</ca>\n"
	for _, tc := range []struct{ name, opts string }{
		{"tls-groups", "remote-cert-tls server\ntls-groups X25519:secp384r1\n"},
		{"interactive-auth-retry", "auth-user-pass\nauth-retry interact\n"},
		{"certificate-policy", "tls-cert-profile preferred\nremote-cert-ku a0\nremote-cert-eku \"TLS Web Server Authentication\"\nverify-x509-name localhost name\n"},
		{"transport", "keepalive 10 60\nauth-retry none\ntls-timeout 2\nhand-window 60\nmssfix 1400 mtu\nreplay-window 64 15\nreneg-sec 3600\nreneg-bytes 1048576\nreneg-pkts 1000000\n"},
		{"routing", "route-nopull\npull-filter ignore \"route \"\nroute 10.30.0.0 255.255.0.0 vpn_gateway\nredirect-gateway def1\n"},
		{"compression-framing", "allow-compression no\ncompress stub-v2\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, e := parseOVPN(base+tc.opts, "fixture", "fixture-password")
			if e != nil {
				t.Fatal(e)
			}
			p, e := profileFrom(m, "", "local fixture")
			if e != nil {
				t.Fatal(e)
			}
			a, b := tcpPort(t), tcpPort(t)
			for a == b {
				b = tcpPort(t)
			}
			cfg, e := BuildConfig(p.OutboundJSON, a, b, "1.1.1.1", "", "")
			if e != nil {
				t.Fatal(e)
			}
			checkEngine(t, bin, writeConfig(t, json.RawMessage(cfg)))
		})
	}
}
