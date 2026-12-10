package multiproxy

import (
	"encoding/json"
	"strings"
	"testing"
)

const compatBase = "client\ndev tun\nremote vpn.example.invalid 1194\nremote-cert-tls server\n<ca>\nSYNTHETIC\n</ca>\n"

func compatNormalize(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	b, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	var q map[string]any
	if e = json.Unmarshal(b, &q); e != nil {
		t.Fatal(e)
	}
	if e = validateOVPNCompat(q); e != nil {
		t.Fatal(e)
	}
	return q
}
func TestOVPNCompatTLS(t *testing.T) {
	for _, g := range []string{"secp384r1", "X25519:secp256r1:secp384r1", "prime256v1:P-384"} {
		m, e := parseOVPN(compatBase+"tls-groups "+g+"\n", "", "")
		if e != nil {
			t.Fatal(e)
		}
		m = compatNormalize(t, m)
		tls := obj(m["tls"])
		if tls["groups"] != g || tls["remote_certificate_tls"] != "server" {
			t.Fatal("TLS policy lost")
		}
	}
	m, e := parseOVPN(compatBase+"tls-cert-profile preferred\nremote-cert-ku a0 88\nverify-x509-name 'CN=Test VPN, O=Example' subject # comment\nns-cert-type server\ntls-version-min 1.2 or-highest\n", "", "")
	if e != nil {
		t.Fatal(e)
	}
	m = compatNormalize(t, m)
	tls := obj(m["tls"])
	if tls["server_name"] != "CN=Test VPN, O=Example" || tls["certificate_profile"] != "preferred" || len(stringList(tls["remote_certificate_ku"])) != 2 {
		t.Fatal("TLS certificate settings lost")
	}
}
func TestOVPNCompatConnectionAndFormats(t *testing.T) {
	input := "\ufeff# fixture\r\nclient\r\ndev tun0\r\n<ca>\r\nSYNTHETIC\r\n</ca>\r\nremote vpn.example.invalid\r\n<connection>\r\nremote vpn2.example.invalid 443\r\nproto tcp-client\r\n</connection>\r\nport 1195\r\nproto udp\r\nremote-random\r\n"
	if !looksLikeOVPN(input) {
		t.Fatal("OVPN not recognized")
	}
	m, e := parseOVPN(input, "", "")
	if e != nil {
		t.Fatal(e)
	}
	m = compatNormalize(t, m)
	a := m["servers"].([]any)
	if len(a) != 2 || num(obj(a[0])["server_port"]) != 1195 || obj(a[0])["network"] != "udp" || obj(a[1])["network"] != "tcp" || num(obj(a[1])["server_port"]) != 443 {
		t.Fatal("remote defaults or overrides lost")
	}
}
func TestOVPNCompatRuntime(t *testing.T) {
	m, e := parseOVPN(compatBase+"setenv opt block-outside-dns\nkeepalive 10 60\nping-restart 0\nmssfix 0\nreneg-sec 0\nroute-nopull\npull-filter ignore \"route \"\nroute 10.30.0.0 255.255.0.0 vpn_gateway\nroute-ipv6 fd00:1234::/64\nredirect-gateway def1 ipv6\ndhcp-option DNS 1.1.1.1\ncompress stub-v2\nallow-compression no\nncp-ciphers AES-256-GCM:AES-128-GCM\n", "", "")
	if e != nil {
		t.Fatal(e)
	}
	m = compatNormalize(t, m)
	if m["mss_fix_disabled"] != true || m["renegotiate_disabled"] != true || m["ping_restart_disabled"] != true || m["ping_interval"] != "10s" || m["route_no_pull"] != true || m["system"] != false || len(stringList(m["routes"])) != 2 || len(stringList(m["data_ciphers"])) != 2 {
		t.Fatal("runtime configuration lost")
	}
	if obj(m["pull_filters"].([]any)[0])["text"] != "route " {
		t.Fatal("pull filter prefix changed")
	}
}
func TestOVPNCompatPEMAndFingerprint(t *testing.T) {
	b := "Certificate:\n    Subject: CN=Test CA\n-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\nBag Attributes\n-----BEGIN CERTIFICATE-----\nAwQF\n-----END CERTIFICATE-----\n"
	a, e := ovpnPEM(b, "ca")
	if e != nil || len(a) != 2 || strings.Contains(strings.Join(a, ""), "Bag Attributes") {
		t.Fatalf("PEM normalization failed: %v", e)
	}
	f := strings.Repeat("AB:", 31) + "AB"
	m, e := parseOVPN("client\nremote vpn.example.invalid 1194\n<peer-fingerprint>\n"+f+"\n</peer-fingerprint>\n", "", "")
	if e != nil {
		t.Fatal(e)
	}
	if stringList(obj(m["tls"])["peer_fingerprint"])[0] != strings.Repeat("ab", 32) {
		t.Fatal("fingerprint normalization failed")
	}
}
func TestOVPNCompatRejected(t *testing.T) {
	for _, line := range []string{"tls-groups X25519::secp384r1", "tls-groups X448", "tls-version-min 1.0", "tls-version-min 1.3\ntls-version-max 1.2", "tls-cert-profile insecure", "remote-cert-tls client", "peer-fingerprint 01:02", "tls-ciphersuites TLS_AES_128_GCM_SHA256", "tls-verify /tmp/check", "setenv opt up /tmp/script", "ca /tmp/ca.pem", "<crl-verify>\nabc\n</crl-verify>", "allow-compression yes", "compress lz4", "route 10.0.0.0 255.0.0.0 net_gateway", "auth-retry unexpected", "auth-retry interact extra", "data-ciphers NONE", "verify-x509-name 'unterminated", "key-direction 1", "remote vpn.example.invalid 0", "script-security 2", "<connection>\nproto tcp\n"} {
		if _, e := parseOVPN(compatBase+line+"\n", "", ""); e == nil {
			t.Errorf("accepted unsafe/unsupported directive: %s", line)
		}
	}
}
func TestOVPNCompatDirectJSONSafety(t *testing.T) {
	for _, m := range []map[string]any{{"tls": map[string]any{"groups": "X448"}}, {"tls": map[string]any{"version_min": "1.0"}}, {"compression": "lz4"}, {"auth_retry": "unexpected"}, {"auth_retry": 42}, {"pull_filters": []any{map[string]any{"action": "ignore", "text": "route ", "unknown": "x"}}}, {"data_ciphers": []any{"NONE"}}} {
		if e := validateOVPNCompat(m); e == nil {
			t.Fatal("accepted unsafe native JSON")
		}
	}
}

func TestOVPNAuthRetryPolicies(t *testing.T) {
	for _, policy := range []string{"none", "nointeract", "interact"} {
		t.Run(policy, func(t *testing.T) {
			m, err := parseOVPN(compatBase+"auth-user-pass\nauth-retry "+policy+"\n", "fixture-user", "fixture-password")
			if err != nil {
				t.Fatal(err)
			}
			m = compatNormalize(t, m)
			if m["auth_retry"] != policy || m["username"] != "fixture-user" || m["password"] != "fixture-password" {
				t.Fatal("saved login or retry policy was lost")
			}
			before, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			prepareOVPNAuthRetry(m)
			expected := policy
			if policy == "interact" {
				expected = "none"
			}
			if m["auth_retry"] != expected {
				t.Fatal("incorrect runtime retry policy")
			}
			if obj(m["tls"])["remote_certificate_tls"] != "server" {
				t.Fatal("TLS validation changed")
			}
			var saved map[string]any
			if err := json.Unmarshal(before, &saved); err != nil {
				t.Fatal(err)
			}
			if saved["auth_retry"] != policy {
				t.Fatal("saved retry policy changed")
			}
		})
	}
}
