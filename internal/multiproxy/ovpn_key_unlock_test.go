package multiproxy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestOVPNEncryptedPrivateKeyImport(t *testing.T) {
	// Synthetic credentials and keys only. No provider or network access.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	plain := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	// Generate a real certificate and use it for the full ParseDocument path.
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Splitix fixture"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	certDER, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	base := "client\ndev tun\nremote 127.0.0.1 1194\nremote-cert-tls server\n<ca>\n" + certPEM + "</ca>\n<cert>\n" + certPEM + "</cert>\n"
	const password = "fixture key p@ss # 147"
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"pkcs8", []string{"pkcs8", "-topk8", "-v2", "aes-256-cbc", "-iter", "2048", "-passout", "pass:" + password}},
		{"legacy-ec", []string{"ec", "-aes256", "-passout", "pass:" + password}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("/usr/bin/openssl", tc.args...)
			cmd.Stdin = bytes.NewReader(plain)
			encrypted, err := cmd.Output()
			if err != nil {
				t.Fatal("cannot generate test encrypted key")
			}
			content := compatBase + "askpass\n<cert>\nSYNTHETIC\n</cert>\n<key>\n" + string(encrypted) + "</key>\n"
			if _, err := parseOVPN(content, "", ""); err == nil || !strings.Contains(err.Error(), "passphrase") {
				t.Fatal("missing passphrase not reported")
			}
			if _, err := parseOVPN(content, "", "", "wrong"); err == nil {
				t.Fatal("wrong passphrase accepted")
			}
			if _, err := parseOVPN(content, "", "", password+"\nsecond"); err == nil {
				t.Fatal("multiline passphrase accepted")
			}
			raw, _ := json.Marshal(map[string]any{"splitix_format": "openvpn", "content": content, "key_passphrase": password, "key_unlock_consent": true})
			clean, secret, err := prepareOVPNKeyImport(string(raw))
			if err != nil || secret != password || strings.Contains(clean, "key_passphrase") || strings.Contains(clean, password) {
				t.Fatal("import secret not separated")
			}
			var wrapper map[string]any
			if json.Unmarshal([]byte(clean), &wrapper) != nil || wrapper["content"] != content {
				t.Fatal("original content changed")
			}
			m, err := parseOVPN(str(wrapper, "content"), "", "", secret)
			if err != nil {
				t.Fatal(err)
			}
			tls := obj(m["tls"])
			b, _ := pem.Decode([]byte(stringList(tls["client_key"])[0]))
			if b == nil || encryptedOVPNKey(b) || tls["remote_certificate_tls"] != "server" {
				t.Fatal("key unlock or TLS policy failed")
			}
			var unlocked any
			switch b.Type {
			case "PRIVATE KEY":
				unlocked, err = x509.ParsePKCS8PrivateKey(b.Bytes)
			case "EC PRIVATE KEY":
				unlocked, err = x509.ParseECPrivateKey(b.Bytes)
			default:
				t.Fatal("unexpected key type")
			}
			if err != nil {
				t.Fatal(err)
			}
			k, ok := unlocked.(*ecdsa.PrivateKey)
			if !ok || !key.Equal(k) {
				t.Fatal("unlocked key does not match original")
			}
			saved, _ := json.Marshal(m)
			if bytes.Contains(saved, []byte(password)) || bytes.Contains(saved, []byte("key_passphrase")) {
				t.Fatal("passphrase leaked into profile")
			}
			fullRaw, _ := json.Marshal(map[string]any{"splitix_format": "openvpn", "content": base + "askpass\n<key>\n" + string(encrypted) + "</key>\n", "key_passphrase": password, "key_unlock_consent": true})
			profiles, handled, err := ParseDocument(string(fullRaw))
			if err != nil || !handled || len(profiles) != 1 {
				t.Fatalf("full OpenVPN import failed: %v", err)
			}
			saved = []byte(profiles[0].OutboundJSON)
			if bytes.Contains(saved, []byte(password)) || bytes.Contains(saved, []byte("key_passphrase")) || bytes.Contains(saved, []byte("ENCRYPTED PRIVATE KEY")) {
				t.Fatal("unexpected secret/format in saved profile")
			}
			var native map[string]any
			if json.Unmarshal(saved, &native) != nil || len(stringList(obj(native["tls"])["client_key"])) != 1 {
				t.Fatal("unlocked key not saved in native profile")
			}
		})
	}
	if _, _, err := prepareOVPNKeyImport(`{"splitix_format":"openvpn","key_passphrase":"fixture"}`); err == nil {
		t.Fatal("missing storage consent accepted")
	}
	if _, err := parseOVPN(compatBase+"askpass /tmp/password\n", "", "", password); err == nil {
		t.Fatal("external password path accepted")
	}
	if _, err := parseOVPN(compatBase+"<cert>\nSYNTHETIC\n</cert>\n<key>\n"+string(plain)+"</key>\n", "", ""); err != nil {
		t.Fatal("plain key regression: ", err)
	}
}
