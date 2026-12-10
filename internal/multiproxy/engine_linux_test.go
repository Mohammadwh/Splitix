//go:build linux

package multiproxy

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func engine(t *testing.T) string {
	t.Helper()
	p := os.Getenv("SPLITIX_TEST_ENGINE")
	if p == "" {
		t.Skip("set SPLITIX_TEST_ENGINE for local engine integration")
	}
	return p
}
func tcpPort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
func udpPort(t *testing.T) int {
	t.Helper()
	l, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.LocalAddr().(*net.UDPAddr).Port
}
func keys(t *testing.T) (string, string) {
	t.Helper()
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}
func certs(t *testing.T) (string, string, string) {
	t.Helper()
	now := time.Now()
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Splitix local test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	kb, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}
func writeConfig(t *testing.T, c any) string {
	t.Helper()
	b, e := json.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(t.TempDir(), "config.json")
	if e = os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func checkEngine(t *testing.T, bin, path string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, bin, "check", "-c", path).CombinedOutput()
	if e != nil {
		t.Fatalf("engine config rejected: %v: %s", e, out)
	}
}
func nativeFixtures(t *testing.T) map[string]map[string]any {
	ca, _, _ := certs(t)
	k, p := keys(t)
	return map[string]map[string]any{
		"shadowsocks": {"type": "shadowsocks", "server": "127.0.0.1", "server_port": 44444, "method": "aes-256-gcm", "password": "local-test"},
		"hysteria2":   {"type": "hysteria2", "server": "127.0.0.1", "server_port": 44444, "password": "local-test", "tls": map[string]any{"enabled": true, "server_name": "localhost", "certificate": []string{ca}}},
		"tuic":        {"type": "tuic", "server": "127.0.0.1", "server_port": 44444, "uuid": "11111111-1111-4111-8111-111111111111", "password": "local-test", "tls": map[string]any{"enabled": true, "server_name": "localhost", "certificate": []string{ca}}},
		"wireguard":   {"type": "wireguard", "system": false, "address": []string{"10.99.0.2/32"}, "private_key": k, "peers": []any{map[string]any{"address": "127.0.0.1", "port": 44444, "public_key": p, "allowed_ips": []string{"0.0.0.0/0"}}}},
		"openvpn":     {"type": "openvpn-client", "system": false, "server": "127.0.0.1", "server_port": 44444, "network": "udp", "username": "local-test", "password": "local-test", "tls": map[string]any{"certificate": []string{ca}, "remote_certificate_tls": "server"}},
		"openconnect": {"type": "openconnect", "server": "https://127.0.0.1:44444", "flavor": "anyconnect", "username": "local-test", "password": "local-test", "tls": map[string]any{"server_name": "localhost", "certificate_authority": []string{ca}}},
	}
}
func TestEngineSchema(t *testing.T) {
	bin := engine(t)
	for name, m := range nativeFixtures(t) {
		t.Run(name, func(t *testing.T) {
			b, _ := json.Marshal(m)
			cfg, e := BuildConfig(string(b), tcpPort(t), tcpPort(t), "1.1.1.1", "", "")
			if e != nil {
				t.Fatal(e)
			}
			path := writeConfig(t, json.RawMessage(cfg))
			checkEngine(t, bin, path)
		})
	}
}
func TestLocalProtocolTraffic(t *testing.T) {
	bin := engine(t)
	if bin != EnginePath {
		t.Skip("manager uses installed sing-box")
	}
	if os.Geteuid() == 0 {
		t.Skip("unprivileged engine only")
	}
	for _, proto := range []string{"shadowsocks", "hysteria2", "tuic", "wireguard", "openvpn", "openvpn-tcp-import", "openvpn-udp-import"} {
		t.Run(proto, func(t *testing.T) {
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "splitix-local-protocol-ok") }))
			defer target.Close()
			u, _ := url.Parse(target.URL)
			_, p, _ := net.SplitHostPort(u.Host)
			var targetPort int
			fmt.Sscan(p, &targetPort)
			port := udpPort(t)
			if proto == "shadowsocks" || proto == "openvpn-tcp-import" {
				port = tcpPort(t)
			}
			ca, cert, key := certs(t)
			user := "local-test"
			password := "local-test-password"
			uuid := "11111111-1111-4111-8111-111111111111"
			cfg := map[string]any{
				"log":       map[string]any{"level": "warn"},
				"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
				"route":     map[string]any{"rules": []any{map[string]any{"ip_cidr": []string{"192.0.2.123/32"}, "action": "route", "outbound": "direct", "override_address": "127.0.0.1", "override_port": targetPort}, map[string]any{"action": "reject"}}, "final": "direct"},
			}
			client := map[string]any{"type": proto, "server": "127.0.0.1", "server_port": port, "password": password}
			switch proto {
			case "shadowsocks":
				cfg["inbounds"] = []any{map[string]any{"type": proto, "listen": "127.0.0.1", "listen_port": port, "method": "aes-256-gcm", "password": password}}
				client["method"] = "aes-256-gcm"
			case "hysteria2", "tuic":
				users := map[string]any{"name": user, "password": password}
				if proto == "tuic" {
					users["uuid"] = uuid
					client["uuid"] = uuid
				}
				cfg["inbounds"] = []any{map[string]any{"type": proto, "listen": "127.0.0.1", "listen_port": port, "users": []any{users}, "tls": map[string]any{"enabled": true, "certificate": []string{cert, ca}, "key": []string{key}}}}
				client["tls"] = map[string]any{"enabled": true, "server_name": "localhost", "certificate": []string{ca}}
			case "wireguard":
				sk, sp := keys(t)
				ck, cp := keys(t)
				cfg["endpoints"] = []any{map[string]any{"type": "wireguard", "tag": "server", "system": false, "address": []string{"10.99.0.1/24"}, "private_key": sk, "listen_port": port, "peers": []any{map[string]any{"public_key": cp, "allowed_ips": []string{"10.99.0.2/32"}}}}}
				client = map[string]any{"type": "wireguard", "system": false, "address": []string{"10.99.0.2/32"}, "private_key": ck, "peers": []any{map[string]any{"address": "127.0.0.1", "port": port, "public_key": sp, "allowed_ips": []string{"0.0.0.0/0"}}}}
			case "openvpn", "openvpn-tcp-import", "openvpn-udp-import":
				network := "udp"
				clientProto := "udp"
				if proto == "openvpn-tcp-import" {
					network = "tcp"
					clientProto = "tcp-client"
				}
				cfg["endpoints"] = []any{map[string]any{"type": "openvpn-server", "tag": "server", "system": false, "listen": "127.0.0.1", "listen_port": port, "network": network, "address": []string{"10.98.0.1/24"}, "users": []any{map[string]any{"username": user, "password": password}}, "tls": map[string]any{"certificate": []string{cert, ca}, "key": []string{key}, "verify_client_certificate": "none"}, "push": map[string]any{"redirect_gateway": true}}}
				client = map[string]any{"type": "openvpn-client", "system": false, "server": "127.0.0.1", "server_port": port, "network": network, "username": user, "password": password, "tls": map[string]any{"certificate": []string{ca}, "server_name": "localhost", "remote_certificate_tls": "server"}}
				if proto != "openvpn" {
					// Exercise actual imported text, not just handwritten native JSON.
					ovpn := fmt.Sprintf("# Local generated certificate fixture\r\nclient\r\ndev tun\r\nproto %s\r\nremote 127.0.0.1 %d\r\nremote-cert-tls server\r\nverify-x509-name \"localhost\" name # quoted name\r\ntls-groups X25519:secp256r1\r\ntls-version-min 1.2\r\nkeepalive 10 60\r\nauth-user-pass\r\nauth-retry interact\r\nallow-compression no\r\n<ca>\nCertificate text before PEM\n%s</ca>\n", clientProto, port, ca)
					wrapper, err := json.Marshal(map[string]string{"splitix_format": "openvpn", "content": ovpn, "username": user, "password": password})
					if err != nil {
						t.Fatal(err)
					}
					profiles, handled, err := ParseDocument(string(wrapper))
					if err != nil || !handled || len(profiles) != 1 {
						t.Fatalf("OpenVPN import failed: %v", err)
					}
					// Unmarshal into a fresh object to avoid retaining old keys.
					client = nil
					if err := json.Unmarshal([]byte(profiles[0].OutboundJSON), &client); err != nil {
						t.Fatal(err)
					}
				}
			}
			path := writeConfig(t, cfg)
			checkEngine(t, bin, path)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, "run", "-c", path)
			logs, e := os.CreateTemp(t.TempDir(), "server-")
			if e != nil {
				t.Fatal(e)
			}
			defer logs.Close()
			cmd.Stdout = logs
			cmd.Stderr = logs
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() {
				cancel()
				_ = cmd.Wait()
				if t.Failed() {
					b, _ := os.ReadFile(logs.Name())
					t.Log(string(b))
				}
			}()
			time.Sleep(250 * time.Millisecond)
			raw, _ := json.Marshal(client)
			socks, httpPort := tcpPort(t), tcpPort(t)
			for socks == httpPort {
				httpPort = tcpPort(t)
			}
			var m Manager
			defer m.Stop()
			if e = m.Start(string(raw), socks, httpPort, "1.1.1.1"); e != nil {
				t.Fatal(e)
			}
			for _, scheme := range []string{"socks5", "http"} {
				pp := socks
				if scheme == "http" {
					pp = httpPort
				}
				pu, _ := url.Parse(fmt.Sprintf("%s://127.0.0.1:%d", scheme, pp))
				c := &http.Client{Timeout: 12 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
				res, e := c.Get(fmt.Sprintf("http://192.0.2.123:%d/test", targetPort))
				if e != nil {
					t.Fatalf("%s forwarding failed: %v", scheme, e)
				}
				b, e := io.ReadAll(res.Body)
				res.Body.Close()
				c.CloseIdleConnections()
				if e != nil || res.StatusCode != 200 || strings.TrimSpace(string(b)) != "splitix-local-protocol-ok" {
					t.Fatalf("%s incorrect forwarding: status %d", scheme, res.StatusCode)
				}
			}
			if m.statsAddr != "" {
				stats, e := m.Traffic()
				if e != nil || stats.TotalDownload <= 0 {
					t.Fatalf("native traffic statistics unavailable: %v", e)
				}
			}
			if e = m.Stop(); e != nil || m.IsRunning() {
				t.Fatal("native cleanup failed")
			}
			if waitPort(socks) || waitPort(httpPort) {
				t.Fatal("local proxy port not released")
			}
		})
	}
}
