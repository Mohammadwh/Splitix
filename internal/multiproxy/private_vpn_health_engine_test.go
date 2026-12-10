//go:build linux

package multiproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// This test uses only loopback and a documentation address inside the test
// VPN. Server rejects every destination except the internal fixture. It proves
// startup does not require public DNS/internet, and an authenticated tunnel
// event precedes any data-plane probe.
func TestPrivateVPNNoInternet(t *testing.T) {
	bin := engine(t)
	if bin != EnginePath || os.Geteuid() == 0 {
		t.Fatal("private VPN acceptance test requires installed unprivileged engine")
	}
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "splitix-private-ok") }))
			defer target.Close()
			u, _ := url.Parse(target.URL)
			var targetPort int
			fmt.Sscan(u.Port(), &targetPort)
			port := udpPort(t)
			if network == "tcp" {
				port = tcpPort(t)
			}
			ca, cert, key := certs(t)
			user, password := "private-local-test", "private-local-password"
			server := map[string]any{
				"log":       map[string]any{"level": "warn"},
				"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
				"route":     map[string]any{"rules": []any{map[string]any{"ip_cidr": []string{"192.0.2.123/32"}, "action": "route", "outbound": "direct", "override_address": "127.0.0.1", "override_port": targetPort}, map[string]any{"action": "reject"}}, "final": "direct"},
				"endpoints": []any{map[string]any{"type": "openvpn-server", "tag": "server", "system": false, "listen": "127.0.0.1", "listen_port": port, "network": network, "address": []string{"10.98.0.1/24"}, "users": []any{map[string]any{"username": user, "password": password}}, "tls": map[string]any{"certificate": []string{cert, ca}, "key": []string{key}, "verify_client_certificate": "none"}, "push": map[string]any{"redirect_gateway": true}}},
			}
			path := writeConfig(t, server)
			checkEngine(t, bin, path)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, "run", "-c", path)
			cmd.Stdout = io.Discard
			cmd.Stderr = io.Discard
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cancel(); _ = cmd.Wait() }()
			time.Sleep(300 * time.Millisecond)
			client := map[string]any{"type": "openvpn-client", "system": false, "server": "127.0.0.1", "server_port": port, "network": network, "username": user, "password": password, "tls": map[string]any{"certificate": []string{ca}, "server_name": "localhost", "remote_certificate_tls": "server"}}
			raw, _ := json.Marshal(client)
			socks, h := tcpPort(t), tcpPort(t)
			for socks == h {
				h = tcpPort(t)
			}
			var m Manager
			defer m.Stop()
			if err := m.Start(string(raw), socks, h, "1.1.1.1"); err != nil {
				t.Fatalf("local engine start: %v", err)
			}
			healthCtx, healthCancel := context.WithTimeout(context.Background(), 5*time.Second)
			e := m.PrivateVPNHealth(healthCtx)
			healthCancel()
			if e != nil {
				t.Fatalf("private tunnel not confirmed: %v", e)
			}
			// Only after the control-plane readiness test, access our internal service.
			for _, scheme := range []string{"socks5", "http"} {
				p := socks
				if scheme == "http" {
					p = h
				}
				pu, _ := url.Parse(fmt.Sprintf("%s://127.0.0.1:%d", scheme, p))
				c := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
				res, e := c.Get(fmt.Sprintf("http://192.0.2.123:%d/internal", targetPort))
				if e != nil {
					t.Fatalf("%s internal forwarding: %v", scheme, e)
				}
				b, e := io.ReadAll(res.Body)
				res.Body.Close()
				c.CloseIdleConnections()
				if e != nil || res.StatusCode != 200 || strings.TrimSpace(string(b)) != "splitix-private-ok" {
					t.Fatal("internal service forwarding failed")
				}
			}
			if err := m.Stop(); err != nil {
				t.Fatal(err)
			}
			healthCtx, healthCancel = context.WithTimeout(context.Background(), time.Second)
			if m.PrivateVPNHealth(healthCtx) == nil {
				healthCancel()
				t.Fatal("stopped session accepted")
			}
			healthCancel()
			// Wrong credentials must fail at Start (before any proxy traffic).
			// One real negative TCP case keeps the acceptance test bounded.
			if network == "tcp" {
				client["password"] = "wrong-local-password"
				client["auth_retry"] = "none"
				client["handshake_window"] = "5s"
				raw, _ = json.Marshal(client)
				if err := m.Start(string(raw), socks, h, "1.1.1.1"); err == nil {
					t.Fatal("wrong password accepted as ready")
				}
				if m.IsRunning() {
					t.Fatal("failed session leaked engine")
				}
			}
		})
	}
}
