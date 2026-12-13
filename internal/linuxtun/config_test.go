//go:build linux

package linuxtun

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func request() Request {
	return Request{UID: 1000, ClientPath: "/usr/bin/splitix", SocksHost: "127.0.0.1", SocksPort: 10808, Mode: "all", MTU: 1500, PrimaryDNS: "1.1.1.1", CleanDNS: true, BypassLAN: true}
}
func TestConfigRules(t *testing.T) {
	for _, mode := range []string{"all", "whitelist", "blacklist"} {
		t.Run(mode, func(t *testing.T) {
			r := request()
			r.Mode = mode
			r.Apps = []string{"/usr/bin/Firefox", "steam", "steam"}
			b, err := BuildConfig(r, []string{"/usr/bin/local-socks"})
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Route struct {
					Final string
					Rules []map[string]any
				}
				Inbounds []map[string]any
			}
			if err = json.Unmarshal(b, &cfg); err != nil {
				t.Fatal(err)
			}
			want := "proxy-default"
			if mode == "whitelist" {
				want = "direct"
			}
			if cfg.Route.Final != want {
				t.Fatalf("final = %s; want %s", cfg.Route.Final, want)
			}
			if cfg.Route.Rules[0]["outbound"] != "direct" {
				t.Fatal("core bypass must be first")
			}
			if mode != "all" && !strings.Contains(string(b), "/usr/bin/Firefox") {
				t.Fatal("case-sensitive path missing")
			}
			if mode == "all" && strings.Contains(string(b), "/usr/bin/Firefox") {
				t.Fatal("all mode must ignore app rules")
			}
			if mode != "all" && strings.Count(string(b), "\"steam\"") != 1 {
				t.Fatal("duplicate app")
			}
			if cfg.Inbounds[0]["auto_redirect"] != true {
				t.Fatal("auto redirect missing")
			}
			if engine := os.Getenv("SPLITIX_TEST_ENGINE"); engine != "" {
				path := filepath.Join(t.TempDir(), "config.json")
				if err = os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
				if out, e := exec.Command(engine, "check", "-c", path).CombinedOutput(); e != nil {
					t.Fatalf("sing-box check: %v\n%s", e, out)
				}
			}
		})
	}
}
func TestInvalidRequests(t *testing.T) {
	for _, patch := range []func(*Request){
		func(r *Request) { r.UID = 0 }, func(r *Request) { r.ClientPath = "relative" }, func(r *Request) { r.SocksHost = "0.0.0.0" },
		func(r *Request) { r.SocksPort = 0 }, func(r *Request) { r.Mode = "invalid" }, func(r *Request) { r.Apps = []string{"../bad"} },
		func(r *Request) { r.MTU = 500 }, func(r *Request) { r.PrimaryDNS = "not-an-ip" },
	} {
		r := request()
		patch(&r)
		if _, err := BuildConfig(r, nil); err == nil {
			t.Fatalf("accepted invalid request %+v", r)
		}
	}
}
func TestEmptyWhitelist(t *testing.T) {
	r := request()
	r.Mode = "whitelist"
	b, e := BuildConfig(r, nil)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(b), "\"final\": \"direct\"") {
		t.Fatal("empty whitelist must remain direct")
	}
}

func TestMultiProxyAppRouting(t *testing.T) {
	r := request()
	r.Proxies = []ProxyEndpoint{
		{ID: "default", Host: "127.0.0.1", Port: 10808},
		{ID: "org-vpn", Host: "127.0.0.1", Port: 10810},
	}
	r.SocksHost, r.SocksPort = "", 0
	r.DefaultRoute = "direct"
	r.AppRoutes = map[string]string{
		"/usr/bin/ssh":     "proxy:org-vpn",
		"/usr/bin/firefox": "proxy:default",
		"steam":            "direct",
	}
	b, err := BuildConfig(r, []string{"/usr/bin/splitix-proxy"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []map[string]any
		Route     struct {
			Final string
			Rules []map[string]any
		}
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Route.Final != "direct" {
		t.Fatalf("unexpected default route: %s", cfg.Route.Final)
	}
	seen := map[string]bool{}
	for _, o := range cfg.Outbounds {
		seen[o["tag"].(string)] = true
	}
	if !seen["proxy-default"] || !seen["proxy-org-vpn"] {
		t.Fatalf("missing per-proxy outbounds: %+v", seen)
	}
	if !strings.Contains(string(b), "proxy-org-vpn") || !strings.Contains(string(b), "proxy-default") {
		t.Fatal("application route targets missing")
	}
	if engine := os.Getenv("SPLITIX_TEST_ENGINE"); engine != "" {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(engine, "check", "-c", path).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check: %v\n%s", err, out)
		}
	}
}

func TestRejectUnavailableMultiProxyRoute(t *testing.T) {
	r := request()
	r.Proxies = []ProxyEndpoint{{ID: "default", Host: "127.0.0.1", Port: 10808}}
	r.SocksHost, r.SocksPort = "", 0
	r.DefaultRoute = "proxy:missing"
	if _, err := BuildConfig(r, nil); err == nil {
		t.Fatal("accepted missing default proxy")
	}
	r.DefaultRoute = "direct"
	r.AppRoutes = map[string]string{"/usr/bin/ssh": "proxy:missing"}
	if _, err := BuildConfig(r, nil); err == nil {
		t.Fatal("accepted missing app proxy")
	}
}
