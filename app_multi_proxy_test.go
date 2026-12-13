package main

import (
	"testing"

	"changeme/internal/storage"
)

func newMultiProxyTestService(t *testing.T) *AppService {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	store, err := storage.NewStore()
	if err != nil {
		t.Fatal(err)
	}
	return &AppService{store: store, multiProxies: make(map[string]*multiProxySession)}
}

func TestAllocateMultiProxyPortsAvoidsPrimaryAndExistingSessions(t *testing.T) {
	a := newMultiProxyTestService(t)
	settings := a.store.GetSettings()
	settings.SocksPort = 10808
	settings.HttpPort = 10809
	if err := a.store.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}

	socks, httpPort, err := a.allocateMultiProxyPortsLocked()
	if err != nil {
		t.Fatal(err)
	}
	if socks < 10810 || httpPort != socks+1 {
		t.Fatalf("unexpected first additional port pair: SOCKS=%d HTTP=%d", socks, httpPort)
	}
	a.multiProxies["first"] = &multiProxySession{info: RunningProxy{ID: "first", SocksPort: socks, HttpPort: httpPort}}

	nextSocks, nextHTTP, err := a.allocateMultiProxyPortsLocked()
	if err != nil {
		t.Fatal(err)
	}
	if nextSocks == socks || nextHTTP == httpPort {
		t.Fatalf("second proxy reused occupied pair %d/%d", socks, httpPort)
	}
}

func TestActiveTunProxyRoutesPreservesPerApplicationDestinations(t *testing.T) {
	a := newMultiProxyTestService(t)
	settings := a.store.GetSettings()
	settings.SplitTunnelMode = "whitelist"
	settings.SplitSystemGateway = "proxy:profile-a"
	settings.SplitAppRoutes = `{"ssh": "proxy:profile-b", "browser": "direct"}`
	if err := a.store.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	a.multiProxies["profile-a"] = &multiProxySession{info: RunningProxy{ID: "profile-a", SocksPort: 10810}}
	a.multiProxies["profile-b"] = &multiProxySession{info: RunningProxy{ID: "profile-b", SocksPort: 10812}}

	proxies, defaultRoute, routes, err := a.activeTunProxyRoutes(settings, "primary-profile", "tun")
	if err != nil {
		t.Fatal(err)
	}
	if len(proxies) != 3 {
		t.Fatalf("expected primary plus two additional proxies, got %d", len(proxies))
	}
	if defaultRoute != "proxy:profile-a" {
		t.Fatalf("unexpected system route: %s", defaultRoute)
	}
	if routes["ssh"] != "proxy:profile-b" || routes["browser"] != "direct" {
		t.Fatalf("application routes changed: %#v", routes)
	}
	ids := map[string]bool{}
	for _, proxy := range proxies {
		ids[proxy.ID] = true
	}
	for _, id := range []string{"default", "profile-a", "profile-b"} {
		if !ids[id] {
			t.Errorf("missing proxy endpoint %q", id)
		}
	}
}

func TestActiveTunProxyRoutesRejectsUnavailableSavedProxy(t *testing.T) {
	a := newMultiProxyTestService(t)
	settings := a.store.GetSettings()
	settings.SplitSystemGateway = "proxy:missing"
	settings.SplitAppRoutes = `{"ssh":"proxy:missing"}`
	if err := a.store.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := a.activeTunProxyRoutes(settings, "primary-profile", "tun")
	if err == nil {
		t.Fatal("expected unavailable saved proxy route to fail")
	}
}

func TestProxyRouteInUse(t *testing.T) {
	settings := storage.Settings{SplitSystemGateway: "proxy:profile-a"}
	if !proxyRouteInUse(settings, "profile-a") {
		t.Fatal("system route reference was not detected")
	}
	settings.SplitSystemGateway = "direct"
	settings.SplitAppRoutes = `{"ssh":"proxy:profile-a"}`
	if !proxyRouteInUse(settings, "profile-a") {
		t.Fatal("application route reference was not detected")
	}
	if proxyRouteInUse(settings, "profile-b") {
		t.Fatal("unrelated proxy was reported in use")
	}
}
