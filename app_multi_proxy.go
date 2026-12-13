package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"changeme/internal/multiproxy"
	"changeme/internal/storage"
	"changeme/internal/tun"
)

type RunningProxy struct {
	ID        string    `json:"id"`
	ProfileID string    `json:"profileId"`
	Name      string    `json:"name"`
	Protocol  string    `json:"protocol"`
	Server    string    `json:"server"`
	Engine    string    `json:"engine"`
	SocksPort int       `json:"socksPort"`
	HttpPort  int       `json:"httpPort"`
	StartedAt time.Time `json:"startedAt"`
	IsDefault bool      `json:"isDefault"`
}

type multiProxySession struct {
	info    RunningProxy
	manager *multiproxy.Manager
}

func (a *AppService) proxySnapshot() []RunningProxy {
	a.mu.RLock()
	connected, profileID, mode, native := a.connected, a.activeProfileID, a.activeMode, a.nativeSession
	a.mu.RUnlock()

	var out []RunningProxy
	if connected {
		settings := a.store.GetSettings()
		if mode == "upstream" {
			host, port := normalizedUpstream(settings)
			out = append(out, RunningProxy{ID: "default", Name: "Upstream SOCKS5", Protocol: "socks5", Server: host, Engine: "upstream", SocksPort: port, IsDefault: true})
		} else if profileID != "" {
			if p := a.store.GetProfile(profileID); p != nil {
				engine := "Xray"
				if native {
					engine = "sing-box"
				}
				out = append(out, RunningProxy{ID: "default", ProfileID: profileID, Name: p.Name, Protocol: p.Protocol, Server: p.Server, Engine: engine, SocksPort: settings.SocksPort, HttpPort: settings.HttpPort, IsDefault: true})
			}
		}
	}

	a.multiProxyMu.Lock()
	for _, session := range a.multiProxies {
		out = append(out, session.info)
	}
	a.multiProxyMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDefault != out[j].IsDefault {
			return out[i].IsDefault
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// GetRunningProxies returns the primary connection and all independently started proxy sessions.
func (a *AppService) GetRunningProxies() []RunningProxy { return a.proxySnapshot() }

func (a *AppService) emitProxyList() {
	if a.app != nil {
		a.app.Event.Emit("proxy:list", a.proxySnapshot())
	}
}

func (a *AppService) allocateMultiProxyPortsLocked() (int, int, error) {
	used := map[int]bool{10807: true, 10808: true, 10809: true}
	settings := a.store.GetSettings()
	for _, p := range []int{settings.SocksPort, settings.HttpPort, a.statsAPIPort()} {
		if p > 0 {
			used[p] = true
		}
	}
	for _, session := range a.multiProxies {
		used[session.info.SocksPort] = true
		used[session.info.HttpPort] = true
	}
	for socks := 10809; socks < 65535; socks++ {
		httpPort := socks + 1
		if used[socks] || used[httpPort] {
			continue
		}
		socksLn, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(socks)))
		if err != nil {
			continue
		}
		httpLn, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort)))
		_ = socksLn.Close()
		if err != nil {
			continue
		}
		_ = httpLn.Close()
		return socks, httpPort, nil
	}
	return 0, 0, errors.New("no free local proxy port pair is available")
}

// StartProfileProxy starts an additional profile without replacing the primary connection.
// Existing Xray share-link profiles are converted to the supported sing-box outbound subset
// so each additional session owns an independent process and independent local ports.
func (a *AppService) StartProfileProxy(profileID string) (RunningProxy, error) {
	if runtime.GOOS != "linux" {
		return RunningProxy{}, errors.New("Multi-Proxy sessions currently require Linux")
	}
	profile := a.store.GetProfile(profileID)
	if profile == nil {
		return RunningProxy{}, fmt.Errorf("profile not found: %s", profileID)
	}
	a.mu.RLock()
	primaryActive := a.connected && a.activeProfileID == profileID
	a.mu.RUnlock()
	if primaryActive {
		return RunningProxy{}, errors.New("this profile is already running as the primary connection")
	}

	a.multiProxyMu.Lock()
	defer a.multiProxyMu.Unlock()
	if existing := a.multiProxies[profileID]; existing != nil {
		return existing.info, nil
	}
	socksPort, httpPort, err := a.allocateMultiProxyPortsLocked()
	if err != nil {
		return RunningProxy{}, err
	}
	outbound := profile.OutboundJSON
	if !multiproxy.IsNative(*profile) {
		outbound, err = multiproxy.ConvertXrayProfile(*profile)
		if err != nil {
			return RunningProxy{}, fmt.Errorf("this Xray profile cannot run as an additional proxy: %w", err)
		}
	}
	manager := &multiproxy.Manager{}
	settings := a.store.GetSettings()
	if err := manager.Start(outbound, socksPort, httpPort, settings.PrimaryDNS); err != nil {
		return RunningProxy{}, fmt.Errorf("start %s: %w", profile.Name, err)
	}
	info := RunningProxy{ID: profile.ID, ProfileID: profile.ID, Name: profile.Name, Protocol: profile.Protocol, Server: profile.Server, Engine: "sing-box", SocksPort: socksPort, HttpPort: httpPort, StartedAt: time.Now()}
	a.multiProxies[profileID] = &multiProxySession{info: info, manager: manager}
	a.log("Additional proxy '%s' started: SOCKS5 127.0.0.1:%d, HTTP 127.0.0.1:%d", profile.Name, socksPort, httpPort)
	go a.emitProxyList()
	return info, nil
}

func proxyRouteInUse(settings storage.Settings, profileID string) bool {
	target := "proxy:" + profileID
	if settings.SplitSystemGateway == target {
		return true
	}
	var routes map[string]string
	if settings.SplitAppRoutes != "" && jsonUnmarshalRoutes(settings.SplitAppRoutes, &routes) == nil {
		for _, route := range routes {
			if route == target {
				return true
			}
		}
	}
	return false
}

// StopProfileProxy stops only the selected additional session. A proxy cannot be stopped
// while saved TUN routes still point at it, preventing silent traffic blackholes on reconnect.
func (a *AppService) StopProfileProxy(profileID string) error {
	a.multiProxyMu.Lock()
	defer a.multiProxyMu.Unlock()
	session := a.multiProxies[profileID]
	if session == nil {
		return fmt.Errorf("proxy is not running: %s", profileID)
	}
	if proxyRouteInUse(a.store.GetSettings(), profileID) {
		return errors.New("this proxy is assigned to system or application traffic; change those routes and save before stopping it")
	}
	if err := session.manager.Stop(); err != nil {
		return err
	}
	delete(a.multiProxies, profileID)
	a.log("Additional proxy '%s' stopped", session.info.Name)
	go a.emitProxyList()
	return nil
}

// pruneStoppedMultiProxies removes additional sessions whose engine exited unexpectedly.
func (a *AppService) pruneStoppedMultiProxies() {
	a.multiProxyMu.Lock()
	var stopped []string
	for id, session := range a.multiProxies {
		if session == nil || session.manager == nil || !session.manager.IsRunning() {
			delete(a.multiProxies, id)
			if session != nil {
				stopped = append(stopped, session.info.Name)
			}
		}
	}
	a.multiProxyMu.Unlock()
	for _, name := range stopped {
		a.log("Additional proxy '%s' stopped unexpectedly; its saved routing rules need reassignment.", name)
	}
	if len(stopped) > 0 {
		go a.emitProxyList()
	}
}

func (a *AppService) stopAllMultiProxies() error {
	a.multiProxyMu.Lock()
	defer a.multiProxyMu.Unlock()
	var lastErr error
	for id, session := range a.multiProxies {
		if err := session.manager.Stop(); err != nil {
			lastErr = err
			continue
		}
		delete(a.multiProxies, id)
	}
	if len(a.multiProxies) == 0 {
		go a.emitProxyList()
	}
	return lastErr
}

func (a *AppService) activeTunProxyRoutes(settings storage.Settings, primaryProfileID, mode string) ([]tun.ProxyEndpoint, string, map[string]string, error) {
	proxies := make([]tun.ProxyEndpoint, 0, 16)
	if mode == "upstream" {
		host, port := normalizedUpstream(settings)
		ip, _, _, err := tun.ResolveUpstreamTarget(host, port)
		if err != nil {
			return nil, "", nil, err
		}
		proxies = append(proxies, tun.ProxyEndpoint{ID: "default", Host: ip, Port: port})
	} else if primaryProfileID != "" {
		proxies = append(proxies, tun.ProxyEndpoint{ID: "default", Host: "127.0.0.1", Port: settings.SocksPort})
	}
	a.multiProxyMu.Lock()
	for _, session := range a.multiProxies {
		proxies = append(proxies, tun.ProxyEndpoint{ID: session.info.ID, Host: "127.0.0.1", Port: session.info.SocksPort})
	}
	a.multiProxyMu.Unlock()
	if len(proxies) == 0 {
		return nil, "", nil, errors.New("no active proxy is available for TUN routing")
	}

	defaultRoute := settings.SplitSystemGateway
	if defaultRoute == "" || defaultRoute == "vpn" {
		defaultRoute = "proxy:default"
	}
	appRoutes := map[string]string{}
	if settings.SplitAppRoutes != "" {
		if err := jsonUnmarshalRoutes(settings.SplitAppRoutes, &appRoutes); err != nil {
			return nil, "", nil, fmt.Errorf("invalid saved application routes: %w", err)
		}
		for app, target := range appRoutes {
			if target == "vpn" {
				appRoutes[app] = "proxy:default"
			}
		}
	} else {
		switch settings.SplitTunnelMode {
		case "whitelist":
			defaultRoute = "direct"
			for _, app := range settings.SplitDriverApps {
				appRoutes[app] = "proxy:default"
			}
		case "blacklist":
			defaultRoute = "proxy:default"
			for _, app := range settings.SplitDriverApps {
				appRoutes[app] = "direct"
			}
		default:
			defaultRoute = "proxy:default"
		}
	}
	available := make(map[string]bool, len(proxies))
	for _, proxy := range proxies {
		available[proxy.ID] = true
	}
	validTarget := func(target string) bool {
		if target == "direct" {
			return true
		}
		if !strings.HasPrefix(target, "proxy:") {
			return false
		}
		return available[strings.TrimPrefix(target, "proxy:")]
	}
	if !validTarget(defaultRoute) {
		return nil, "", nil, fmt.Errorf("system route references an inactive proxy: %s", defaultRoute)
	}
	for app, target := range appRoutes {
		if !validTarget(target) {
			return nil, "", nil, fmt.Errorf("application %q references an inactive proxy: %s", app, target)
		}
	}
	return proxies, defaultRoute, appRoutes, nil
}

func jsonUnmarshalRoutes(raw string, out *map[string]string) error {
	return json.Unmarshal([]byte(raw), out)
}
