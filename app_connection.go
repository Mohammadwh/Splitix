package main

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"

	"changeme/internal/core"
	"changeme/internal/multiproxy"
	"changeme/internal/storage"
	"changeme/internal/sysproxy"
	"changeme/internal/sysutil"
	"changeme/internal/tun"
)

func isTunMode(mode string) bool {
	return mode == "tun" || mode == "upstream"
}

func isProxyMode(mode string) bool { return mode == "proxy" || mode == "system_proxy" }

func normalizedUpstream(s storage.Settings) (string, int) {
	host := strings.TrimSpace(s.UpstreamHost)
	if host == "" {
		host = "127.0.0.1"
	}
	port := s.UpstreamPort
	if port <= 0 || port > 65535 {
		port = 10808
	}
	return host, port
}

// TestUpstreamProxy checks reachability and SOCKS5 readiness for an external upstream proxy target.
func (a *AppService) TestUpstreamProxy(host string, port int) tun.UpstreamTestResult {
	return tun.TestUpstreamProxy(host, port)
}

// resolveServerIPv4 resolves a server hostname or IP to an IPv4 string.
func resolveServerIPv4(host string) string {
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
		return ip.String()
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return ""
	}
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
	}
	return ""
}

// buildProfileConfig generates the complete Xray configuration for a given profile.
func (a *AppService) buildProfileConfig(profile *storage.Profile, bindIP string) (string, error) {
	settings := a.store.GetSettings()
	var dnsServers []string
	if settings.PrimaryDNS != "" {
		dnsServers = append(dnsServers, settings.PrimaryDNS)
	}
	if settings.SecondaryDNS != "" {
		dnsServers = append(dnsServers, settings.SecondaryDNS)
	}

	return core.MergeCompleteConfig(profile.OutboundJSON, core.ConfigMergerOptions{
		SocksPort:    settings.SocksPort,
		HttpPort:     settings.HttpPort,
		ApiPort:      a.statsAPIPort(),
		DnsServers:   dnsServers,
		BindIP:       bindIP,
		ServerDomain: profile.Server,
		ServerIP:     resolveServerIPv4(profile.Server),
	})
}

// Connect connects to the designated profile or external upstream proxy using the specified mode ("tun", "upstream", "proxy", or "core").
func (a *AppService) Connect(profileID string, mode string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	settings := a.store.GetSettings()
	if mode == "" {
		mode = settings.Mode
	}
	if mode == "" {
		mode = "proxy"
	}

	if mode != "core" && !isTunMode(mode) && !isProxyMode(mode) {
		return fmt.Errorf("unknown connection mode: %s", mode)
	}

	var profile *storage.Profile
	native := false
	if mode != "upstream" {
		profile = a.store.GetProfile(profileID)
		if profile == nil {
			return fmt.Errorf("profile not found: %s", profileID)
		}
		native = multiproxy.IsNative(*profile)
		if native && runtime.GOOS != "linux" {
			return fmt.Errorf("native VPN profiles require Linux")
		}
	}

	if runtime.GOOS == "linux" {
		// Restore owned desktop settings before stopping the previous local core.
		if err := sysproxy.ClearProxy(); err != nil {
			return fmt.Errorf("restore desktop proxy: %w", err)
		}
		if err := a.tunMgr.Stop(); err != nil {
			return err
		}
		if err := a.stopLocalEngines(); err != nil {
			return err
		}
		if a.watchCancel != nil {
			a.watchCancel()
			a.watchCancel = nil
		}
		a.connected = false
		a.nativeSession = false
		a.activeProfileID = ""
		if a.app != nil {
			a.app.Event.Emit("vpn:status", VpnStatusEvent{Connected: false, ActiveMode: mode})
		}
	}

	privateVPN := native && multiproxy.IsPrivateOpenVPN(profile.OutboundJSON)
	var healthHost string
	var healthPort int
	if mode == "upstream" {
		upHost, upPort := normalizedUpstream(settings)
		a.log("Checking upstream SOCKS5 proxy at %s:%d...", upHost, upPort)
		probe := tun.TestUpstreamProxy(upHost, upPort)
		if !probe.Reachable || !probe.SocksReady {
			a.log("Upstream proxy check failed (%s:%d): %s", upHost, upPort, probe.Message)
			return fmt.Errorf("upstream proxy %s:%d unreachable: %s", upHost, upPort, probe.Message)
		}
		if runtime.GOOS == "linux" {
			healthHost, healthPort = probe.ResolvedIP, upPort
			if err := a.requireConnectionHealth(healthHost, healthPort, "before TUN", privateVPN); err != nil {
				return err
			}
		}
		a.log("Upstream SOCKS5 verified (%s:%d, %d ms). Activating TUN service...", probe.ResolvedIP, upPort, probe.LatencyMs)

		_ = sysproxy.ClearProxy()
		_ = a.tunMgr.Stop()
		_ = a.stopLocalEngines()

		opts := tunOptionsFromSettings(settings)
		a.tunMgr.SetZeltunOptions(opts)
		a.log("Activating Upstream TUN Mode [%s, MTU=%d -> %s:%d] with DNS (%s / %s)...",
			platformEngineName(opts), opts.MTU, probe.ResolvedIP, upPort, settings.PrimaryDNS, settings.SecondaryDNS)
		splitApps := effectiveSplitDriverApps(settings)
		var startErr error
		if runtime.GOOS == "linux" {
			proxies, defaultRoute, appRoutes, routeErr := a.activeTunProxyRoutes(settings, "", mode)
			if routeErr != nil {
				return routeErr
			}
			startErr = a.tunMgr.StartWithRoutes("", proxies, defaultRoute, appRoutes, settings.SplitTunnelMode, splitApps, settings.PrimaryDNS, settings.SecondaryDNS)
		} else {
			startErr = a.tunMgr.StartWithUpstream("", probe.ResolvedIP, upPort, settings.SplitTunnelMode, splitApps, settings.PrimaryDNS, settings.SecondaryDNS)
		}
		if err := startErr; err != nil {
			a.log("Failed to activate Upstream TUN mode: %v", err)
			if cleanupErr := a.tunMgr.Stop(); cleanupErr != nil {
				return fmt.Errorf("upstream TUN mode failed: %w; cleanup: %v", err, cleanupErr)
			}
			return fmt.Errorf("upstream TUN mode failed: %w", err)
		}
		a.log("Upstream TUN mode activated")
		profileID = ""
	} else {
		if native {
			a.log("Starting unprivileged sing-box %s profile...", profile.Protocol)
			if err := a.nativeMgr.Start(profile.OutboundJSON, settings.SocksPort, settings.HttpPort, settings.PrimaryDNS); err != nil {
				return err
			}
			a.log("Native proxy running on loopback SOCKS5 and HTTP ports")
		} else {
			a.log("Generating Xray configuration for profile '%s' (%s)", profile.Name, profile.Protocol)

			var bindIP string
			if mode == "tun" && runtime.GOOS != "linux" {
				if adapterInfo, err := a.tunMgr.GetPhysicalAdapterInfo(); err == nil && adapterInfo.LanIP != nil && !adapterInfo.LanIP.IsUnspecified() {
					bindIP = adapterInfo.LanIP.String()
					a.log("Binding Xray outbounds to physical adapter IP: %s", bindIP)
				}
			}

			fullConfig, err := a.buildProfileConfig(profile, bindIP)
			if err != nil {
				a.log("Configuration build error: %v", err)
				return fmt.Errorf("failed to build configuration: %w", err)
			}

			a.log("Starting embedded Xray instance via libxray...")
			if err := a.xrayMgr.Start(fullConfig); err != nil {
				a.log("Failed to start Xray: %v", err)
				return err
			}
			a.log("Xray core running on 127.0.0.1:%d (SOCKS) & 127.0.0.1:%d (HTTP)", settings.SocksPort, settings.HttpPort)

		}

		switch mode {
		case "proxy", "system_proxy":
			_ = a.tunMgr.Stop()
			if runtime.GOOS == "linux" {
				healthHost, healthPort = "127.0.0.1", settings.HttpPort
				ctx, cancel := context.WithTimeout(context.Background(), 24*time.Second)
				err := a.checkConnectionHealth(ctx, mode, healthHost, healthPort, privateVPN)
				cancel()
				if err != nil {
					_ = a.stopLocalEngines()
					return fmt.Errorf("connection health check: %w", err)
				}
			}
			if mode == "system_proxy" {
				a.log("Setting desktop System Proxy to 127.0.0.1:%d...", settings.HttpPort)
				if err := sysproxy.SetProxyPorts(settings.HttpPort, settings.SocksPort); err != nil {
					a.log("Warning: Failed to set system proxy: %v", err)
					_ = a.stopLocalEngines()
					return err
				}
				a.log("Desktop System Proxy activated; applications must honor desktop proxy settings")
			} else {
				a.log("Local Proxy active; no desktop proxy or TUN settings changed. HTTP 127.0.0.1:%d; SOCKS5 127.0.0.1:%d", settings.HttpPort, settings.SocksPort)
			}

		case "tun":
			if runtime.GOOS == "linux" {
				healthHost, healthPort = "127.0.0.1", settings.SocksPort
				if err := a.requireConnectionHealth(healthHost, healthPort, "before TUN", privateVPN); err != nil {
					_ = a.stopLocalEngines()
					return err
				}
			}
			_ = sysproxy.ClearProxy()
			opts := tunOptionsFromSettings(settings)
			a.tunMgr.SetZeltunOptions(opts)
			a.log("Activating TUN Mode [%s, MTU=%d] with DNS (%s / %s)...", platformEngineName(opts), opts.MTU, settings.PrimaryDNS, settings.SecondaryDNS)
			splitApps := effectiveSplitDriverApps(settings)
			var startErr error
			if runtime.GOOS == "linux" {
				proxies, defaultRoute, appRoutes, routeErr := a.activeTunProxyRoutes(settings, profileID, mode)
				if routeErr != nil {
					_ = a.stopLocalEngines()
					return routeErr
				}
				startErr = a.tunMgr.StartWithRoutes(profile.Server, proxies, defaultRoute, appRoutes, settings.SplitTunnelMode, splitApps, settings.PrimaryDNS, settings.SecondaryDNS)
			} else {
				startErr = a.tunMgr.StartWithUpstream(profile.Server, "127.0.0.1", settings.SocksPort, settings.SplitTunnelMode, splitApps, settings.PrimaryDNS, settings.SecondaryDNS)
			}
			if err := startErr; err != nil {
				a.log("Failed to activate TUN mode: %v", err)
				cleanupErr := a.tunMgr.Stop()
				_ = a.stopLocalEngines()
				if cleanupErr != nil {
					return fmt.Errorf("TUN mode failed: %w; cleanup: %v", err, cleanupErr)
				}
				return fmt.Errorf("TUN mode failed: %w", err)
			}
			a.log("TUN Mode activated successfully")

		case "core":
			if native {
				healthHost, healthPort = "127.0.0.1", settings.SocksPort
				if err := a.requireConnectionHealth(healthHost, healthPort, "native core", privateVPN); err != nil {
					_ = a.stopLocalEngines()
					return err
				}
			}
			_ = sysproxy.ClearProxy()
			_ = a.tunMgr.Stop()
			a.log("Core Only mode active: SOCKS5 127.0.0.1:%d, HTTP 127.0.0.1:%d", settings.SocksPort, settings.HttpPort)
		}
	}

	if runtime.GOOS == "linux" && isTunMode(mode) {
		if err := a.requireConnectionHealth(healthHost, healthPort, "after TUN", privateVPN); err != nil {
			stopErr := a.tunMgr.Stop()
			_ = a.stopLocalEngines()
			if stopErr != nil {
				return fmt.Errorf("%w; TUN cleanup failed: %v", err, stopErr)
			}
			a.log("TUN rolled back; normal system routes restored.")
			return err
		}
	}

	if privateVPN {
		a.log("OpenVPN tunnel established; public Internet access is not required.")
	}
	a.connected = true
	a.nativeSession = native
	a.activeProfileID = profileID
	a.activeMode = mode

	if a.watchCancel != nil {
		a.watchCancel()
		a.watchCancel = nil
	}
	if isTunMode(mode) || (runtime.GOOS == "linux" && (isProxyMode(mode) || native)) {
		a.watchCtx, a.watchCancel = context.WithCancel(context.Background())
		if runtime.GOOS == "linux" {
			go a.monitorProxyHealth(a.watchCtx, mode, healthHost, healthPort, privateVPN)
		} else {
			go a.startNetworkWatcher(a.watchCtx, profileID)
		}
	}

	if profileID != "" {
		settings.SelectedProfileID = profileID
	}
	settings.Mode = mode
	_ = a.store.UpdateSettings(settings)

	if a.app != nil {
		a.app.Event.Emit("vpn:status", VpnStatusEvent{
			Connected:       true,
			ActiveProfileID: profileID,
			ActiveMode:      mode,
		})
	}

	if mode != "upstream" && profile != nil {
		go func() {
			time.Sleep(1 * time.Second)
			ping := a.measureProfilePing(*profile)
			if ping > 0 {
				_ = a.store.UpdateProfilePing(profileID, ping, true)
				a.log("Connection latency: %d ms", ping)
				if a.app != nil {
					a.app.Event.Emit("profile:ping", PingEvent{ID: profileID, Ping: ping})
				}
			}
		}()
	}

	go a.emitProxyList()
	return nil
}

// Disconnect stops active proxy/TUN routing and terminates the embedded core engine.
func (a *AppService) Disconnect() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.disconnectLocked()
}

func (a *AppService) disconnectLocked() error {
	if !a.connected && !a.xrayMgr.IsRunning() && !a.nativeMgr.IsRunning() && !a.tunMgr.IsRunning() {
		if runtime.GOOS == "linux" {
			if err := sysproxy.ClearProxy(); err != nil {
				return err
			}
			go a.emitProxyList()
			return nil
		}
		return nil
	}

	a.log("Disconnecting...")
	if runtime.GOOS == "linux" {
		if err := sysproxy.ClearProxy(); err != nil {
			return fmt.Errorf("restore desktop proxy: %w", err)
		}
	}
	if a.watchCancel != nil {
		a.watchCancel()
		a.watchCancel = nil
	}

	_ = sysproxy.ClearProxy()
	stopErr := a.tunMgr.Stop()
	if stopErr != nil && a.tunMgr.IsRunning() {
		return stopErr
	}
	if err := a.stopLocalEngines(); err != nil {
		return err
	}

	a.connected = false
	a.nativeSession = false
	a.activeProfileID = ""
	a.log("Disconnected successfully")

	if a.app != nil {
		a.app.Event.Emit("vpn:status", VpnStatusEvent{
			Connected:       false,
			ActiveProfileID: "",
			ActiveMode:      a.activeMode,
		})
		a.app.Event.Emit("traffic:update", core.TrafficStats{})
		a.app.Event.Emit("tun:stats", tun.ZeltunStats{})
	}
	go a.emitProxyList()

	sysutil.TrimGoMemory()
	return stopErr
}

// ResetNetwork clears Windows system proxy settings, flushes virtual TUN routes, and stops core engines.
func (a *AppService) ResetNetwork() error {
	if runtime.GOOS == "linux" {
		return a.Disconnect()
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	a.log("Resetting network: clearing system proxy and routing table...")

	if a.watchCancel != nil {
		a.watchCancel()
		a.watchCancel = nil
	}

	_ = sysproxy.ClearProxy()
	_ = a.tunMgr.CleanupStaleRoutes()
	_ = a.tunMgr.Stop()
	_ = a.stopLocalEngines()

	a.connected = false
	a.nativeSession = false
	a.activeProfileID = ""

	if a.app != nil {
		a.app.Event.Emit("vpn:status", VpnStatusEvent{
			Connected:       false,
			ActiveProfileID: "",
			ActiveMode:      a.activeMode,
		})
		a.app.Event.Emit("traffic:update", core.TrafficStats{})
	}
	a.log("Network settings reset to clean direct connection")
	return nil
}

// ConnectDefault connects using the selected profile or the first available profile in storage.
func (a *AppService) ConnectDefault() error {
	a.mu.Lock()
	if a.connected {
		a.mu.Unlock()
		return nil
	}
	settings := a.store.GetSettings()
	targetID := settings.SelectedProfileID
	if targetID == "" {
		profiles := a.store.GetProfiles()
		if len(profiles) > 0 {
			targetID = profiles[0].ID
		}
	}
	a.mu.Unlock()

	mode := settings.Mode
	if mode == "" {
		mode = "tun"
	}
	if mode != "upstream" && targetID == "" {
		return fmt.Errorf("no profile available to connect")
	}
	return a.Connect(targetID, mode)
}

// The existing TUN helper consumes a SOCKS listener regardless of engine.
func (a *AppService) stopLocalEngines() error {
	if err := a.nativeMgr.Stop(); err != nil {
		return err
	}
	return a.xrayMgr.Stop()
}
