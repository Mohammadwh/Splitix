//go:build linux

// Package linuxtun defines the restricted, versioned protocol shared by Splitix
// and its privileged Linux helper. The helper never accepts arbitrary sing-box JSON.
package linuxtun

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
)

const (
	HelperPath    = "/usr/lib/splitix/splitix-net-helper"
	EnginePath    = "/usr/bin/sing-box"
	InterfaceName = "splitix0"
	MaxRequest    = 64 * 1024
)

type ProxyEndpoint struct {
	ID   string `json:"id"`
	Host string `json:"host"`
	Port int    `json:"port"`
}

type Request struct {
	UID          uint32            `json:"uid"`
	ClientPath   string            `json:"clientPath"`
	SocksHost    string            `json:"socksHost,omitempty"`
	SocksPort    int               `json:"socksPort,omitempty"`
	Proxies      []ProxyEndpoint   `json:"proxies,omitempty"`
	DefaultRoute string            `json:"defaultRoute,omitempty"`
	AppRoutes    map[string]string `json:"appRoutes,omitempty"`
	Mode         string            `json:"mode"`
	Apps         []string          `json:"apps"`
	MTU          int               `json:"mtu"`
	PrimaryDNS   string            `json:"primaryDNS"`
	BypassLAN    bool              `json:"bypassLAN"`
	BlockQUIC    bool              `json:"blockQUIC"`
	BlockIPv6    bool              `json:"blockIPv6"`
	CleanDNS     bool              `json:"cleanDNS"`
	StrictRoute  bool              `json:"strictRoute"`
	Sniff        bool              `json:"sniff"`
}

func validApp(s string) bool {
	return s != "" && len(s) <= 4096 && !strings.ContainsAny(s, "\x00\r\n") &&
		(filepath.IsAbs(s) || (!strings.ContainsAny(s, "/\\") && s != "." && s != ".."))
}
func validProxyID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func validRouteTarget(target string, proxies map[string]ProxyEndpoint) bool {
	if target == "direct" {
		return true
	}
	if !strings.HasPrefix(target, "proxy:") {
		return false
	}
	id := strings.TrimPrefix(target, "proxy:")
	_, ok := proxies[id]
	return validProxyID(id) && ok
}

func (r Request) Validate() error {
	if r.UID == 0 {
		return fmt.Errorf("a non-root desktop UID is required")
	}
	if !filepath.IsAbs(r.ClientPath) || !validApp(r.ClientPath) {
		return fmt.Errorf("invalid client executable path")
	}
	if r.Mode != "all" && r.Mode != "whitelist" && r.Mode != "blacklist" {
		return fmt.Errorf("invalid split mode")
	}
	if r.MTU < 1280 || r.MTU > 9000 {
		return fmt.Errorf("MTU must be between 1280 and 9000")
	}
	if len(r.Apps) > 256 || len(r.AppRoutes) > 256 {
		return fmt.Errorf("at most 256 routing rules are supported")
	}
	for _, app := range r.Apps {
		if !validApp(app) {
			return fmt.Errorf("invalid app rule %q", app)
		}
	}
	proxyMap := make(map[string]ProxyEndpoint)
	if len(r.Proxies) == 0 {
		ip, err := netip.ParseAddr(r.SocksHost)
		if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("SOCKS server must be a concrete IPv4 address")
		}
		if r.SocksPort < 1 || r.SocksPort > 65535 {
			return fmt.Errorf("invalid SOCKS port")
		}
		proxyMap["default"] = ProxyEndpoint{ID: "default", Host: r.SocksHost, Port: r.SocksPort}
	} else {
		if len(r.Proxies) > 16 {
			return fmt.Errorf("at most 16 active proxy routes are supported")
		}
		for _, proxy := range r.Proxies {
			if !validProxyID(proxy.ID) {
				return fmt.Errorf("invalid proxy route ID")
			}
			ip, err := netip.ParseAddr(proxy.Host)
			if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
				return fmt.Errorf("proxy %q must use a concrete IPv4 address", proxy.ID)
			}
			if proxy.Port < 1 || proxy.Port > 65535 {
				return fmt.Errorf("invalid SOCKS port for proxy %q", proxy.ID)
			}
			if _, exists := proxyMap[proxy.ID]; exists {
				return fmt.Errorf("duplicate proxy route ID %q", proxy.ID)
			}
			proxyMap[proxy.ID] = proxy
		}
	}
	defaultRoute := r.DefaultRoute
	if defaultRoute == "" {
		if r.Mode == "whitelist" {
			defaultRoute = "direct"
		} else {
			defaultRoute = "proxy:default"
		}
	}
	if !validRouteTarget(defaultRoute, proxyMap) {
		return fmt.Errorf("default route references an unavailable proxy")
	}
	for app, target := range r.AppRoutes {
		if !validApp(app) {
			return fmt.Errorf("invalid app route %q", app)
		}
		if !validRouteTarget(target, proxyMap) {
			return fmt.Errorf("app route references an unavailable proxy")
		}
	}
	if r.CleanDNS {
		dns, err := netip.ParseAddr(r.PrimaryDNS)
		if err != nil || dns.IsUnspecified() || dns.IsMulticast() || dns.IsLoopback() {
			return fmt.Errorf("DNS must be a concrete resolver IP")
		}
	}
	return nil
}

// BuildConfig builds only the supported subset of sing-box 1.14+ configuration.
// Bypass paths include the embedded Xray process and a detected local SOCKS owner.
func BuildConfig(r Request, bypassPaths []string) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	proxies := r.Proxies
	if len(proxies) == 0 {
		proxies = []ProxyEndpoint{{ID: "default", Host: r.SocksHost, Port: r.SocksPort}}
	}
	proxyMap := make(map[string]ProxyEndpoint, len(proxies))
	for _, p := range proxies {
		proxyMap[p.ID] = p
	}
	routeTag := func(target string) string {
		if target == "direct" {
			return "direct"
		}
		return "proxy-" + strings.TrimPrefix(target, "proxy:")
	}
	defaultRoute := r.DefaultRoute
	if defaultRoute == "" {
		if r.Mode == "whitelist" {
			defaultRoute = "direct"
		} else {
			defaultRoute = "proxy:default"
		}
	}
	final := routeTag(defaultRoute)
	rules := []map[string]any{{"process_path": append([]string{r.ClientPath}, bypassPaths...), "action": "route", "outbound": "direct"}}
	if r.CleanDNS {
		dnsRule := map[string]any{"port": 53, "action": "hijack-dns"}
		rules = append(rules[:1], append([]map[string]any{dnsRule}, rules[1:]...)...)
	}
	if r.BypassLAN {
		rules = append(rules, map[string]any{"ip_is_private": true, "action": "route", "outbound": "direct"})
	}
	if r.BlockIPv6 {
		rules = append(rules, map[string]any{"ip_version": 6, "action": "reject"})
	}
	if r.Sniff {
		rules = append(rules, map[string]any{"action": "sniff"})
	}
	if r.BlockQUIC {
		rules = append(rules, map[string]any{"network": "udp", "port": 443, "action": "reject"})
	}
	if len(r.AppRoutes) > 0 {
		type group struct{ names, paths []string }
		groups := make(map[string]*group)
		for app, target := range r.AppRoutes {
			g := groups[target]
			if g == nil {
				g = &group{}
				groups[target] = g
			}
			if filepath.IsAbs(app) {
				g.paths = append(g.paths, app)
			} else {
				g.names = append(g.names, app)
			}
		}
		keys := make([]string, 0, len(groups))
		for target := range groups {
			keys = append(keys, target)
		}
		sort.Strings(keys)
		for _, target := range keys {
			g := groups[target]
			out := routeTag(target)
			if len(g.paths) > 0 {
				rules = append(rules, map[string]any{"process_path": g.paths, "action": "route", "outbound": out})
			}
			if len(g.names) > 0 {
				rules = append(rules, map[string]any{"process_name": g.names, "action": "route", "outbound": out})
			}
		}
	} else if r.Mode != "all" {
		names, paths := []string{}, []string{}
		seen := map[string]bool{}
		target := "direct"
		if r.Mode == "whitelist" {
			target = "proxy:default"
		}
		for _, app := range r.Apps {
			if seen[app] {
				continue
			}
			seen[app] = true
			if filepath.IsAbs(app) {
				paths = append(paths, app)
			} else {
				names = append(names, app)
			}
		}
		if len(paths) > 0 {
			rules = append(rules, map[string]any{"process_path": paths, "action": "route", "outbound": routeTag(target)})
		}
		if len(names) > 0 {
			rules = append(rules, map[string]any{"process_name": names, "action": "route", "outbound": routeTag(target)})
		}
	}
	outbounds := make([]map[string]any, 0, len(proxies)+1)
	for _, proxy := range proxies {
		outbounds = append(outbounds, map[string]any{"type": "socks", "tag": "proxy-" + proxy.ID, "server": proxy.Host, "server_port": proxy.Port, "version": "5"})
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})
	config := map[string]any{
		"log": map[string]any{"level": "info", "timestamp": true},
		"inbounds": []map[string]any{{
			"type": "tun", "tag": "tun-in", "interface_name": InterfaceName,
			"address": []string{"172.31.246.1/30", "fd7a:5c1e:5a1a::1/126"},
			"mtu":     r.MTU, "auto_route": true, "auto_redirect": true, "strict_route": r.StrictRoute,
			"iproute2_table_index": 28620, "iproute2_rule_index": 28600,
			"dns_mode": "disabled", "include_uid": []uint32{r.UID}, "stack": "mixed",
		}},
		"outbounds": outbounds,
		"route":     map[string]any{"rules": rules, "final": final, "auto_detect_interface": true, "find_process": true},
	}
	if r.CleanDNS {
		config["dns"] = map[string]any{"servers": []map[string]any{{"type": "tcp", "tag": "resolver", "server": r.PrimaryDNS, "detour": final}}, "final": "resolver"}
	}

	return json.MarshalIndent(config, "", "  ")
}
