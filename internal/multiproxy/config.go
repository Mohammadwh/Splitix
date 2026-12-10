package multiproxy

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
)

// BuildConfig exposes only loopback listeners. Imported profiles cannot add a
// direct fallback, arbitrary listeners, scripts, or privileged interfaces.
func BuildConfig(raw string, socks, httpPort int, dns, statsAddr, secret string) ([]byte, error) {
	if !validPort(socks) || !validPort(httpPort) || socks == httpPort {
		return nil, errors.New("invalid or duplicate local proxy ports")
	}
	if len(raw) > maxInput {
		return nil, errors.New("profile exceeds 2 MiB")
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return nil, errors.New("invalid native JSON")
	}
	if e := Validate(m); e != nil {
		return nil, e
	}
	t := str(m, "type")
	prepareOVPNAuthRetry(m)
	resolvers := stringList(m["splitix_dns"])
	delete(m, "splitix_dns")
	if len(resolvers) > 0 {
		dns = resolvers[0]
	}
	if dns == "" {
		dns = "1.1.1.1"
	}
	ip, e := netip.ParseAddr(dns)
	if e != nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return nil, errors.New("native engine needs a concrete DNS resolver IP")
	}
	m["tag"] = Tag
	if isEndpoint(t) {
		m["system"] = false
	}
	// Resolve the remote VPN/proxy hostname using the system resolver, not the
	// not-yet-established tunnel. Resolve destination domains inside VPNs.
	m["domain_resolver"] = "bootstrap"
	route := map[string]any{"final": Tag, "default_domain_resolver": "bootstrap"}
	cfg := map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []map[string]any{
			{"type": "socks", "tag": "local-socks", "listen": "127.0.0.1", "listen_port": socks},
			{"type": "http", "tag": "local-http", "listen": "127.0.0.1", "listen_port": httpPort},
		},
		"route": route,
	}
	if t == "openvpn-client" {
		// In-memory control-plane events only; Manager never persists raw logs.
		cfg["log"] = map[string]any{"disabled": false, "level": "info", "timestamp": false}
	}
	dnsServers := []map[string]any{{"type": "local", "tag": "bootstrap"}}
	dnsCfg := map[string]any{"final": "bootstrap"}
	if isEndpoint(t) {
		cfg["endpoints"] = []map[string]any{m}
		dnsServers = append(dnsServers, map[string]any{"type": "tcp", "tag": "vpn-dns", "server": dns, "detour": Tag})
		dnsCfg["final"] = "vpn-dns"
		route["rules"] = []map[string]any{{"inbound": []string{"local-socks", "local-http"}, "action": "resolve", "server": "vpn-dns"}}
	} else {
		cfg["outbounds"] = []map[string]any{m}
	}
	dnsCfg["servers"] = dnsServers
	cfg["dns"] = dnsCfg
	if statsAddr != "" && secret != "" {
		cfg["experimental"] = map[string]any{"clash_api": map[string]any{"external_controller": statsAddr, "secret": secret, "access_control_allow_origin": []string{"http://127.0.0.1"}}}
	}
	return json.Marshal(cfg)
}
func loopback(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }
