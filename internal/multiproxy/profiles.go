package multiproxy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"changeme/internal/storage"
)

const maxInput = 2 << 20
const Tag = "splitix-remote"

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }
func obj(v any) map[string]any              { m, _ := v.(map[string]any); return m }
func num(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case float64:
		if n == float64(int(n)) {
			return int(n)
		}
	}
	return 0
}
func validPort(n int) bool { return n > 0 && n <= 65535 }
func validHost(s string) bool {
	return s != "" && len(s) <= 253 && !strings.ContainsAny(s, " \t\r\n/\\@?#\x00")
}
func decodeB64(s string) ([]byte, error) {
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := e.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64")
}
func fields(m map[string]any, allowed string) error {
	for k := range m {
		if k == "" || strings.ContainsAny(k, " \t\r\n") || !strings.Contains(" "+allowed+" ", " "+k+" ") {
			return fmt.Errorf("unsupported field %q", k)
		}
	}
	return nil
}
func stringList(v any) []string {
	switch x := v.(type) {
	case string:
		if x != "" {
			return []string{x}
		}
	case []string:
		return x
	case []any:
		out := []string{}
		for _, a := range x {
			s, ok := a.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	}
	return nil
}
func validDNS(v any) bool {
	for _, s := range stringList(v) {
		a, e := netip.ParseAddr(s)
		if e != nil || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
			return false
		}
	}
	return len(stringList(v)) > 0
}
func isEndpoint(t string) bool {
	return t == "wireguard" || t == "openvpn-client" || t == "openconnect"
}
func supported(t string) bool {
	return isEndpoint(t) || t == "hysteria2" || t == "tuic" || t == "shadowsocks" || t == "vless" || t == "vmess" || t == "trojan"
}

// Native profiles are stored as a single typed sing-box object, never as a whole
// configuration. Existing Xray profiles have a "protocol" field, not "type".
func IsNative(p storage.Profile) bool {
	var m map[string]any
	return json.Unmarshal([]byte(p.OutboundJSON), &m) == nil && supported(str(m, "type"))
}

func validateTLS(v any, t string) error {
	m := obj(v)
	if m == nil {
		return errors.New("TLS object is required")
	}
	var allowed string
	switch t {
	case "openvpn-client":
		allowed = "server_name server_name_type certificate client_certificate client_key peer_fingerprint remote_certificate_tls remote_certificate_ku remote_certificate_eku version_min version_max certificate_profile cipher groups control_wrap ns_certificate_type"
	case "openconnect":
		allowed = "server_name peer_fingerprint certificate_authority client_certificate client_key client_key_password system_trust_disabled"
	default:
		allowed = "enabled server_name alpn certificate certificate_public_key_sha256 min_version max_version insecure utls reality"
	}
	if err := fields(m, allowed); err != nil {
		return err
	}
	if t == "openvpn-client" {
		if len(stringList(m["certificate"])) == 0 && len(stringList(m["peer_fingerprint"])) == 0 {
			return errors.New("OpenVPN requires an inline trusted CA or peer fingerprint")
		}
		if str(m, "remote_certificate_tls") != "" && str(m, "remote_certificate_tls") != "server" {
			return errors.New("server certificate validation is required")
		}
		if str(m, "certificate_profile") == "insecure" {
			return errors.New("insecure certificate profile is not supported")
		}
		if w, ok := m["control_wrap"]; ok {
			if obj(w) == nil {
				return errors.New("invalid control_wrap")
			}
			if err := fields(obj(w), "type key direction"); err != nil {
				return err
			}
		}
	} else if t != "openconnect" {
		if m["enabled"] != true {
			return errors.New("TLS must be enabled")
		}
		if m["insecure"] == true {
			return errors.New("insecure TLS is not supported")
		}
		if u, ok := m["utls"]; ok {
			um := obj(u)
			if um == nil {
				return errors.New("invalid uTLS settings")
			}
			if err := fields(um, "enabled fingerprint"); err != nil {
				return err
			}
			if um["enabled"] != true || str(um, "fingerprint") == "" {
				return errors.New("uTLS requires an enabled fingerprint")
			}
		}
		if r, ok := m["reality"]; ok {
			rm := obj(r)
			if rm == nil {
				return errors.New("invalid REALITY settings")
			}
			if err := fields(rm, "enabled public_key short_id"); err != nil {
				return err
			}
			if rm["enabled"] != true || str(rm, "public_key") == "" || str(rm, "short_id") == "" {
				return errors.New("REALITY requires a public key and short ID")
			}
		}
	}
	return nil
}

func validateNativeTransport(v any) error {
	if v == nil {
		return nil
	}
	m := obj(v)
	if m == nil {
		return errors.New("invalid transport")
	}
	if err := fields(m, "type path headers service_name host max_early_data early_data_header_name"); err != nil {
		return err
	}
	switch str(m, "type") {
	case "ws":
		if h, ok := m["headers"]; ok {
			hm := obj(h)
			if hm == nil {
				return errors.New("invalid WebSocket headers")
			}
			if err := fields(hm, "Host"); err != nil {
				return err
			}
			if v, ok := hm["Host"].(string); !ok || strings.ContainsAny(v, "\x00\r\n") {
				return errors.New("invalid WebSocket Host header")
			}
		}
	case "grpc":
		if str(m, "service_name") == "" {
			return errors.New("gRPC service_name is required")
		}
	case "httpupgrade":
	default:
		return errors.New("unsupported transport type")
	}
	return nil
}

// Validate accepts a deliberately bounded subset of the native engine schema.
// No executable wrappers, file references, arbitrary routes/listeners, or system
// interfaces can be injected by a profile. sing-box also validates all values.
func Validate(m map[string]any) error {
	t := str(m, "type")
	if !supported(t) {
		return errors.New("unsupported native protocol")
	}
	common := "type tag splitix_dns"
	var allowed string
	switch t {
	case "wireguard":
		allowed = "system address private_key peers mtu"
	case "openvpn-client":
		allowed = "system mode server server_port servers remote_random network address peer_address peer_address_ipv6 topology username password tls cipher data_ciphers data_ciphers_fallback auth key_direction mtu ping_interval ping_restart renegotiate_interval renegotiate_disabled explicit_exit_notify mss_fix mss_fix_disabled auth_retry ping_restart_disabled renegotiate_bytes renegotiate_packets tls_timeout handshake_window mss_fix_mode fragment replay_window replay_window_time compression compression_lzo allow_compression route_no_pull pull_filters routes route_gateway route_metric redirect_gateway redirect_gateway_flags redirect_private block_ipv6"
	case "openconnect":
		allowed = "system server flavor username password auth_group cookie tls no_udp mtu"
	case "hysteria2":
		allowed = "server server_port server_ports hop_interval hop_interval_max password up_mbps down_mbps obfs tls"
	case "tuic":
		allowed = "server server_port uuid password congestion_control udp_relay_mode heartbeat tls"
	case "shadowsocks":
		allowed = "server server_port method password"
	case "vless":
		allowed = "server server_port uuid flow tls transport packet_encoding"
	case "vmess":
		allowed = "server server_port uuid security alter_id tls transport packet_encoding"
	case "trojan":
		allowed = "server server_port password tls transport"
	}
	if err := fields(m, common+" "+allowed); err != nil {
		return err
	}
	if _, ok := m["system"]; ok && m["system"] != false {
		return errors.New("only userspace VPN endpoints are supported")
	}
	if d, ok := m["splitix_dns"]; ok && !validDNS(d) {
		return errors.New("DNS must contain concrete resolver IP addresses")
	}
	if isEndpoint(t) && t == "wireguard" {
		if len(stringList(m["address"])) == 0 || str(m, "private_key") == "" {
			return errors.New("WireGuard needs addresses and a private key")
		}
		peers, ok := m["peers"].([]any)
		if !ok || len(peers) == 0 || len(peers) > 32 {
			return errors.New("WireGuard needs 1–32 peers")
		}
		for _, v := range peers {
			p := obj(v)
			if p == nil {
				return errors.New("invalid WireGuard peer")
			}
			if err := fields(p, "address port public_key pre_shared_key allowed_ips persistent_keepalive_interval reserved"); err != nil {
				return err
			}
			if !validHost(str(p, "address")) || !validPort(num(p["port"])) || str(p, "public_key") == "" || len(stringList(p["allowed_ips"])) == 0 {
				return errors.New("WireGuard peer requires endpoint, public key and allowed IPs")
			}
		}
	} else if t == "openconnect" {
		server := str(m, "server")
		if !strings.Contains(server, "://") {
			server = "https://" + server
		}
		u, e := url.Parse(server)
		if e != nil || u.Scheme != "https" || !validHost(u.Hostname()) || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("OpenConnect needs an HTTPS VPN server URL")
		}
		if str(m, "username") == "" && str(m, "cookie") == "" && len(stringList(obj(m["tls"])["client_certificate"])) == 0 {
			return errors.New("OpenConnect requires username/password or a session cookie")
		}
	} else if t == "openvpn-client" && m["servers"] != nil {
		peers, ok := m["servers"].([]any)
		if !ok || len(peers) == 0 || len(peers) > 32 {
			return errors.New("invalid OpenVPN remotes")
		}
		if m["server"] != nil || m["server_port"] != nil {
			return errors.New("choose server or servers")
		}
		for _, v := range peers {
			p := obj(v)
			if p == nil {
				return errors.New("invalid OpenVPN remote")
			}
			if e := fields(p, "server server_port network"); e != nil {
				return e
			}
			if !validHost(str(p, "server")) || !validPort(num(p["server_port"])) {
				return errors.New("invalid OpenVPN remote host/port")
			}
		}
	} else {
		if !validHost(str(m, "server")) || (!validPort(num(m["server_port"])) && !(t == "hysteria2" && len(stringList(m["server_ports"])) > 0)) {
			return errors.New("invalid server host/port")
		}
	}
	switch t {
	case "openvpn-client":
		if s := str(m, "mode"); s != "" && s != "tls" {
			return errors.New("only TLS OpenVPN profiles are supported")
		}
		if err := validateTLS(m["tls"], t); err != nil {
			return err
		}
		if err := validateOVPNCompat(m); err != nil {
			return err
		}
	case "openconnect":
		if m["tls"] != nil {
			if err := validateTLS(m["tls"], t); err != nil {
				return err
			}
		}
	case "hysteria2", "tuic":
		if err := validateTLS(m["tls"], t); err != nil {
			return err
		}
		if str(m, "password") == "" {
			return errors.New("authentication password is required")
		}
		if t == "tuic" && str(m, "uuid") == "" {
			return errors.New("TUIC UUID is required")
		}
		if m["obfs"] != nil {
			if obj(m["obfs"]) == nil {
				return errors.New("invalid obfuscation")
			}
			if err := fields(obj(m["obfs"]), "type password"); err != nil {
				return err
			}
		}
	case "shadowsocks":
		if str(m, "password") == "" || str(m, "method") == "" {
			return errors.New("Shadowsocks method and password are required")
		}
	case "vless":
		if str(m, "uuid") == "" {
			return errors.New("VLESS UUID is required")
		}
		if str(m, "flow") != "" && str(m, "flow") != "xtls-rprx-vision" {
			return errors.New("unsupported VLESS flow")
		}
		if err := validateNativeTransport(m["transport"]); err != nil {
			return err
		}
		if m["tls"] != nil {
			if err := validateTLS(m["tls"], t); err != nil {
				return err
			}
		}
	case "vmess":
		if str(m, "uuid") == "" {
			return errors.New("VMess UUID is required")
		}
		security := str(m, "security")
		if security != "" && security != "auto" && security != "none" && security != "zero" && security != "aes-128-gcm" && security != "chacha20-poly1305" {
			return errors.New("unsupported VMess cipher")
		}
		if num(m["alter_id"]) != 0 {
			return errors.New("VMess alter_id must be zero")
		}
		if err := validateNativeTransport(m["transport"]); err != nil {
			return err
		}
		if m["tls"] != nil {
			if err := validateTLS(m["tls"], t); err != nil {
				return err
			}
		}
	case "trojan":
		if str(m, "password") == "" {
			return errors.New("Trojan password is required")
		}
		if err := validateNativeTransport(m["transport"]); err != nil {
			return err
		}
		if m["tls"] != nil {
			if err := validateTLS(m["tls"], t); err != nil {
				return err
			}
		}
	}
	return nil
}

func profileFrom(m map[string]any, raw, name string) (storage.Profile, error) {
	// Reparse once to normalize slice types and numeric representations.
	b, e := json.Marshal(m)
	if e != nil {
		return storage.Profile{}, errors.New("invalid native profile")
	}
	if e = json.Unmarshal(b, &m); e != nil {
		return storage.Profile{}, errors.New("invalid native profile")
	}
	if e = Validate(m); e != nil {
		return storage.Profile{}, e
	}
	t := str(m, "type")
	host := str(m, "server")
	port := num(m["server_port"])
	switch t {
	case "wireguard":
		p := obj(m["peers"].([]any)[0])
		host = str(p, "address")
		port = num(p["port"])
	case "openvpn-client":
		if m["servers"] != nil {
			p := obj(m["servers"].([]any)[0])
			host = str(p, "server")
			port = num(p["server_port"])
		}
		t = "openvpn"
	case "openconnect":
		s := host
		if !strings.Contains(s, "://") {
			s = "https://" + s
		}
		u, _ := url.Parse(s)
		host = u.Hostname()
		port, _ = strconv.Atoi(u.Port())
		if port == 0 {
			port = 443
		}
	}
	if name == "" {
		name = str(m, "tag")
	}
	if name == "" {
		name = t + " - " + host
	}
	now := time.Now()
	return storage.Profile{ID: fmt.Sprintf("native-%d", now.UnixNano()), Name: name, Protocol: t, Server: host, Port: port, RawLink: raw, OutboundJSON: string(b), CreatedAt: now, Ping: -1}, nil
}

func Normalize(p storage.Profile) (storage.Profile, error) {
	var m map[string]any
	if json.Unmarshal([]byte(p.OutboundJSON), &m) != nil {
		return p, errors.New("invalid native JSON")
	}
	q, e := profileFrom(m, p.RawLink, p.Name)
	if e != nil {
		return p, e
	}
	q.ID = p.ID
	q.CreatedAt = p.CreatedAt
	q.SubscriptionID = p.SubscriptionID
	q.Ping = -1
	return q, nil
}

// parseSS supports SIP002 userinfo and legacy base64(method:password@host:port).
// Plugins are not silently discarded and are not executed from imported links.
func parseSS(line string) (storage.Profile, error) {
	body := line[len("ss://"):]
	body, remark, _ := strings.Cut(body, "#")
	name, _ := url.PathUnescape(remark)
	body, query, _ := strings.Cut(body, "?")
	if query != "" {
		return storage.Profile{}, errors.New("Shadowsocks plugin/query options are not supported")
	}
	body = strings.TrimSuffix(body, "/")
	if !strings.Contains(body, "@") {
		b, e := decodeB64(body)
		if e != nil {
			return storage.Profile{}, errors.New("invalid Shadowsocks link")
		}
		body = string(b)
	}
	i := strings.LastIndex(body, "@")
	if i < 1 {
		return storage.Profile{}, errors.New("invalid Shadowsocks userinfo")
	}
	auth, e := url.PathUnescape(body[:i])
	if e != nil {
		return storage.Profile{}, errors.New("invalid Shadowsocks credentials")
	}
	if !strings.Contains(auth, ":") {
		b, e := decodeB64(auth)
		if e != nil {
			return storage.Profile{}, errors.New("invalid Shadowsocks userinfo")
		}
		auth = string(b)
	}
	method, pass, ok := strings.Cut(auth, ":")
	if !ok {
		return storage.Profile{}, errors.New("missing Shadowsocks password")
	}
	host, port, e := net.SplitHostPort(body[i+1:])
	if e != nil {
		return storage.Profile{}, errors.New("invalid Shadowsocks endpoint")
	}
	n, e := strconv.Atoi(port)
	if e != nil {
		return storage.Profile{}, errors.New("invalid Shadowsocks port")
	}
	return profileFrom(map[string]any{"type": "shadowsocks", "server": host, "server_port": n, "method": method, "password": pass}, line, name)
}

func ParseLink(line string) (storage.Profile, bool, error) {
	scheme, _, _ := strings.Cut(strings.ToLower(line), "://")
	if scheme == "ss" {
		p, e := parseSS(line)
		return p, true, e
	}
	if scheme != "hy2" && scheme != "hysteria2" && scheme != "tuic" {
		return storage.Profile{}, false, nil
	}
	u, e := url.Parse(line)
	if e != nil || u.User == nil {
		return storage.Profile{}, true, errors.New("invalid native share link")
	}
	port, e := strconv.Atoi(u.Port())
	if u.Port() == "" {
		port = 443
		e = nil
	}
	if e != nil || !validPort(port) {
		return storage.Profile{}, true, errors.New("invalid proxy port")
	}
	q := u.Query()
	for k := range q {
		if !strings.Contains(" sni alpn insecure allowInsecure obfs obfs-password congestion_control udp_relay_mode heartbeat ", " "+k+" ") {
			return storage.Profile{}, true, fmt.Errorf("unsupported share-link parameter %q", k)
		}
	}
	if q.Get("insecure") == "1" || q.Get("insecure") == "true" || q.Get("allowInsecure") == "1" || q.Get("allowInsecure") == "true" {
		return storage.Profile{}, true, errors.New("insecure TLS links are not supported; use a trusted CA")
	}
	tls := map[string]any{"enabled": true}
	if s := q.Get("sni"); s != "" {
		tls["server_name"] = s
	}
	if s := q.Get("alpn"); s != "" {
		tls["alpn"] = strings.Split(s, ",")
	}
	if scheme == "hy2" {
		scheme = "hysteria2"
	}
	m := map[string]any{"type": scheme, "server": u.Hostname(), "server_port": port, "tls": tls}
	pass, hasPass := u.User.Password()
	if scheme == "tuic" {
		if !hasPass {
			return storage.Profile{}, true, errors.New("TUIC link requires UUID and password")
		}
		m["uuid"] = u.User.Username()
		m["password"] = pass
		for _, k := range []string{"congestion_control", "udp_relay_mode", "heartbeat"} {
			if s := q.Get(k); s != "" {
				m[k] = s
			}
		}
	} else {
		if hasPass {
			m["password"] = u.User.Username() + ":" + pass
		} else {
			m["password"] = u.User.Username()
		}
		if s := q.Get("obfs"); s != "" {
			m["obfs"] = map[string]any{"type": s, "password": q.Get("obfs-password")}
		}
	}
	p, e := profileFrom(m, line, u.Fragment)
	return p, true, e
}

// ParseDocument handles a single native JSON profile or a self-contained VPN
// document. Returns handled=false for legacy Xray input.
func ParseDocument(raw string) ([]storage.Profile, bool, error) {
	s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\ufeff"))
	s, keyPassphrase, keyImportErr := prepareOVPNKeyImport(s)
	if keyImportErr != nil {
		return nil, true, keyImportErr
	}
	if len(s) > maxInput {
		return nil, true, errors.New("configuration exceeds 2 MiB")
	}
	var m map[string]any
	if strings.HasPrefix(s, "{") && json.Unmarshal([]byte(s), &m) == nil {
		if str(m, "splitix_format") == "openvpn" {
			o, e := parseOVPN(str(m, "content"), str(m, "username"), str(m, "password"), keyPassphrase)
			if e != nil {
				return nil, true, e
			}
			p, e := profileFrom(o, "", str(m, "name"))
			return []storage.Profile{p}, true, e
		}
		if supported(str(m, "type")) {
			p, e := profileFrom(m, "", "")
			return []storage.Profile{p}, true, e
		}
		if str(m, "type") != "" {
			return nil, true, errors.New("unsupported native profile type")
		}
		// Allow collections of individual supported endpoints/outbounds, not their routes.
		var ps []storage.Profile
		hasNative := false
		for _, k := range []string{"endpoints", "outbounds"} {
			if list, ok := m[k].([]any); ok {
				for _, v := range list {
					v := obj(v)
					if supported(str(v, "type")) {
						hasNative = true
						p, e := profileFrom(v, "", "")
						if e != nil {
							return nil, true, e
						}
						ps = append(ps, p)
					}
				}
			}
		}
		if hasNative {
			return ps, true, nil
		}
	}
	if strings.HasPrefix(s, "[") && strings.Contains(strings.ToLower(s), "[interface]") {
		m, e := parseWG(s)
		if e != nil {
			return nil, true, e
		}
		p, e := profileFrom(m, "", "")
		return []storage.Profile{p}, true, e
	}
	// OVPN profiles can start with comments or the client directive.
	if looksLikeOVPN(s) {
		m, e := parseOVPN(s, "", "", keyPassphrase)
		if e != nil {
			return nil, true, e
		}
		p, e := profileFrom(m, "", "")
		return []storage.Profile{p}, true, e
	}
	return nil, false, nil
}

func splitCSV(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
func parseWG(s string) (map[string]any, error) {
	m := map[string]any{"type": "wireguard", "system": false}
	var peers []any
	var peer map[string]any
	section := ""
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		if strings.EqualFold(line, "[Interface]") {
			if section != "" {
				return nil, errors.New("duplicate WireGuard interface")
			}
			section = "interface"
			continue
		}
		if strings.EqualFold(line, "[Peer]") {
			if section == "" {
				return nil, errors.New("missing WireGuard interface")
			}
			section = "peer"
			peer = map[string]any{}
			peers = append(peers, peer)
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return nil, errors.New("invalid WireGuard configuration")
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if section == "interface" {
			switch k {
			case "privatekey":
				m["private_key"] = v
			case "address":
				m["address"] = append(stringList(m["address"]), splitCSV(v)...)
			case "dns":
				m["splitix_dns"] = append(stringList(m["splitix_dns"]), splitCSV(v)...)
			case "mtu":
				n, e := strconv.Atoi(v)
				if e != nil || n < 576 || n > 9000 {
					return nil, errors.New("invalid WireGuard MTU")
				}
				m["mtu"] = n
			default:
				return nil, fmt.Errorf("unsupported WireGuard interface directive %q", k)
			}
		} else {
			switch k {
			case "publickey":
				peer["public_key"] = v
			case "presharedkey":
				peer["pre_shared_key"] = v
			case "allowedips":
				peer["allowed_ips"] = append(stringList(peer["allowed_ips"]), splitCSV(v)...)
			case "endpoint":
				h, p, e := net.SplitHostPort(v)
				if e != nil {
					return nil, errors.New("invalid WireGuard endpoint")
				}
				n, e := strconv.Atoi(p)
				if e != nil {
					return nil, errors.New("invalid WireGuard port")
				}
				peer["address"] = h
				peer["port"] = n
			case "persistentkeepalive":
				if v == "off" {
					v = "0"
				}
				n, e := strconv.Atoi(v)
				if e != nil || n < 0 || n > 65535 {
					return nil, errors.New("invalid keepalive")
				}
				peer["persistent_keepalive_interval"] = n
			default:
				return nil, fmt.Errorf("unsupported WireGuard peer directive %q", k)
			}
		}
	}
	m["peers"] = peers
	return m, nil
}

func ovpnNetwork(s string) string {
	switch s {
	case "udp", "udp4", "udp6":
		return "udp"
	case "tcp", "tcp-client", "tcp4", "tcp4-client", "tcp6", "tcp6-client":
		return "tcp"
	}
	return ""
}

// ParseMixed preserves the existing Xray import path and handles mixed subscriptions.
func ParseMixed(raw string, legacy func(string) ([]storage.Profile, error)) ([]storage.Profile, error) {
	if ps, handled, e := ParseDocument(raw); handled {
		return ps, e
	}
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") && !strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "[") {
		if b, e := decodeB64(s); e == nil {
			s = strings.TrimSpace(string(b))
		}
	}
	if ps, handled, e := ParseDocument(s); handled {
		return ps, e
	}
	var result []storage.Profile
	var rest []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		p, ok, e := ParseLink(l)
		if e != nil {
			return nil, e
		}
		if ok {
			result = append(result, p)
		} else {
			rest = append(rest, l)
		}
	}
	if len(rest) > 0 {
		ps, e := legacy(strings.Join(rest, "\n"))
		if e != nil {
			return nil, e
		}
		result = append(result, ps...)
	}
	if len(result) == 0 {
		return nil, errors.New("no supported profiles found")
	}
	return result, nil
}
