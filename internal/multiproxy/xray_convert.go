package multiproxy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"changeme/internal/storage"
)

func xmap(v any) map[string]any              { m, _ := v.(map[string]any); return m }
func xstr(m map[string]any, k string) string { s, _ := m[k].(string); return s }
func xint(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	}
	return 0
}

func xrayTLS(stream map[string]any, security, host string) (map[string]any, error) {
	switch security {
	case "", "none":
		return nil, nil
	case "tls":
		src := xmap(stream["tlsSettings"])
		if src == nil {
			src = map[string]any{}
		}
		if src["allowInsecure"] == true || src["allowInsecureCiphers"] == true {
			return nil, errors.New("insecure Xray TLS options cannot be used in Multi-Proxy")
		}
		tls := map[string]any{"enabled": true}
		name := xstr(src, "serverName")
		if name == "" {
			name = host
		}
		if name != "" {
			tls["server_name"] = name
		}
		if alpn, ok := src["alpn"].([]any); ok && len(alpn) > 0 {
			tls["alpn"] = alpn
		}
		if fp := xstr(src, "fingerprint"); fp != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		return tls, nil
	case "reality":
		src := xmap(stream["realitySettings"])
		if src == nil {
			return nil, errors.New("Xray REALITY settings are missing")
		}
		pub := xstr(src, "publicKey")
		short := xstr(src, "shortId")
		// Recent Xray REALITY configs use "password" for the encoded
		// server public key; older configs and share links use "publicKey".
		if pub == "" {
			pub = xstr(src, "password")
		}
		if pub == "" {
			return nil, errors.New("REALITY public key is missing")
		}
		keyBytes, err := decodeB64(pub)
		if err != nil || len(keyBytes) != 32 {
			return nil, errors.New("REALITY public key must be a valid 32-byte base64 key")
		}
		pub = base64.RawURLEncoding.EncodeToString(keyBytes)
		if short == "" {
			return nil, errors.New("REALITY short ID is missing")
		}
		name := xstr(src, "serverName")
		if name == "" {
			name = host
		}
		fp := xstr(src, "fingerprint")
		if fp == "" {
			fp = "chrome"
		}
		return map[string]any{
			"enabled":     true,
			"server_name": name,
			"utls":        map[string]any{"enabled": true, "fingerprint": fp},
			"reality":     map[string]any{"enabled": true, "public_key": pub, "short_id": short},
		}, nil
	default:
		return nil, fmt.Errorf("Xray transport security %q is not supported by Multi-Proxy", security)
	}
}

func xrayTransport(stream map[string]any, network string) (map[string]any, error) {
	switch network {
	case "", "tcp", "raw":
		tcp := xmap(stream["tcpSettings"])
		if tcp == nil {
			return nil, nil
		}
		header := xmap(tcp["header"])
		if len(header) == 0 || xstr(header, "type") == "" || xstr(header, "type") == "none" {
			return nil, nil
		}
		return nil, errors.New("Xray TCP header obfuscation is not supported by Multi-Proxy")
	case "ws":
		src := xmap(stream["wsSettings"])
		path := xstr(src, "path")
		if path == "" {
			path = "/"
		}
		transport := map[string]any{"type": "ws", "path": path}
		if headers := xmap(src["headers"]); len(headers) > 0 {
			clean := map[string]any{}
			for k, v := range headers {
				s, ok := v.(string)
				if !ok || strings.ContainsAny(k+s, "\x00\r\n") {
					return nil, errors.New("invalid Xray WebSocket header")
				}
				clean[k] = s
			}
			if len(clean) > 0 {
				transport["headers"] = clean
			}
		}
		return transport, nil
	case "grpc":
		src := xmap(stream["grpcSettings"])
		if src["multiMode"] == true {
			return nil, errors.New("Xray gRPC multi-mode is not supported by Multi-Proxy")
		}
		name := xstr(src, "serviceName")
		if name == "" {
			return nil, errors.New("Xray gRPC service name is missing")
		}
		transport := map[string]any{"type": "grpc", "service_name": name}
		if authority := xstr(src, "authority"); authority != "" {
			return nil, errors.New("Xray gRPC authority is not supported by sing-box transport")
		}
		return transport, nil
	case "httpupgrade":
		src := xmap(stream["httpupgradeSettings"])
		path := xstr(src, "path")
		if path == "" {
			path = "/"
		}
		transport := map[string]any{"type": "httpupgrade", "path": path}
		if host := xstr(src, "host"); host != "" {
			transport["host"] = host
		}
		return transport, nil
	default:
		return nil, fmt.Errorf("Xray transport %q is not supported by Multi-Proxy", network)
	}
}

// ConvertXrayProfile converts the supported Xray outbound subset into a native
// sing-box outbound so each additional profile can run in its own isolated process.
// Unsupported transports/security options fail explicitly instead of being dropped.
func ConvertXrayProfile(profile storage.Profile) (string, error) {
	if IsNative(profile) {
		return profile.OutboundJSON, nil
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(profile.OutboundJSON), &root); err != nil {
		return "", errors.New("invalid Xray outbound JSON")
	}
	protocol := xstr(root, "protocol")
	if protocol != "vless" && protocol != "vmess" && protocol != "trojan" && protocol != "shadowsocks" {
		return "", fmt.Errorf("Multi-Proxy conversion does not support Xray protocol %q", protocol)
	}
	if err := fields(root, "protocol tag settings streamSettings"); err != nil {
		return "", fmt.Errorf("unsupported Xray outbound option: %w", err)
	}
	if root["streamSettings"] != nil && xmap(root["streamSettings"]) == nil {
		return "", errors.New("invalid Xray streamSettings")
	}
	stream := xmap(root["streamSettings"])
	if stream == nil {
		stream = map[string]any{}
	}
	if err := fields(stream, "network security tlsSettings realitySettings wsSettings grpcSettings tcpSettings httpupgradeSettings"); err != nil {
		return "", fmt.Errorf("unsupported Xray transport option: %w", err)
	}
	network := xstr(stream, "network")
	security := xstr(stream, "security")
	out := map[string]any{"type": protocol, "tag": "proxy"}
	settings := xmap(root["settings"])
	if settings == nil {
		return "", errors.New("Xray outbound settings are missing")
	}

	switch protocol {
	case "vless", "vmess":
		var server, user map[string]any
		flattenedSettings := false
		if rawVNext, exists := settings["vnext"]; exists {
			vnext, ok := rawVNext.([]any)
			if !ok || len(vnext) != 1 {
				return "", errors.New("Multi-Proxy supports one Xray server per outbound")
			}
			server = xmap(vnext[0])
			users, ok := server["users"].([]any)
			if !ok || len(users) != 1 {
				return "", errors.New("Multi-Proxy supports one Xray user per outbound")
			}
			user = xmap(users[0])
			if err := fields(server, "address port users"); err != nil {
				return "", err
			}
		} else {
			// libxray's share-link converter emits a flattened VLESS/VMess
			// settings object instead of Xray's traditional vnext/users shape.
			if err := fields(settings, "address port id encryption flow security alterId"); err != nil {
				return "", fmt.Errorf("unsupported flattened Xray settings: %w", err)
			}
			server, user = settings, settings
			flattenedSettings = true
		}
		if !flattenedSettings {
			if err := fields(user, "id encryption flow security alterId"); err != nil {
				return "", err
			}
		}
		host := xstr(server, "address")
		port := xint(server["port"])
		if !validHost(host) || !validPort(port) {
			return "", errors.New("invalid Xray server endpoint")
		}
		out["server"], out["server_port"] = host, port
		if protocol == "vless" {
			id := xstr(user, "id")
			if id == "" {
				return "", errors.New("VLESS UUID is missing")
			}
			if enc := xstr(user, "encryption"); enc != "" && enc != "none" {
				return "", errors.New("unsupported VLESS encryption")
			}
			out["uuid"] = id
			if flow := xstr(user, "flow"); flow != "" {
				out["flow"] = flow
			}
		} else {
			id := xstr(user, "id")
			if id == "" {
				return "", errors.New("VMess UUID is missing")
			}
			out["uuid"] = id
			security := xstr(user, "security")
			if security == "" {
				security = "auto"
			}
			switch security {
			case "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305":
			default:
				return "", fmt.Errorf("unsupported VMess cipher %q", security)
			}
			out["security"] = security
			if aid := xint(user["alterId"]); aid != 0 {
				return "", errors.New("VMess alterId must be zero for Multi-Proxy")
			}
			out["alter_id"] = 0
		}
	case "trojan":
		servers, ok := settings["servers"].([]any)
		if !ok || len(servers) != 1 {
			return "", errors.New("Multi-Proxy supports one Xray server per outbound")
		}
		server := xmap(servers[0])
		if err := fields(server, "address port password method level email"); err != nil {
			return "", err
		}
		host, port, password := xstr(server, "address"), xint(server["port"]), xstr(server, "password")
		if !validHost(host) || !validPort(port) || password == "" {
			return "", errors.New("invalid Xray Trojan server credentials")
		}
		out["server"], out["server_port"], out["password"] = host, port, password
	case "shadowsocks":
		servers, ok := settings["servers"].([]any)
		if !ok || len(servers) != 1 {
			return "", errors.New("Multi-Proxy supports one Xray server per outbound")
		}
		server := xmap(servers[0])
		if err := fields(server, "address port method password level email uot"); err != nil {
			return "", err
		}
		host, port := xstr(server, "address"), xint(server["port"])
		if !validHost(host) || !validPort(port) {
			return "", errors.New("invalid Xray Shadowsocks endpoint")
		}
		method, password := xstr(server, "method"), xstr(server, "password")
		if method == "" || password == "" {
			return "", errors.New("Shadowsocks method and password are required")
		}
		out["server"], out["server_port"], out["method"], out["password"] = host, port, method, password
	}

	host := xstr(out, "server")
	if src := xmap(stream["tlsSettings"]); src != nil {
		if err := fields(src, "serverName alpn fingerprint allowInsecure allowInsecureCiphers"); err != nil {
			return "", err
		}
	}
	if src := xmap(stream["realitySettings"]); src != nil {
		if err := fields(src, "serverName fingerprint publicKey password shortId spiderX"); err != nil {
			return "", err
		}
	}
	if src := xmap(stream["wsSettings"]); src != nil {
		if err := fields(src, "path headers maxEarlyData earlyDataHeaderName"); err != nil {
			return "", err
		}
	}
	if src := xmap(stream["grpcSettings"]); src != nil {
		if err := fields(src, "serviceName authority multiMode"); err != nil {
			return "", err
		}
	}
	if src := xmap(stream["httpupgradeSettings"]); src != nil {
		if err := fields(src, "path host"); err != nil {
			return "", err
		}
	}
	if src := xmap(stream["tcpSettings"]); src != nil {
		if len(src) > 0 {
			return "", errors.New("Xray TCP header settings are not supported by Multi-Proxy")
		}
	}
	if security != "" && security != "none" {
		tls, err := xrayTLS(stream, security, host)
		if err != nil {
			return "", err
		}
		out["tls"] = tls
	}
	transport, err := xrayTransport(stream, network)
	if err != nil {
		return "", err
	}
	if transport != nil {
		out["transport"] = transport
	}

	// The importer intentionally refuses arbitrary Xray root-level settings.
	for _, key := range []string{"mux", "proxySettings", "sendThrough", "domainStrategy"} {
		if root[key] != nil {
			return "", fmt.Errorf("Xray option %q is not supported by Multi-Proxy", key)
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", errors.New("could not convert Xray profile")
	}
	if err := Validate(out); err != nil {
		return "", fmt.Errorf("converted profile is not supported: %w", err)
	}
	return string(b), nil
}
