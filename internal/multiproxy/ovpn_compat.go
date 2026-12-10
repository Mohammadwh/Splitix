package multiproxy

import (
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// The imported file is data only. Do not execute its scripts, read paths from
// it, create system interfaces, or relax an explicitly requested TLS policy.
// Splitix owns system routing; only supported userspace endpoint settings are
// forwarded to sing-box.
func ovpnTokens(line string) ([]string, error) {
	var out []string
	var b strings.Builder
	var quote rune
	escaped, started := false, false
	flush := func() {
		if started {
			out = append(out, b.String())
			b.Reset()
			started = false
		}
	}
	for _, r := range line {
		if escaped {
			if r != '\\' && r != '"' && r != '\'' && !unicode.IsSpace(r) {
				return nil, errors.New("invalid escaped character")
			}
			b.WriteRune(r)
			started = true
			escaped = false
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
				continue
			}
			if r == '\\' && quote == '"' {
				escaped = true
				continue
			}
			b.WriteRune(r)
			continue
		}
		if r == '#' || r == ';' {
			if !started {
				break
			}
		}
		if unicode.IsSpace(r) {
			flush()
			continue
		}
		if r == '\\' {
			escaped = true
			started = true
			continue
		}
		if r == '"' || r == '\'' {
			quote = r
			started = true
			continue
		}
		b.WriteRune(r)
		started = true
	}
	if escaped || quote != 0 {
		return nil, errors.New("unfinished quote or escape")
	}
	flush()
	return out, nil
}
func ovpnName(s string) string { return strings.ToLower(strings.TrimPrefix(s, "--")) }
func looksLikeOVPN(s string) bool {
	for _, l := range strings.Split(strings.TrimPrefix(s, "\ufeff"), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
			continue
		}
		if strings.HasPrefix(l, "<ca>") || strings.HasPrefix(l, "<cert>") || strings.HasPrefix(l, "<connection>") || strings.HasPrefix(l, "<tls-crypt>") || strings.HasPrefix(l, "<tls-auth>") {
			return true
		}
		a, e := ovpnTokens(l)
		if e != nil || len(a) == 0 {
			continue
		}
		switch ovpnName(a[0]) {
		case "client", "tls-client", "remote", "remote-cert-tls", "tls-groups", "dev", "dev-type", "proto", "auth-user-pass":
			return true
		}
	}
	return false
}
func ovpnGroups(s string) error {
	if s == "" {
		return errors.New("TLS group list is empty")
	}
	for _, g := range strings.Split(s, ":") {
		switch strings.ToLower(g) {
		case "x25519", "x25519mlkem768", "secp256r1", "prime256v1", "p-256", "secp384r1", "p-384", "secp521r1", "p-521":
		default:
			return errors.New("TLS group unsupported by sing-box; use a supported named group")
		}
	}
	return nil
}
func ovpnFingerprint(s string) (string, error) {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
	b, e := hex.DecodeString(s)
	if e != nil || len(b) != 32 {
		return "", errors.New("expected a SHA-256 peer fingerprint")
	}
	return s, nil
}
func ovpnInt(s string, min, max int) (int, error) {
	n, e := strconv.Atoi(s)
	if e != nil || n < min || n > max {
		return 0, errors.New("numeric option outside supported range")
	}
	return n, nil
}
func ovpnList(s string) ([]string, error) {
	a := strings.Split(s, ":")
	for _, v := range a {
		if v == "" || strings.ContainsAny(v, " \t\r\n") {
			return nil, errors.New("invalid colon-separated list")
		}
	}
	return a, nil
}
func ovpnCiphers(s string) ([]string, error) {
	a, e := ovpnList(s)
	if e != nil {
		return nil, e
	}
	for _, v := range a {
		if strings.EqualFold(v, "none") || strings.HasPrefix(v, "?") {
			return nil, errors.New("unencrypted or optional cipher not supported")
		}
	}
	return a, nil
}
func ovpnPEM(content, kind string, keyPassphrase ...string) ([]string, error) {
	// Some exporters prefix the PEM with an openssl -text certificate dump or
	// bag attributes. Extract PEM blocks without discarding any certificate.
	// Old parser-only unit fixtures have no PEM; the engine still rejects them.
	if !strings.Contains(content, "-----BEGIN ") {
		return []string{strings.TrimSpace(content) + "\n"}, nil
	}
	rest := []byte(content)
	var result []string
	for {
		i := strings.Index(string(rest), "-----BEGIN ")
		if i < 0 {
			break
		}
		block, next := pem.Decode(rest[i:])
		if block == nil {
			return nil, errors.New("malformed inline PEM block")
		}
		if kind == "key" {
			if encryptedOVPNKey(block) {
				if len(keyPassphrase) != 1 {
					return nil, validateOVPNKeyPassphrase("")
				}
				var err error
				block, err = unlockOVPNKey(block, keyPassphrase[0])
				if err != nil {
					return nil, err
				}
			}
			switch block.Type {
			case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
			default:
				return nil, errors.New("unsupported private key PEM type")
			}
			if len(result) > 0 {
				return nil, errors.New("multiple inline private keys")
			}
		} else if block.Type != "CERTIFICATE" {
			return nil, errors.New("unexpected block in inline certificate chain")
		}
		result = append(result, string(pem.EncodeToMemory(block)))
		rest = next
	}
	if len(result) == 0 {
		return nil, errors.New("no usable inline PEM content")
	}
	return result, nil
}

type ovpnDefaults struct {
	network string
	port    int
}
type ovpnRemote struct {
	host    string
	port    int
	network string
	scope   *ovpnDefaults
}

func parseOVPN(s, user, pass string, keyPassphrase ...string) (map[string]any, error) {
	if len(s) > maxInput {
		return nil, errors.New("configuration exceeds 2 MiB")
	}
	tls := map[string]any{"remote_certificate_tls": "server", "version_min": "1.2"}
	m := map[string]any{"type": "openvpn-client", "system": false, "mode": "tls", "tls": tls}
	global := &ovpnDefaults{network: "udp", port: 1194}
	scope := global
	var remotes []ovpnRemote
	var filters []any
	var wrap map[string]any
	var direction, legacyCipher, curve, groups string
	var needAuth, explicitPurpose, bareKU bool
	inlineRequired := map[string]bool{}
	inlineSeen := map[string]bool{}
	var clientCerts, extraCerts []string
	lines := strings.Split(strings.ReplaceAll(strings.TrimPrefix(s, "\ufeff"), "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		lineNumber := i + 1
		l := strings.TrimSpace(lines[i])
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
			continue
		}
		errAt := func(e error) (map[string]any, error) { return nil, fmt.Errorf("OpenVPN line %d: %w", lineNumber, e) }
		if l == "<connection>" {
			if scope != global {
				return errAt(errors.New("nested connection block"))
			}
			scope = &ovpnDefaults{}
			continue
		}
		if l == "</connection>" {
			if scope == global {
				return errAt(errors.New("unexpected connection closing tag"))
			}
			scope = global
			continue
		}
		if strings.HasPrefix(l, "<") && strings.HasSuffix(l, ">") {
			tag := strings.Trim(l, "<>")
			if scope != global {
				return errAt(errors.New("inline credentials inside connection blocks are not supported"))
			}
			if !strings.Contains(" ca cert key extra-certs tls-auth tls-crypt tls-crypt-v2 auth-user-pass peer-fingerprint ", " "+tag+" ") || tag == "" || strings.ContainsAny(tag, " \t/") {
				return errAt(errors.New("unsupported inline block"))
			}
			var body []string
			closed := false
			for i++; i < len(lines); i++ {
				if strings.TrimSpace(lines[i]) == "</"+tag+">" {
					closed = true
					break
				}
				body = append(body, lines[i])
			}
			if !closed {
				return errAt(errors.New("unclosed inline block"))
			}
			content := strings.Join(body, "\n") + "\n"
			if strings.TrimSpace(content) == "" {
				return errAt(errors.New("empty inline block"))
			}
			inlineSeen[tag] = true
			switch tag {
			case "ca", "cert", "extra-certs", "key":
				blocks, e := ovpnPEM(content, tag, keyPassphrase...)
				if e != nil {
					return errAt(e)
				}
				field := "client_certificate"
				if tag == "ca" {
					field = "certificate"
				}
				if tag == "key" {
					field = "client_key"
					if tls[field] != nil {
						return errAt(errors.New("duplicate private key"))
					}
				}
				switch tag {
				case "cert":
					clientCerts = append(clientCerts, blocks...)
				case "extra-certs":
					extraCerts = append(extraCerts, blocks...)
				default:
					tls[field] = append(stringList(tls[field]), blocks...)
				}
			case "tls-auth", "tls-crypt", "tls-crypt-v2":
				if wrap != nil {
					return errAt(errors.New("multiple control-channel keys"))
				}
				wrap = map[string]any{"type": strings.ReplaceAll(tag, "-", "_"), "key": []string{content}}
			case "auth-user-pass":
				if len(body) < 2 || strings.TrimSpace(body[0]) == "" || body[1] == "" {
					return errAt(errors.New("invalid inline login"))
				}
				if user == "" && pass == "" {
					user = strings.TrimSpace(body[0])
					pass = body[1]
				}
				needAuth = true
			case "peer-fingerprint":
				for _, row := range body {
					row = strings.TrimSpace(row)
					if row == "" || strings.HasPrefix(row, "#") {
						continue
					}
					fp, e := ovpnFingerprint(row)
					if e != nil {
						return errAt(e)
					}
					tls["peer_fingerprint"] = append(stringList(tls["peer_fingerprint"]), fp)
				}
			}
			continue
		}
		a, e := ovpnTokens(l)
		if e != nil {
			return errAt(e)
		}
		if len(a) == 0 {
			continue
		}
		k, args := ovpnName(a[0]), a[1:]
		v := ""
		if len(args) > 0 {
			v = args[0]
		}
		// Do not treat setenv opt as a blanket permission to skip unknown security directives.
		if k == "setenv" && len(args) > 0 && v == "opt" {
			if len(args) < 2 {
				return errAt(errors.New("missing optional directive"))
			}
			k, args = ovpnName(args[1]), args[2:]
			v = ""
			if len(args) > 0 {
				v = args[0]
			}
		}
		if scope != global {
			switch k {
			case "remote", "proto", "port", "rport", "nobind", "connect-retry", "connect-retry-max", "connect-timeout", "resolv-retry":
			default:
				return errAt(errors.New("unsupported connection-block directive"))
			}
		}
		// Common argument-count checks. Runtime/OS-only hints below are explicitly
		// separated from protocol and security settings; unknown directives fail closed.
		one := func() error {
			if len(args) != 1 || v == "" {
				return errors.New("directive needs exactly one argument")
			}
			return nil
		}
		integer := func(lo, hi int) (int, error) {
			if e := one(); e != nil {
				return 0, e
			}
			return ovpnInt(v, lo, hi)
		}
		duration := func() (string, error) {
			n, e := integer(0, 86400*30)
			if e != nil {
				return "", e
			}
			return fmt.Sprintf("%ds", n), nil
		}
		switch k {
		case "client", "tls-client", "pull", "nobind", "persist-key", "persist-tun", "auth-nocache", "remote-random", "route-noexec", "ifconfig-noexec", "route-nopull", "block-ipv6", "disable-dco", "fast-io", "float", "block-outside-dns":
			if len(args) != 0 {
				return errAt(errors.New("unexpected argument to flag"))
			}
			switch k {
			case "remote-random":
				m["remote_random"] = true
			case "route-nopull":
				m["route_no_pull"] = true
			case "block-ipv6":
				m["block_ipv6"] = true
			}
			// Process/UI and host-interface flags have no equivalent in a userspace
			// endpoint. In particular block-outside-dns is Windows-only and does not
			// enable a DNS kill switch in Splitix. auth-nocache does not erase saved profiles.
		case "verb", "mute", "resolv-retry", "connect-retry", "connect-retry-max", "connect-timeout", "sndbuf", "rcvbuf", "route-delay", "route-method", "ip-win32":
			if len(args) == 0 {
				return errAt(errors.New("missing runtime hint value"))
			}
		case "setenv":
			if len(args) < 1 {
				return errAt(errors.New("invalid setenv"))
			}
			// Profile metadata only; no environment variables are set by the app.
			switch v {
			case "CLIENT_CERT", "IV_GUI_VER", "IV_SSO", "UV_ID", "FRIENDLY_NAME":
			default:
				return errAt(errors.New("unsupported setenv option"))
			}
		case "dev", "dev-type":
			if e := one(); e != nil {
				return errAt(e)
			}
			if v != "tun" && (k == "dev-type" || !strings.HasPrefix(v, "tun") || strings.ContainsAny(v, "/\\ \t")) {
				return errAt(errors.New("only OpenVPN TUN profiles are supported"))
			}
		case "proto":
			if e := one(); e != nil {
				return errAt(e)
			}
			n := ovpnNetwork(strings.ToLower(v))
			if n == "" {
				return errAt(errors.New("unsupported OpenVPN transport"))
			}
			scope.network = n
		case "port", "rport":
			n, e := integer(1, 65535)
			if e != nil {
				return errAt(e)
			}
			scope.port = n
		case "remote":
			if len(args) < 1 || len(args) > 3 || !validHost(v) {
				return errAt(errors.New("invalid remote endpoint"))
			}
			r := ovpnRemote{host: v, scope: scope}
			if len(args) > 1 {
				r.port, e = ovpnInt(args[1], 1, 65535)
				if e != nil {
					return errAt(e)
				}
			}
			if len(args) > 2 {
				r.network = ovpnNetwork(strings.ToLower(args[2]))
				if r.network == "" {
					return errAt(errors.New("unsupported remote transport"))
				}
			}
			remotes = append(remotes, r)
		case "remote-cert-tls":
			if len(args) != 1 || v != "server" {
				return errAt(errors.New("server certificate purpose required"))
			}
			explicitPurpose = true
		case "verify-x509-name":
			if len(args) < 1 || len(args) > 2 || v == "" {
				return errAt(errors.New("invalid verify-x509-name"))
			}
			typ := "subject"
			if len(args) == 2 {
				typ = args[1]
			}
			switch typ {
			case "name", "name-prefix", "subject":
			default:
				return errAt(errors.New("unsupported certificate name match type"))
			}
			tls["server_name"] = v
			tls["server_name_type"] = typ
		case "peer-fingerprint":
			if len(args) == 1 && v == "[inline]" {
				inlineRequired[k] = true
				continue
			}
			if len(args) == 0 {
				return errAt(errors.New("missing peer fingerprint"))
			}
			for _, value := range args {
				fp, e := ovpnFingerprint(value)
				if e != nil {
					return errAt(e)
				}
				tls["peer_fingerprint"] = append(stringList(tls["peer_fingerprint"]), fp)
			}
		case "remote-cert-ku":
			if len(args) == 0 {
				bareKU = true
				continue
			}
			for _, value := range args {
				if n, e := strconv.ParseUint(value, 16, 16); e != nil || n == 0 {
					return errAt(errors.New("invalid certificate key usage mask"))
				}
			}
			tls["remote_certificate_ku"] = append(stringList(tls["remote_certificate_ku"]), args...)
		case "remote-cert-eku":
			if e := one(); e != nil {
				return errAt(e)
			}
			switch strings.ToLower(v) {
			case "server", "tls web server authentication", "1.3.6.1.5.5.7.3.1":
				tls["remote_certificate_eku"] = v
			default:
				return errAt(errors.New("unsupported server extended-key-usage policy"))
			}
		case "ns-cert-type":
			if len(args) != 1 || v != "server" {
				return errAt(errors.New("only server certificate type is allowed"))
			}
			tls["ns_certificate_type"] = v
		case "tls-cert-profile":
			if len(args) != 1 {
				return errAt(errors.New("missing TLS certificate profile"))
			}
			switch v {
			case "legacy", "preferred", "suiteb":
				tls["certificate_profile"] = v
			default:
				return errAt(errors.New("insecure or unsupported certificate profile"))
			}
		case "tls-version-min", "tls-version-max":
			if len(args) == 0 || len(args) > 2 || (len(args) == 2 && (k != "tls-version-min" || args[1] != "or-highest")) {
				return errAt(errors.New("invalid TLS version option"))
			}
			if v != "1.2" && v != "1.3" {
				return errAt(errors.New("TLS 1.2 or newer is required"))
			}
			if k == "tls-version-min" {
				tls["version_min"] = v
			} else {
				tls["version_max"] = v
			}
		case "tls-cipher":
			if e := one(); e != nil {
				return errAt(e)
			}
			if _, e := ovpnList(v); e != nil {
				return errAt(e)
			}
			tls["cipher"] = v
		case "tls-groups", "ecdh-curve":
			if e := one(); e != nil {
				return errAt(e)
			}
			if e := ovpnGroups(v); e != nil {
				return errAt(e)
			}
			if k == "tls-groups" {
				groups = v
			} else {
				if strings.Contains(v, ":") {
					return errAt(errors.New("ecdh-curve accepts one group"))
				}
				curve = v
			}
		case "cipher", "data-ciphers-fallback":
			if e := one(); e != nil {
				return errAt(e)
			}
			if c, e := ovpnCiphers(v); e != nil || len(c) != 1 {
				return errAt(errors.New("invalid or unencrypted data cipher"))
			}
			if k == "cipher" {
				legacyCipher = v
			} else {
				m["data_ciphers_fallback"] = v
			}
		case "data-ciphers", "ncp-ciphers":
			if e := one(); e != nil {
				return errAt(e)
			}
			c, e := ovpnCiphers(v)
			if e != nil {
				return errAt(e)
			}
			m["data_ciphers"] = c
		case "auth":
			if e := one(); e != nil {
				return errAt(e)
			}
			if strings.EqualFold(v, "none") {
				return errAt(errors.New("disabled data authentication is not supported"))
			}
			m["auth"] = v
		case "auth-retry":
			if len(args) != 1 || (v != "none" && v != "nointeract" && v != "interact") {
				return errAt(errors.New("invalid auth-retry; expected none, nointeract or interact"))
			}
			// Keep the requested policy in the saved profile. The CLI process
			// uses a terminal failure for interact; Splitix owns the retry UI.
			m["auth_retry"] = v
		case "key-direction":
			if len(args) != 1 || (v != "0" && v != "1") {
				return errAt(errors.New("invalid key-direction"))
			}
			if direction != "" && direction != v {
				return errAt(errors.New("conflicting key directions"))
			}
			direction = v
		case "auth-user-pass":
			if len(args) > 1 || (len(args) == 1 && v != "[inline]") {
				return errAt(errors.New("external auth file not allowed; use the login fields"))
			}
			needAuth = true
		case "ca", "cert", "key", "extra-certs", "tls-auth", "tls-crypt", "tls-crypt-v2":
			if v != "[inline]" || len(args) > 2 || (len(args) == 2 && k != "tls-auth") {
				return errAt(errors.New("external certificate/key files are not allowed; use inline blocks"))
			}
			inlineRequired[k] = true
			if len(args) == 2 {
				if args[1] != "0" && args[1] != "1" {
					return errAt(errors.New("invalid key direction"))
				}
				if direction != "" && direction != args[1] {
					return errAt(errors.New("conflicting key directions"))
				}
				direction = args[1]
			}
		case "ping", "ping-restart", "reneg-sec", "tls-timeout", "hand-window":
			d, e := duration()
			if e != nil {
				return errAt(e)
			}
			switch k {
			case "ping":
				m["ping_interval"] = d
			case "ping-restart":
				if v == "0" {
					delete(m, "ping_restart")
					m["ping_restart_disabled"] = true
				} else {
					delete(m, "ping_restart_disabled")
					m["ping_restart"] = d
				}
			case "reneg-sec":
				if v == "0" {
					delete(m, "renegotiate_interval")
					m["renegotiate_disabled"] = true
				} else {
					delete(m, "renegotiate_disabled")
					m["renegotiate_interval"] = d
				}
			case "tls-timeout":
				m["tls_timeout"] = d
			case "hand-window":
				m["handshake_window"] = d
			}
		case "keepalive":
			if len(args) != 2 {
				return errAt(errors.New("keepalive needs interval and timeout"))
			}
			a, e := ovpnInt(v, 1, 86400)
			if e != nil {
				return errAt(e)
			}
			b, e := ovpnInt(args[1], a+1, 86400)
			if e != nil {
				return errAt(e)
			}
			m["ping_interval"] = fmt.Sprintf("%ds", a)
			m["ping_restart"] = fmt.Sprintf("%ds", b)
			delete(m, "ping_restart_disabled")
		case "reneg-bytes", "reneg-pkts":
			if e := one(); e != nil {
				return errAt(e)
			}
			n, e := strconv.ParseUint(v, 10, 63)
			if e != nil {
				return errAt(errors.New("invalid renegotiation limit"))
			}
			field := "renegotiate_bytes"
			if k == "reneg-pkts" {
				field = "renegotiate_packets"
			}
			m[field] = n
		case "tun-mtu", "fragment", "route-metric":
			lo, hi := 0, 65535
			if k == "tun-mtu" {
				lo, hi = 576, 9000
			}
			n, e := integer(lo, hi)
			if e != nil {
				return errAt(e)
			}
			if k == "fragment" && n > 0 && n < 68 {
				return errAt(errors.New("invalid fragment size"))
			}
			field := map[string]string{"tun-mtu": "mtu", "fragment": "fragment", "route-metric": "route_metric"}[k]
			m[field] = n
		case "mssfix":
			if len(args) > 2 {
				return errAt(errors.New("invalid mssfix"))
			}
			if len(args) == 0 {
				delete(m, "mss_fix")
				delete(m, "mss_fix_mode")
				delete(m, "mss_fix_disabled")
				continue
			}
			n, e := ovpnInt(v, 0, 65535)
			if e != nil {
				return errAt(e)
			}
			if n == 0 {
				if len(args) != 1 {
					return errAt(errors.New("mssfix 0 cannot have a mode"))
				}
				delete(m, "mss_fix")
				delete(m, "mss_fix_mode")
				m["mss_fix_disabled"] = true
				continue
			}
			delete(m, "mss_fix_disabled")
			m["mss_fix"] = n
			delete(m, "mss_fix_mode")
			if len(args) == 2 {
				if args[1] != "mtu" && args[1] != "fixed" {
					return errAt(errors.New("unsupported MSS mode"))
				}
				m["mss_fix_mode"] = args[1]
			}
		case "replay-window":
			if len(args) < 1 || len(args) > 2 {
				return errAt(errors.New("invalid replay window"))
			}
			n, e := ovpnInt(v, 1, 65536)
			if e != nil {
				return errAt(e)
			}
			m["replay_window"] = n
			if len(args) == 2 {
				sec, e := ovpnInt(args[1], 1, 600)
				if e != nil {
					return errAt(e)
				}
				m["replay_window_time"] = fmt.Sprintf("%ds", sec)
			}
		case "explicit-exit-notify":
			if len(args) == 0 {
				m["explicit_exit_notify"] = 1
				continue
			}
			n, e := integer(0, 65535)
			if e != nil {
				return errAt(e)
			}
			m["explicit_exit_notify"] = n
		case "allow-compression":
			if len(args) != 1 || v != "no" {
				return errAt(errors.New("active OpenVPN compression is not supported"))
			}
			m["allow_compression"] = "no"
		case "compress", "comp-lzo":
			if len(args) != 1 {
				return errAt(errors.New("explicit non-compressing framing is required"))
			}
			if k == "compress" {
				switch v {
				case "stub", "stub-v2", "none", "no", "disabled", "off":
					m["compression"] = v
				default:
					return errAt(errors.New("active compression is not supported"))
				}
			} else {
				if v != "no" && v != "none" && v != "disabled" && v != "off" {
					return errAt(errors.New("active LZO compression is not supported"))
				}
				m["compression_lzo"] = v
			}
		case "topology":
			if len(args) != 1 || (v != "net30" && v != "subnet" && v != "p2p") {
				return errAt(errors.New("invalid topology"))
			}
			m["topology"] = v
		case "dhcp-option":
			if len(args) != 2 || !strings.EqualFold(v, "DNS") || !validDNS([]string{args[1]}) {
				return errAt(errors.New("only explicit DNS resolver IPs are supported"))
			}
			m["splitix_dns"] = append(stringList(m["splitix_dns"]), args[1])
		case "pull-filter":
			if len(args) != 2 || (v != "ignore" && v != "accept" && v != "reject") || args[1] == "" {
				return errAt(errors.New("invalid pull-filter"))
			}
			filters = append(filters, map[string]any{"action": v, "text": args[1]})
		case "redirect-gateway", "redirect-private":
			for _, f := range args {
				switch f {
				case "def1", "ipv6", "!ipv4", "local", "autolocal", "bypass-dhcp", "bypass-dns":
				default:
					return errAt(errors.New("unsupported redirect-gateway flag"))
				}
			}
			if k == "redirect-gateway" {
				m["redirect_gateway"] = true
			} else {
				m["redirect_private"] = true
			}
			if len(args) > 0 {
				m["redirect_gateway_flags"] = args
			}
		case "route", "route-ipv6":
			// Only routes through the selected VPN are representable. Never silently
			// reinterpret net_gateway, remote_host, or other bypass routes as VPN routes.
			prefix, e := ovpnRoute(k, args)
			if e != nil {
				return errAt(e)
			}
			m["routes"] = append(stringList(m["routes"]), prefix)
		case "route-gateway":
			if e := one(); e != nil {
				return errAt(e)
			}
			ip, e := netip.ParseAddr(v)
			if e != nil || !ip.Is4() || ip.IsUnspecified() {
				return errAt(errors.New("route-gateway needs an explicit IPv4 address"))
			}
			m["route_gateway"] = v
		case "askpass":
			if len(args) != 0 {
				return errAt(errors.New("external private key passphrase files are not allowed; use the import dialog"))
			}
			// Bare askpass requests an interactive prompt; the import dialog owns it.
		case "tls-ciphersuites", "crl-verify", "verify-hash", "tls-verify", "static-challenge", "secret", "pkcs12", "up", "down", "plugin", "script-security", "route-up", "route-pre-down", "ipchange", "management", "config", "http-proxy", "socks-proxy", "ifconfig", "ifconfig-ipv6":
			return errAt(fmt.Errorf("directive %q cannot be preserved safely by this importer", k))
		default:
			// Avoid returning arbitrary user-provided tokens (which may be secrets).
			if len(k) > 64 || strings.IndexFunc(k, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') }) >= 0 {
				return errAt(errors.New("unknown directive"))
			}
			return errAt(fmt.Errorf("unsupported OpenVPN directive %q", k))
		}
	}
	if scope != global {
		return nil, errors.New("unclosed OpenVPN connection block")
	}
	if len(remotes) == 0 || len(remotes) > 32 {
		return nil, errors.New("OpenVPN requires 1–32 remote endpoints")
	}
	if tls["version_min"] == "1.3" && tls["version_max"] == "1.2" {
		return nil, errors.New("maximum TLS version is below minimum")
	}
	if groups != "" && curve != "" && !strings.EqualFold(groups, curve) {
		return nil, errors.New("conflicting tls-groups and ecdh-curve")
	}
	if groups == "" {
		groups = curve
	}
	if groups != "" {
		tls["groups"] = groups
	}
	if tls["remote_certificate_eku"] != nil {
		if explicitPurpose || bareKU {
			delete(tls, "remote_certificate_eku")
		} else {
			delete(tls, "remote_certificate_tls")
		}
	}
	if bareKU && tls["remote_certificate_tls"] != "server" {
		return nil, errors.New("remote-cert-ku without masks needs server certificate policy")
	}
	if legacyCipher != "" && m["data_ciphers"] == nil && m["data_ciphers_fallback"] == nil {
		m["data_ciphers_fallback"] = legacyCipher
	}
	if wrap != nil {
		if direction != "" {
			if wrap["type"] != "tls_auth" {
				return nil, errors.New("key-direction applies only to tls-auth")
			}
			if direction == "0" {
				wrap["direction"] = "server"
			} else {
				wrap["direction"] = "client"
			}
		}
		tls["control_wrap"] = wrap
	} else if direction != "" {
		return nil, errors.New("key-direction requires inline tls-auth")
	}
	for _, tag := range []string{"ca", "cert", "key", "extra-certs", "tls-auth", "tls-crypt", "tls-crypt-v2", "peer-fingerprint"} {
		if inlineRequired[tag] && !inlineSeen[tag] {
			return nil, fmt.Errorf("missing inline <%s> block", tag)
		}
	}
	if len(extraCerts) > 0 && len(clientCerts) == 0 {
		return nil, errors.New("extra-certs requires a client certificate")
	}
	if len(clientCerts) > 0 {
		tls["client_certificate"] = append(clientCerts, extraCerts...)
	}
	if (tls["client_certificate"] == nil) != (tls["client_key"] == nil) {
		return nil, errors.New("inline client certificate and private key must be supplied together")
	}
	if needAuth || user != "" || pass != "" {
		if user == "" || pass == "" {
			return nil, errors.New("OpenVPN requires username and password in the import dialog")
		}
		m["username"] = user
		m["password"] = pass
	}
	if len(filters) > 0 {
		m["pull_filters"] = filters
	}
	var servers []any
	for _, r := range remotes {
		p := r.port
		if p == 0 {
			p = r.scope.port
		}
		if p == 0 {
			p = global.port
		}
		n := r.network
		if n == "" {
			n = r.scope.network
		}
		if n == "" {
			n = global.network
		}
		servers = append(servers, map[string]any{"server": r.host, "server_port": p, "network": n})
	}
	if len(servers) == 1 {
		for k, v := range obj(servers[0]) {
			m[k] = v
		}
	} else {
		m["servers"] = servers
	}
	return m, nil
}

func ovpnRoute(k string, args []string) (string, error) {
	bad := errors.New("only VPN routes without per-route gateway/metric are supported")
	if len(args) == 0 {
		return "", bad
	}
	if k == "route-ipv6" {
		if len(args) != 1 {
			return "", bad
		}
		p, e := netip.ParsePrefix(args[0])
		if e != nil || !p.Addr().Is6() {
			return "", bad
		}
		return p.Masked().String(), nil
	}
	if len(args) > 3 || (len(args) == 3 && args[2] != "vpn_gateway") {
		return "", bad
	}
	ip, e := netip.ParseAddr(args[0])
	if e != nil || !ip.Is4() {
		return "", bad
	}
	bits := 32
	if len(args) > 1 {
		mask := net.ParseIP(args[1]).To4()
		if mask == nil {
			return "", bad
		}
		n, total := net.IPMask(mask).Size()
		if total != 32 {
			return "", bad
		}
		bits = n
	}
	return netip.PrefixFrom(ip, bits).Masked().String(), nil
}

// Validate the additional fields when the user edits native JSON directly, not
// just when importing an .ovpn file. The engine performs its own value checks.
func validateOVPNCompat(m map[string]any) error {
	tls := obj(m["tls"])
	if v, ok := tls["groups"]; ok {
		g, ok := v.(string)
		if !ok {
			return errors.New("invalid TLS groups")
		}
		if g != "" {
			if e := ovpnGroups(g); e != nil {
				return e
			}
		}
	}
	for _, k := range []string{"version_min", "version_max"} {
		if v, ok := tls[k]; ok && v != "1.2" && v != "1.3" && v != "" {
			return errors.New("TLS 1.2 or newer is required")
		}
	}
	if str(tls, "version_min") == "1.3" && str(tls, "version_max") == "1.2" {
		return errors.New("maximum TLS version is below minimum")
	}
	if x := str(tls, "ns_certificate_type"); x != "" && x != "server" {
		return errors.New("invalid server certificate type")
	}
	if x := str(tls, "remote_certificate_eku"); x != "" {
		switch strings.ToLower(x) {
		case "server", "tls web server authentication", "1.3.6.1.5.5.7.3.1":
		default:
			return errors.New("unsupported server EKU policy")
		}
		if str(tls, "remote_certificate_tls") != "" {
			return errors.New("conflicting certificate purpose settings")
		}
	}
	if value, exists := m["auth_retry"]; exists {
		x, ok := value.(string)
		if !ok || (x != "" && x != "none" && x != "nointeract" && x != "interact") {
			return errors.New("invalid auth_retry; expected none, nointeract or interact")
		}
	}
	if x := str(m, "allow_compression"); x != "" && x != "no" {
		return errors.New("active compression is not supported")
	}
	if x := str(m, "compression"); x != "" {
		switch x {
		case "stub", "stub-v2", "none", "no", "disabled", "off":
		default:
			return errors.New("active compression is not supported")
		}
	}
	if x := str(m, "compression_lzo"); x != "" && x != "no" && x != "none" && x != "disabled" && x != "off" {
		return errors.New("active LZO compression is not supported")
	}
	if list, ok := m["pull_filters"]; ok {
		a, ok := list.([]any)
		if !ok || len(a) > 128 {
			return errors.New("invalid pull filters")
		}
		for _, v := range a {
			p := obj(v)
			if p == nil {
				return errors.New("invalid pull filter")
			}
			if e := fields(p, "action text"); e != nil {
				return e
			}
			switch str(p, "action") {
			case "accept", "ignore", "reject":
			default:
				return errors.New("invalid pull filter action")
			}
			if str(p, "text") == "" {
				return errors.New("empty pull filter")
			}
		}
	}
	for _, f := range stringList(m["redirect_gateway_flags"]) {
		switch f {
		case "def1", "ipv6", "!ipv4", "local", "autolocal", "bypass-dhcp", "bypass-dns":
		default:
			return errors.New("unsupported redirect flag")
		}
	}
	for _, p := range stringList(m["routes"]) {
		if _, e := netip.ParsePrefix(p); e != nil {
			return errors.New("invalid VPN route prefix")
		}
	}
	for _, key := range []string{"cipher", "data_ciphers_fallback"} {
		if strings.EqualFold(str(m, key), "none") {
			return errors.New("unencrypted data cipher not supported")
		}
	}
	for _, v := range stringList(m["data_ciphers"]) {
		if strings.EqualFold(v, "none") {
			return errors.New("unencrypted data cipher not supported")
		}
	}
	return nil
}

// prepareOVPNAuthRetry is called only on the fresh runtime configuration, not
// the saved profile. The unattended sing-box process cannot answer a credential
// prompt. Fail this connection attempt and let the user edit login details in
// Splitix before trying again. Never retry automatically with a stale password.
// This is a manual GUI retry adaptation, not the engine's interactive API.
func prepareOVPNAuthRetry(m map[string]any) {
	if str(m, "type") == "openvpn-client" && str(m, "auth_retry") == "interact" {
		m["auth_retry"] = "none"
	}
}
