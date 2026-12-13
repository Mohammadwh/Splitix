# Native protocols — 0.3.4

Splitix retains Xray for existing profiles. New native profiles use the installed sing-box 1.14+ executable as a normal user. The distribution build must include the corresponding protocol feature (WireGuard, OpenVPN, OpenConnect, QUIC). This has been tested with sing-box 1.14.8 on CachyOS.

## Import

Open Configs → Add Configuration. Select the file type, use Choose config file, or paste a share link or supported sing-box endpoint/outbound JSON. Profiles are saved locally; never share credentials or private keys in issues.

| Protocol | Accepted input | Validation through 0.3.1 |
| --- | --- | --- |
| WireGuard | Standard single-interface .conf with peers; native JSON | Local HTTP/SOCKS5 traffic |
| OpenVPN | Self-contained TLS .ovpn with inline certificates/keys, optional login and encrypted key passphrase; native JSON | Imported TCP/UDP traffic, private-only tunnels, wrong-password rejection |
| OpenConnect | HTTPS server, flavor, username/password, optional auth group; native JSON for cookies/certificates | Engine configuration only |
| Hysteria2 | hysteria2://, hy2:// or native JSON | Local HTTP/SOCKS5 traffic |
| TUIC | tuic:// or native JSON | Local HTTP/SOCKS5 traffic |
| Shadowsocks | ss:// (SIP002 or legacy encoding) or native JSON | Local HTTP/SOCKS5 traffic |

Existing Xray VLESS, VMess, Trojan and Shadowsocks profiles are unchanged; supported share links, custom builder and Xray outbound JSON remain available. See the full [protocol matrix](../README.md#supported-vpn-and-proxy-protocols). Native objects use the sing-box `type` field rather than Xray's `protocol` field. A full third-party sing-box configuration is not executed; only recognized endpoint/outbound objects are imported.

- WireGuard: addresses, private key, peers, allowed IPs, optional MTU, DNS and keepalive. Interface hooks and OS-specific routing options are rejected.
- OpenVPN: TLS profiles with inline trust material, TCP/UDP remotes and supported crypto/authentication directives. External file paths, scripts, TAP and unsupported directives are rejected; not every .ovpn dialect is supported.
- OpenConnect: supported engine flavors and non-interactive authentication only. Interactive MFA/SSO, external login helpers and scripts are not implemented. A real server is required to validate authentication and data forwarding.
- Hysteria2/TUIC: supported link options and certificate validation. Insecure TLS links are rejected; native JSON may include supported custom trust material.
- Shadowsocks: no external SIP003 plugin execution; plugin-bearing share links are rejected rather than silently dropping their settings.

The importer limits file size and rejects unsupported fields; the engine checks the generated configuration before launch. The native JSON editor is available for advanced supported settings. No imported configuration is passed to the privileged helper.

## OpenVPN import compatibility (0.3.1)

The importer now recognizes `tls-groups`, `ecdh-curve`, `tls-cert-profile`, server EKU/KU, certificate name matching, inline SHA-256 fingerprints, inline certificate chains, multiple remotes and scoped connection blocks. It understands quoted arguments, UTF-8 BOM, CRLF, and comments. Supported keepalive, renegotiation, MTU/MSS, replay window, pull filters, VPN route prefixes, and non-compressing framing options are converted to native endpoint fields. Explicit DNS IPs can be imported; the native configuration currently uses the first configured resolver.

OS-only hints are not promises of host-interface behavior. Splitix owns host routing. In particular Windows block-outside-dns is not a DNS kill switch, and auth-nocache does not erase the saved local profile. VPN bypass routes, external files/scripts, active compression, interactive engine challenges, unsupported TLS group names and unsupported security policies are rejected rather than silently relaxed. User-confirmed correction after a failed Connect is supported as described below. Not every .ovpn file is supported.

New tests cover these option groups against sing-box 1.14.8 and verify actual forwarding from imported OpenVPN text over both TCP and UDP. Third-party provider interoperability and privileged per-app TUN routing remain unverified.

## Multiple simultaneous proxies (0.3.2)

On Linux, the Proxies tab can start several saved profiles at once. The primary connection keeps its configured local listeners; every additional profile runs in an independent sing-box process and receives a free loopback SOCKS5/HTTP port pair. Extra profiles are not automatically used by the desktop or system: select the corresponding proxy destination for each app or the system gateway in Split Tunnel. TUN consumes the active proxy list and creates one SOCKS outbound per session. Starting/stopping an additional proxy does not replace the primary connection. TUN changes require reconnect to apply the updated list. Stopping a proxy referenced by saved routes is refused until those routes are reassigned.

The current implementation uses sing-box for additional sessions. Existing Xray profiles are converted only when their outbound options are in the supported conversion subset; unsupported transports/security settings fail explicitly. Additional sessions are Linux-only in this release. Local port allocation checks the configured primary ports, stats API port, other active sessions, and bind availability. The first additional pair is normally SOCKS5 10810 / HTTP 10811 because the primary defaults already occupy 10808 / 10809.

## Xray Multi-Proxy conversion compatibility (0.3.3)

The additional-proxy converter accepts both traditional Xray VLESS/VMess settings.vnext[].users[] objects and libxray's flattened share-link representation (settings.address, port, id, and protocol-specific user fields). Xray streamSettings.network raw is the TCP alias and maps to sing-box's default TCP transport. REALITY accepts the legacy realitySettings.publicKey and the newer realitySettings.password public-key field. The key must decode to exactly 32 bytes and is normalized to sing-box raw URL-safe Base64; malformed keys are rejected. Existing Xray profiles remain unchanged for the primary Xray engine. These conversions are covered by regression tests and sing-box 1.14.8 configuration validation.

## Split Tunnel gateway canvas (0.3.4)

The left side contains traffic sources (My System and configured applications). The right side contains only currently running proxy gateways plus the Direct destination. Direct remains pinned below a scrollable list of active proxies. Backend proxy:list events update the canvas immediately. If a saved route references a proxy that is not running, the source badge displays Proxy offline; saved routing is not silently reassigned.

## Routing

Ordinary Proxy mode only creates loopback HTTP and SOCKS5 listeners. System Proxy remains optional. TUN and visual per-app routing use the existing privileged helper to forward to the active local SOCKS5 listener; the native protocol engine itself never requests root privileges. Native VPN endpoints use userspace networking. Bootstrap server DNS uses the system resolver; the VPN endpoint resolves destinations through the configured VPN DNS. There is no general DNS/IPv6 leak guarantee or persistent kill switch.

For profiles other than OpenVPN, active-profile ping uses the working proxy; inactive native profiles are unmeasured rather than reporting a misleading TCP ping. OpenVPN ping is always unmeasured: public reachability is not its health criterion. Native traffic counters require the sing-box Clash API build feature.

## Updates

Settings provides manual update checking and optional periodic notifications using the official Mohammadwh/Splitix GitHub Releases endpoint. On Linux x86_64, downloads require an exact matching Arch package and SHA-256 file. The updater verifies size, SHA-256 and the GitHub asset digest when available. It saves the package in the user's private cache and displays a pacman installation command. It never silently installs or runs a root command. Packages are unsigned; a checksum is an integrity check, not an independent publisher signature.

## Tests and limitations

Run:

    SPLITIX_TEST_ENGINE=/usr/bin/sing-box go test -tags gtk3 ./...

The engine schema tests cover all six protocols. The traffic tests use generated test credentials and local servers for WireGuard, OpenVPN, Shadowsocks, Hysteria2 and TUIC; they verify HTTP/SOCKS5 forwarding, counters and process cleanup. No private real-world VPN credentials are required. OpenConnect real authentication/forwarding, third-party provider interoperability, live privileged per-app TUN forwarding, leak prevention and wider distribution compatibility remain unverified. The upstream license and non-commercial testing scope still apply.

## OpenVPN login retry compatibility

Standard `auth-retry interact` profiles are imported without manual editing.
The saved profile retains `interact`, while the unattended sing-box runtime
uses `none` for that mode. A failed GUI Connect can open the OpenVPN login
editor; a network failure is not necessarily an authentication failure.
Save corrected credentials and connect again. No automatic repeated login,
interactive engine challenge API, OTP/SSO, or weakening of TLS checks is added.
The `none` and `nointeract` policies retain their existing behavior.

## Encrypted inline OpenVPN client keys

Importing an encrypted `<key>` block requires the separate private key
passphrase (not necessarily the VPN login password) and explicit consent to
save the unlocked key in the local Splitix profile. The original .ovpn remains
unchanged. The passphrase is removed from the import wrapper, delivered to the
system OpenSSL process using an anonymous pipe, and is not stored in the
profile by this importer. The unlocked key is stored like any other inline
private key; this is not encrypted-at-rest key storage. Protect local profiles
and exports accordingly. Wrong/missing passphrases fail without disabling TLS
certificate validation. External askpass files, PKCS#12, scripts, and hardware
key providers are not added. OpenSSL must be installed.


## Private OpenVPN connection health

OpenVPN connection readiness now requires the endpoint's authenticated tunnel-established event and both local proxy listeners. All Connect modes and the periodic monitor use this criterion for OpenVPN; Internet HTTPS and public DNS availability are not connection requirements. OpenVPN profile ping is unmeasured unless a future private target is configured. Other protocols retain existing health checks. Raw engine logs are consumed in memory, not written to a log file. This adapter was tested for this release against sing-box 1.14.8; future engine log formats may require adaptation. The existing Connected status and cleanup are preserved. DNS configuration is unchanged; pushed DNS support is separate. Real-time detection of a silent remote failure depends on OpenVPN control-channel/keepalive events.
