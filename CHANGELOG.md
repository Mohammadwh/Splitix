# Changelog

## 0.3.4

- Clarified the Split Tunnel canvas layout: application/system sources remain on the left; only currently running proxy gateways are displayed in a dedicated right-hand Gateways column beside Direct.
- Pinned Direct to the bottom of the gateway column while active proxy gateways occupy a scrollable area above it.
- Increased gateway card width and added active count, protocol/primary label, and SOCKS5 port for easier identification.
- Added immediate frontend synchronization from the backend proxy:list event when additional proxies start or stop; the existing two-second refresh remains as a fallback.
- Replaced ambiguous Unavailable proxy badges with amber Proxy offline status and explanatory tooltips, without silently changing saved routing destinations.

## 0.3.3

- Fixed Multi-Proxy conversion for Xray VLESS/VMess profiles produced by libxray's flattened settings format (address, port, id, and related fields), while retaining traditional vnext/users support.
- Added support for Xray's raw TCP network alias by mapping it to sing-box's default TCP transport.
- Added compatibility for modern Xray REALITY realitySettings.password public-key encoding as well as legacy publicKey; validated and normalized the 32-byte key to sing-box raw URL-safe Base64.
- Added a regression fixture for flattened VLESS + REALITY and verified the converted configuration using sing-box 1.14.8.
- Verified conversion of the actual saved SECUNIFY-DIRECT profile and successful sing-box check.

## 0.3.2

- Added a dedicated Multi-Proxy Manager tab to start and stop additional saved profiles without replacing the primary connection.
- Each additional profile runs in its own sing-box process with independent loopback SOCKS5 and HTTP listeners; port pairs are allocated dynamically and checked for conflicts.
- Preserved the primary default listeners (SOCKS5 10808 / HTTP 10809); additional pairs start at the next free ports (normally 10810 / 10811).
- Extended Linux TUN routing to support multiple SOCKS5 upstreams, selectable per-app routes, and a selectable system default route to any active proxy or Direct.
- Prevent stopping an additional proxy while saved system/application routing rules still reference it; unavailable saved proxy references now fail with a clear error.
- Added cleanup detection for additional proxy processes that exit unexpectedly.
- Added tests for port allocation, route selection, and unavailable/still-referenced proxy handling.

## 0.3.1

- Extended OpenVPN import compatibility: TLS groups and certificate policies, inline certificate chains and fingerprints, multiple remotes, connection blocks, quoted arguments, BOM/CRLF, keepalive, MTU/MSS, and supported VPN routing/framing options.
- Added line-specific errors and validation for unsupported or security-sensitive settings.
- Verified actual imported OpenVPN profiles over TCP and UDP with HTTP/SOCKS5 forwarding and cleanup on local servers.
- Accept `auth-retry interact` imports and offer user-confirmed login correction/reconnect. No full interactive MFA/OTP/SSO.
- Unlock supported encrypted inline client keys via OpenSSL with a separate passphrase and explicit consent to local unlocked-key storage.
- Use authenticated OpenVPN tunnel-established events and local listeners for all startup/periodic health checks; public Internet/DNS is not required. Do not send public OpenVPN profile ping probes.
- Verify private-only TCP/UDP fixtures, internal HTTP/SOCKS5 forwarding, wrong-password rejection and readiness/cleanup using sing-box 1.14.8.
- Document all nine VPN/proxy protocols, connection modes, private-network routing and remaining limitations.

## 0.3.0

- Added a userspace sing-box backend for WireGuard, OpenVPN, OpenConnect, Hysteria2, TUIC and Shadowsocks, alongside Xray.
- Added OpenVPN/WireGuard file import, OpenConnect login form, share links and native JSON editing with bounded validation.
- Reused local proxy, optional system proxy and the existing per-app TUN helper for native profiles.
- Added native engine lifecycle, health checks, traffic counters and real active-profile latency checks.
- Added GitHub release checks, update notifications, SHA-256 verified downloads and explicit pacman installation instructions.
- Local HTTP/SOCKS5 traffic tests passed for five native protocols; OpenConnect passed schema validation only. Live privileged per-app routing remains unverified.

## 0.2.3

- Fixed the GitHub hover label, accessibility label and repository link to consistently identify Mohammadwh/Splitix.
- Centralized repository and issue-tracker links.

## 0.2.2

- Fixed the connected-logo glow: a circular gradient fades fully into the background.
- Prepared the Linux source repository and release documentation.

## 0.2.1

- Replaced the old Connect animation with the Splitix brand mark.
- Removed pre-release labels from the app UI and version metadata.

## 0.2.0 development iterations

- Added Linux process discovery, native GTK3/Wails build and embedded Xray local proxy.
- Added sing-box TUN, external SOCKS5 Upstream, a restricted Polkit helper and visual split routing.
- Added multi-endpoint HTTPS health checks and recovery.
- Added optional GNOME/KDE System Proxy with a settings recovery journal.
- Separated local Proxy from explicit System Proxy.

See [LINUX.md](LINUX.md) for limitations and testing details.
