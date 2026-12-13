# Splitix for Linux — 0.3.4

A native Linux adaptation of Byp, retaining its visual routing interface and embedded Xray core. Original Byp copyright and Business Source License 1.1 remain applicable (see LICENSE and upstream README). This is a development/testing build, not a verified production release. Obtain any required permission before distribution; do not imply that changing the name changes the license. sing-box is a separately installed distribution dependency.

## Install on CachyOS / Arch Linux

Install the local .pkg.tar.zst from the releases directory using pacman -U as an administrator in your own terminal. The package declares sing-box >= 1.14, GTK3, WebKitGTK 4.1, Polkit, iproute2, nftables and OpenSSL. A working desktop Polkit authentication agent is needed for graphical TUN authorization. Launch Splitix from the application menu or run splitix. Do not run the graphical application as root.

## Multi-Proxy Manager (0.3.2)

The Proxies tab starts additional saved profiles without replacing the primary connection. Each extra profile runs in a separate unprivileged sing-box process and owns independent loopback SOCKS5 and HTTP listeners. The primary profile keeps its configured ports (defaults: SOCKS5 10808 and HTTP 10809); additional ports are allocated as free adjacent pairs, normally 10810/10811 for the first extra profile. A port is rechecked by the engine before binding.

In Split Tunnel, each active proxy appears as a separate routing destination alongside Direct. Set the system default route and individual application routes independently. When TUN is already active, starting another proxy does not silently reconfigure its live route table; reconnect TUN to apply newly added or changed destinations. A proxy cannot be stopped while saved system/application rules still reference it; reassign those routes first. Extra sessions are stopped on application shutdown. If an engine exits unexpectedly, the session is removed from the running list and a log message indicates that saved routes need reassignment.

Additional profiles are currently supported on Linux only. Existing Xray share-link profiles are converted to the supported sing-box outbound subset; unsupported or security-sensitive settings are rejected. This feature has unit/configuration coverage but live multi-upstream TUN forwarding on the user's real network must be tested before treating it as production-validated.

Xray VLESS/VMess profiles from libxray may use flattened settings fields instead of vnext/users; both representations are supported. Xray network raw is treated as the default TCP transport. For REALITY, legacy publicKey and modern password public-key fields are accepted only when they decode to a valid 32-byte key; the key is normalized to sing-box raw URL-safe Base64.

## Split Tunnel gateway layout (0.3.4)

The visual canvas separates traffic sources from destinations: My System and configured applications stay in the left column. Only active proxy sessions are shown in the right-hand Gateways column beside Direct. Direct remains pinned at the bottom; multiple active proxy gateways occupy the scrollable area above it. The gateway list receives immediate proxy:list events, with a periodic refresh as a fallback. Saved routes pointing at a stopped proxy remain unchanged and are shown as an amber Proxy offline badge; the UI does not silently reroute traffic.

## Operating modes

- Core: local proxy listeners, no changes to system routes. Native profiles require protocol-aware readiness checks.
- Proxy (default local behavior): verified HTTP/SOCKS5 proxy on loopback only; no desktop settings or TUN changes. Configure each desired app manually.
- TUN: Xray or the unprivileged native sing-box engine provides a local SOCKS5 upstream to the existing Linux routing helper.
- Upstream: Linux sing-box TUN routing through a configured external SOCKS5 upstream.
- Visual app rules: All, whitelist, blacklist. Application path/name matching and /proc-based running application discovery. Reconnect after changing routing settings.
- Optional System Proxy mode, selected separately with explicit UI confirmation, manages supported GNOME/KDE settings; Hyprland applications may need explicit proxy environment variables or browser flags. There is no persistent kill switch.

TUN requires the installed root-owned network helper and interactive administrator authorization. The helper accepts validated routing requests, not arbitrary sing-box config or shell commands. It supervises the sing-box child process and attempts normal cleanup on disconnect and control-pipe closure. Do not use concurrently with another VPN until conflicts have been assessed.

## Build and tests

Run bash packaging/build-linux.sh from the source directory. Use Go, Node.js/npm, GTK3 and WebKitGTK 4.1 development packages. The build uses the gtk3 tag. If an engine binary is available, set SPLITIX_TEST_ENGINE to its absolute path for sing-box configuration validation.

Verified on CachyOS: native Go/React production build; all Go tests; local end-to-end HTTP and SOCKS5 through Xray; Linux process/socket-owner detection; sing-box 1.14.7 check for all routing modes; Wayland/Hyprland application window launch and clean exit.

Not verified: live privileged TUN routing, external proxy server connections, UDP gaming, Wine/Proton process matching, DNS leak prevention, full IPv6 handling, crash recovery under SIGKILL, simultaneous VPN compatibility, and performance benchmarks. DNS interception applies only to captured DNS packets and does not guarantee leak prevention. The secondary DNS preference is not currently used by the sing-box config. An earlier kernel mismatch prevented TUN creation; after reboot, isolated sing-box TUN startup and cleanup passed. Administrator installation and live routing tests are required before considering this build stable.

## Development artifacts

- bin/splitix: desktop executable
- bin/splitix-net-helper: privileged helper, to be installed via package
- internal/linuxtun: request validation, sing-box config and socket-owner detection
- internal/tun/tun_linux.go: GUI-side process lifecycle
- packaging/arch: package template, desktop entry and authorization policy

## Connection health and recovery
- OpenVPN 0.3.1 uses authenticated tunnel-established events plus both local proxy listeners before reporting success, before/after TUN activation and during periodic monitoring. It does not depend on public Internet or public DNS. Silent remote failures depend on control-channel/keepalive events. Other protocols retain the existing checks below.
- For other applicable profiles and external SOCKS5 upstream, require real HTTPS connectivity via SOCKS5 before TUN activation.
- Roll back TUN if the post-activation proxy check fails.
- Monitor upstream health every 15 seconds and disconnect after two consecutive failed checks. Each check can take up to 24 seconds. Direct routing resumes after disconnection. This is not leak protection or a persistent kill switch.
- Probe targets: Cloudflare connectivity endpoint and example.com.
- Unit tests cover rejected SOCKS greetings without successful forwarding and canceled probes. Privileged live routing remains to be verified with a working profile.

## Improved health checks
- Parallel HTTPS connectivity checks across three endpoints, with verified HTTPS through the same SOCKS5 proxy.
- A bounded curl fallback on Linux if the Go HTTP transport fails; no direct fallback or disabled TLS verification.
- Increased the overall health-check timeout to 24 seconds and retain diagnostic error details.
- Tested three fresh starts of the embedded Xray core against the current local profile; all three updated preflight checks succeeded.
- No privileged live TUN activation was performed for this build; validate after package installation.

## Desktop System Proxy
- Enables Proxy mode in the desktop app without TUN or administrator authorization.
- Validates HTTPS over the configured local HTTP proxy before applying user-scoped GNOME/KDE settings.
- Saves a private recovery journal and restores previously configured values on disconnect or next startup after a crash. It avoids overwriting settings changed by other applications.
- The GUI displays local HTTP/HTTPS and SOCKS5 endpoints plus an explicit environment command for compatible apps on Hyprland. Some apps ignore desktop settings and need manual configuration or relaunch.
- Verified in an isolated D-Bus/config environment: GNOME/KDE enable/restore round-trip, preservation of externally modified settings, real-profile HTTPS connectivity, and complete Connect/Disconnect lifecycle without TUN.

## Local Proxy separated from System Proxy
- The existing saved proxy mode now means local-only HTTP/SOCKS5. The separate system_proxy mode requires an explicit UI selection and confirmation; it is not included in the ordinary dashboard mode cycle.
- Starting or switching to local Proxy restores any previous Splitix-owned desktop settings without creating new desktop proxy settings. No TUN is started.
- Local Proxy verifies actual HTTP connectivity and monitors the same endpoint for non-OpenVPN profiles; OpenVPN uses its tunnel-specific readiness policy. Native Core also requires readiness.
- Integration test using the current real profile and isolated D-Bus/config storage passed: Local Proxy left GNOME/KDE settings unchanged, explicit System Proxy activated them, switching back restored the baseline, and Disconnect preserved it.
- Existing browser and application proxy preferences are not modified; apps that independently point to Splitix continue to use its local listeners.

## 0.2.1 — branding
- Dashboard Connect button uses the canonical Splitix icon with idle, connecting and connected visual states.
- Removed pre-release labels from current application UI and release metadata. This naming change is not a claim of completed production validation.

## 0.2.2 — Connect glow
- Centered circular glow with a fully transparent outer edge removes rectangular background artifacts. Existing connection states and network behavior are unchanged.

## 0.2.3 — Project links
- Sidebar GitHub tooltip and repository link use the Splitix project identity. Bug reporting uses the same repository constants. Upstream attribution remains intact.

## 0.3.0 — Native protocol engine and updates

See [docs/PROTOCOLS.md](docs/PROTOCOLS.md) for import formats, actual test coverage, and limitations. GitHub updates are downloaded and verified in a private cache; use pacman manually to install.

## 0.3.1 — OpenVPN import compatibility
- Added TLS groups, certificate policy and inline PEM normalization, quoted arguments, multiple remotes and connection blocks, common transport and VPN routing options. Unsupported directives report line numbers. No scripts, external credential paths or root operations are permitted.
- OpenVPN imports with real generated certificates passed HTTP/SOCKS5 forwarding over both TCP and UDP against local servers; schema and rejection tests also passed with sing-box 1.14.8. No third-party VPN credentials or host route changes were used in these local tests.
- Added user-confirmed OpenVPN login correction for auth-retry interact profiles and separate passphrase unlocking of encrypted inline PEM client keys using OpenSSL. Unlocked-key storage requires explicit consent; it is not encrypted-at-rest storage.
- Private-only TCP and UDP tunnel tests, internal HTTP/SOCKS5 forwarding and rejection of incorrect VPN credentials passed on sing-box 1.14.8. Public Internet is no longer a requirement for OpenVPN connection health.
- A live internal SSH banner was reached via local SOCKS5. Live privileged per-app TUN forwarding remains unverified. For SSH-only routing use a Direct default plus an SSH executable VPN rule; disable Direct local network if private ranges must go through the tunnel. See README and docs/PROTOCOLS.md for DNS limitations.
