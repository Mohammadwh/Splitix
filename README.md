<div align="center">
  <img src="frontend/public/splitix-icon.svg" width="100" height="100" alt="Splitix logo">
  <h1>Splitix</h1>
  <p><strong>Native Linux traffic routing, with visual per-application split tunneling.</strong></p>
  <p>Go · Wails · React · Xray · sing-box</p>
  <p>VLESS · VMess · Trojan · Shadowsocks · WireGuard · OpenVPN · OpenConnect · Hysteria2 · TUIC</p>
  <p><a href="https://github.com/Mohammadwh/Splitix/releases">Releases</a> · <a href="LINUX.md">Linux guide</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="LICENSE">License</a></p>
</div>

> **Development and non-commercial testing build.** Splitix is a Linux adaptation of [Byp](https://github.com/devlsam/Byp), not an official Byp release. The original Business Source License 1.1 remains applicable. See the [license and distribution notes](docs/DISTRIBUTION.md) before redistributing this project. A version number without a pre-release suffix does not imply production or security validation.

## Features

- Native Linux desktop UI with a visual application-to-VPN/direct routing canvas.
- Nine documented VPN/proxy protocols across embedded Xray and an unprivileged sing-box engine.
- Multi-Proxy Manager: run several saved profiles concurrently, each with its own loopback SOCKS5 and HTTP ports; starting or stopping an extra proxy does not replace the primary connection.
- Multi-Proxy conversion compatibility for both traditional Xray VLESS/VMess outbounds and libxray flattened share-link output, including modern REALITY public-key fields and the raw TCP alias.
- Route each application or the system default to a specific active proxy or Direct, with separate visual gateways in Split Tunnel.
- Split Tunnel canvas keeps system/apps on the left and active proxy gateways plus Direct on the right; gateway state updates immediately when proxy sessions start or stop.
- OpenVPN for private/organizational networks: authenticated tunnel readiness does not require public Internet or public DNS access.
- Enhanced .ovpn import, encrypted inline client-key unlocking, and user-confirmed login correction.
- File, share-link and native JSON import; see [protocol compatibility](docs/PROTOCOLS.md).
- GitHub release checks and checksum-verified Arch package downloads; installation requires explicit user action.
- Local HTTP and SOCKS5 proxy on loopback; no automatic desktop-wide changes in ordinary Proxy mode.
- Optional, separately selected System Proxy for supported GNOME/KDE applications.
- Linux TUN and external SOCKS5 Upstream modes through sing-box.
- App selection by executable name/path and running-process discovery.
- Protocol-aware connection health before and after TUN activation, with monitoring and cleanup on repeated failures.
- A separate, administrator-authorized network helper; the GUI runs as a normal user.

## Supported VPN and proxy protocols

| Protocol | Engine | Import / connection format | Validation scope |
| --- | --- | --- | --- |
| **VLESS** | Xray | `vless://`, Xray outbound JSON, custom builder | Existing Xray path; parser and local-core tests |
| **VMess** | Xray | `vmess://`, Xray outbound JSON, custom builder | Existing Xray path; not every transport/provider tested |
| **Trojan** | Xray | `trojan://`, Xray outbound JSON, custom builder | Existing Xray path; parser and local-core tests |
| **Shadowsocks (SS)** | sing-box / Xray | `ss://` (supported SIP002/legacy forms), native or Xray outbound JSON | Local native HTTP/SOCKS5 forwarding tested |
| **WireGuard** | sing-box | Single-interface `.conf`, native endpoint JSON | Local HTTP/SOCKS5 forwarding tested |
| **OpenVPN (TCP/UDP)** | sing-box | Self-contained TLS `.ovpn`, native endpoint JSON; login and encrypted inline key support | Imported TCP/UDP profiles and private-only tunnels tested |
| **OpenConnect** | sing-box | HTTPS gateway, supported flavor, login, optional auth group; native JSON | Engine schema only; real authentication/traffic not verified |
| **Hysteria2** | sing-box | `hysteria2://`, `hy2://`, native outbound JSON | Local HTTP/SOCKS5 forwarding tested |
| **TUIC** | sing-box | `tuic://`, native outbound JSON | Local HTTP/SOCKS5 forwarding tested |

Shadowsocks is counted once even though both engines support it. External SOCKS5 is also available in **Upstream** mode; HTTP and SOCKS5 loopback listeners are local interfaces, not additional VPN protocols. Share-link subscriptions and compatible outbound JSON can contain supported profiles; arbitrary third-party full engine configurations and all protocol variants are not promised.

Native protocols require a sing-box build with their corresponding features (e.g. `with_wireguard`, `with_openvpn`, `with_openconnect`, `with_quic`). The tested engine for this release is **sing-box 1.14.8**. OpenVPN health-event parsing is version-dependent; other engine versions may need adaptation.

### OpenVPN for private networks

- Self-contained TLS profiles with inline CA/certificates/keys, multiple remotes, TCP/UDP, TLS groups, certificate-name/purpose verification and supported transport/routing directives.
- Supported encrypted inline PEM private keys can be unlocked using OpenSSL and a separate passphrase. The original .ovpn is unchanged; explicit consent is required to store the unlocked key locally. The passphrase is not stored by the importer. This is not encrypted-at-rest key storage.
- `auth-retry interact` profiles can be imported. Splitix permits user-confirmed login correction and reconnect, not automatic repeated login or full interactive engine challenge/MFA/SSO.
- Successful tunnel setup is confirmed by the authenticated OpenVPN engine event plus loopback listeners. Failure to reach a public website or public DNS alone does not disconnect OpenVPN.
- Tunnel readiness and internal service reachability are distinct. Destination DNS still uses the configured resolver, or the first imported resolver when available. Automatic use of server-pushed DNS is not implemented here.

External key files/scripts, TAP, active compression, unsupported security policies, and external Shadowsocks plugins are not executed. See the [detailed protocol guide](docs/PROTOCOLS.md) for precise import restrictions, limitations and test coverage.

## Download and install

The current release is **0.3.4** for **CachyOS / Arch Linux x86_64**. Native compilation and packaging have been verified on CachyOS. Other distributions have not been independently validated.

Download the `.pkg.tar.zst` and matching `.sha256` files from [Releases](https://github.com/Mohammadwh/Splitix/releases). In the download directory:

```bash
sha256sum -c splitix-0.3.4-1-x86_64.pkg.tar.zst.sha256
sudo pacman -U ./splitix-0.3.4-1-x86_64.pkg.tar.zst
splitix
```

The package depends on sing-box >= 1.14, GTK3, WebKitGTK 4.1, Polkit, iproute2, nftables, curl, OpenSSL and GNOME settings schemas. KDE integration is optional. TUN needs a working desktop Polkit authentication agent and kernel TUN support. Do not run Splitix itself as root. The checksum verifies file integrity, not publisher identity; these local packages are unsigned.

## Connection modes

| Mode | Behavior |
| --- | --- |
| **Proxy** | Local HTTP/SOCKS5 endpoints; only explicitly configured applications use them. |
| **System Proxy** | Opt-in desktop-wide GNOME/KDE proxy settings; restored on disconnect. |
| **Core** | Local listeners; native profiles require protocol-aware readiness checks. |
| **TUN** | Routes eligible user traffic through sing-box and applies per-app rules. |
| **Upstream** | TUN routes to a separately running SOCKS5 proxy. |

Default local endpoints are HTTP/HTTPS proxy `127.0.0.1:10809` and SOCKS5 `127.0.0.1:10808`. They can be changed in the app.

To use split tunneling, select TUN or Upstream, open **Split Tunnel**, add applications by executable or Running Apps, and connect them to VPN or Direct. The **My System** node determines the default route for other eligible traffic. Reconnect after editing rules. Not all Linux apps follow desktop proxy settings; use the local proxy explicitly or TUN where appropriate.

### Example: send SSH through a private VPN, keep other apps direct

Select TUN, set the My System/default route to Direct (whitelist), and add the actual SSH executable (for example `/usr/bin/ssh`) to VPN. Under Linux TUN → Routing options, disable **Direct local network** if private organization addresses must traverse the VPN; that rule otherwise takes precedence over application rules. Consider disabling **Intercept routed DNS** if the VPN has no public DNS access; choose a suitable resolver for applications that need private DNS. Reconnect after editing rules. This example describes the intended configuration, not a guarantee of verified live per-app routing. Proxy mode can also be used for applications explicitly configured to use the local SOCKS5 listener.

## Build from source

On a current Arch-based development system, install Go (version in `go.mod` or later compatible toolchain), Node.js, npm, GCC, Python 3, pkgconf, GTK3, WebKitGTK 4.1, base-devel, desktop-file-utils and OpenSSL. For optional engine configuration tests, install sing-box >= 1.14.

```bash
git clone https://github.com/Mohammadwh/Splitix.git
cd Splitix
bash packaging/build-linux.sh
```

The script compiles the React frontend, runs Go tests with the `gtk3` build tag, builds the GUI and network helper, gathers third-party notices and creates an Arch package under `../releases/`. It does not install the package or modify routes. The privileged helper must be installed via the package to use TUN.

For development tests:

```bash
(cd frontend && npm ci && npm run build)
go test -tags gtk3 ./...
SPLITIX_TEST_ENGINE=/usr/bin/sing-box go test -tags gtk3 ./internal/linuxtun ./internal/multiproxy
```

## Validation and limitations

In 0.3.2, Multi-Proxy runs additional profiles in independent sing-box processes with distinct local HTTP/SOCKS5 listeners. The default profile retains SOCKS5 10808 and HTTP 10809; extra port pairs are allocated from the next free ports (normally SOCKS5 10810 / HTTP 10811 because 10809 is already the primary HTTP listener). TUN can route individual apps or the default route to each active proxy or Direct. Extra proxies survive primary Connect/Disconnect changes during the app session and are stopped on application shutdown. Live multi-proxy routing through privileged TUN still requires device-level verification.

In 0.3.1, the OpenVPN importer supports additional TLS, certificate, remote, transport, routing and non-compressing framing options, plus encrypted inline client keys and user-confirmed login correction. Actual imported TCP and UDP profiles passed HTTP/SOCKS5 forwarding. Private-network-only local servers (rejecting every destination except an internal fixture) passed authenticated tunnel readiness and internal forwarding tests on sing-box 1.14.8, and a wrong-password fixture was rejected. A live organization-only profile was also able to reach an internal SSH service via the local SOCKS5 listener; user SSH authentication and live per-app TUN routing were not verified. No personal server details or credentials are included in this repository.

In 0.3.0, configuration validation passed for all six native protocols. HTTP and SOCKS5 end-to-end traffic, counters and cleanup passed against local test servers for WireGuard, OpenVPN, Hysteria2, TUIC and Shadowsocks. OpenConnect was configuration-validated only; real OpenConnect authentication and traffic still need testing. TUN and split routing reuse the existing helper but have not been independently validated end-to-end with each new protocol. See [protocol compatibility](docs/PROTOCOLS.md).

Local Xray HTTP/SOCKS5 traffic, real-profile HTTPS preflight, desktop proxy enable/restore in isolated settings, sing-box configuration checks and isolated TUN startup/cleanup have been tested. Full per-app routing on live networks, DNS/IPv6 leak prevention, simultaneous VPN compatibility, Wine/Proton behavior, forced-crash recovery and other distributions need further validation. This is not a persistent kill switch; failed connections may restore direct internet. No independent security audit has been completed.

Other connection policies may make HTTPS connectivity probes to Cloudflare, example.com and Google through the configured proxy. OpenVPN startup, periodic health monitoring and profile ping do not require or generate public HTTPS probes; OpenVPN ping is currently unmeasured. Profiles and credentials are stored locally; never attach your raw configuration or subscription URLs to issue reports. See [SECURITY.md](SECURITY.md).

## Credits and licensing

Splitix retains the original Byp code, attribution and [BUSL-1.1 license](LICENSE). Original project: [devlsam/Byp](https://github.com/devlsam/Byp), upstream base commit `157df5b`. The complete upstream history remains in the local development branch and original repository; this repository begins with a reviewed Linux snapshot to avoid carrying historical binaries and example credentials. [Original README](docs/upstream/README.md). Linux adaptation maintained by [Mohammadwh](https://github.com/Mohammadwh).

Xray-core (MPL-2.0), libxray (MIT), Wails (MIT), and other dependencies retain their own licenses. sing-box is a separately installed distribution dependency. See [third-party notices](docs/THIRD_PARTY.md) and [distribution notes](docs/DISTRIBUTION.md). Do not remove upstream attribution or claim unrestricted open-source rights.
