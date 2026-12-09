# Changelog

## Unreleased

- Switch live transfer speeds between bytes/s and decimal bits/s in the traffic panel. Cumulative totals stay in bytes; switching the display does not change proxy or routing settings.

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
