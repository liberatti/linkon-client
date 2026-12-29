---
trigger: always_on
---

# WireGuard, Hybrid Transport, and Cross-Platform Discipline

## WireGuard Engine & Hybrid Transport

- Tunnel lifecycle runs in userspace via `wireguard-go` (`internal/tunnel/engine.go`), configured through UAPI and monitored for handshake status and RX/TX traffic.
- Preserve both transport modes in `internal/transport/`:
  - `direct` (`direct.go`): standard UDP connection to the peer `Endpoint`.
  - `wstunnel` (`wstunnel.go`): native Go WebSocket (`wstunnel` v10) ↔ UDP bridge over `ws://`/`wss://` with configurable `path_prefix`, ping/pong keepalive, and exponential-backoff reconnection.
- Preserve compatibility in `internal/config/` with both standard WireGuard `.conf` files and LinkOn server `.json` bundles (`GET /api/peer/<id>/config?mode=wstunnel|direct&format=json`).

## Cross-Platform & Build Tags

- Keep OS-specific networking, TUN, routing, DNS, privilege, autostart, and native window code strictly isolated behind Go file suffixes or `//go:build` constraints (`_linux.go`, `_darwin.go`, `_windows.go`) in `internal/platform/` and `internal/ui/`.
- Preserve `CGO_ENABLED=0` cross-compilation for `linux/amd64`, `linux/arm64`, `windows/amd64`, and `windows/arm64` (including `wintun.dll` embedding via `go:embed` in `internal/platform/wintun/`).
- Only macOS (`darwin`) requires `CGO_ENABLED=1` (for Cocoa/systray); do not introduce new CGO dependencies on Linux or Windows without explicit authorization.
- Keep `internal/tray/` and `internal/ui/` decoupled from tunnel internals by communicating through `config.Store` and `tunnel.Engine`.
