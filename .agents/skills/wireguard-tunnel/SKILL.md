---
name: wireguard-tunnel
description: Use when implementing or changing LinkOn Client WireGuard userspace tunnels, direct UDP or wstunnel WebSocket transport, profile config/.json bundle parsing, or OS TUN/routing/DNS setup.
---

# LinkOn Client WireGuard & Transport Changes

1. Read `.agents/rules/wireguard-and-platform.md` and `.agents/rules/secure-development.md`.
2. Inspect the relevant files in `internal/tunnel/`, `internal/transport/`, `internal/config/`,
   `internal/platform/`, and their matching tests in `tests/` before editing.
3. Preserve both transport modes (`direct` UDP and `wstunnel` v10 WebSocket with
   `path_prefix`, keepalive, and exponential-backoff reconnection) and both config
   import formats (standard WireGuard `.conf` and LinkOn server `.json` bundles).
4. Keep WireGuard `PrivateKey` and `PresharedKey` out of logs, error strings, and UI responses;
   maintain `0600` permissions on stored profiles and logs.
5. Keep OS-specific TUN, route, DNS, and privilege logic isolated in
   `internal/platform/net_{linux,darwin,windows}.go` without breaking `CGO_ENABLED=0`
   cross-compilation for Linux and Windows.
6. Ensure clean teardown of TUN interfaces, routes, and transport goroutines on disconnect,
   errors, and `SIGINT`/`SIGTERM`.
7. Validate with `go vet ./...` and `go test -race -v ./...`, and report what was validated.
