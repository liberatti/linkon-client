---
trigger: always_on
---

# LinkOn Client project overview and validation

## Technology

- Domain: Cross-platform desktop/tray and CLI client (`Linux`, `macOS`, `Windows`) for LinkOn WireGuard® servers, supporting userspace `wireguard-go` TUN interfaces and hybrid direct UDP + native WebSocket (`wstunnel` v10) transport in a single binary.
- Language & Runtime: Go (`go.mod`), using `golang.zx2c4.com/wireguard`, `gorilla/websocket`, `fyne.io/systray`, `github.com/jchv/go-webview2` (Windows), and `golang.org/x/sys`.
- UI & Assets: Embedded local loopback Web UI (`internal/ui/static/index.html`) and tray state icons (`assets/icons/`) bundled via `go:embed`.
- Packaging: `Makefile`, `Dockerfile` + `docker-compose.yml` (cross-compiling Linux and Windows targets with embedded `wintun.dll`), and `.goreleaser.yaml`.

## Project Layout

- `cmd/linkon-client/` — Entrypoint (default systray app + CLI subcommands: `tray`, `ui`, `up`, `down`, `status`, `import`, `profiles`, `version`).
- `internal/config/` — WireGuard `.conf` parser, LinkOn `.json` bundle importer, and profile store (`0600`).
- `internal/transport/` — Direct UDP and native `wstunnel` v10 WebSocket-to-UDP bridge with exponential backoff.
- `internal/tunnel/` — `wireguard-go` engine, UAPI configuration, handshake and RX/TX stats monitoring.
- `internal/platform/` — OS-specific TUN, routing, DNS, privilege, autostart (`_linux`, `_darwin`, `_windows`), and embedded `wintun` DLLs.
- `internal/tray/` — System tray menu, state icons, and notifications (`fyne.io/systray`).
- `internal/ui/` — Loopback-only HTTP server (`127.0.0.1`), secret-free JSON API, embedded `static/index.html`, and native window launchers (`_linux`, `_darwin`, `_windows`).
- `tests/` — Unit and integration tests covering `config`, `platform`, `transport`, `tunnel`, and `ui`.

Check `go.mod` and `Makefile` for current versions and targets. Do not assume features from newer upstream releases are supported.

## Validation

- For Go code changes, run `make vet` (`go vet ./...`) and `make test` (`go test -race -v ./...`).
- For build, build-tag, or packaging changes, run `make build` (or the relevant cross-compilation check such as `GOOS=windows GOARCH=amd64 go build ./...` / `GOOS=linux GOARCH=amd64 go build ./...`).
- For `Dockerfile` or `docker-compose.yml` changes, validate the Docker build when the environment allows it. State any check that could not be performed.
- Prefer focused tests in `tests/` and preserve existing behavior. Do not add dependencies or tooling unless the task requires it.

Follow `wireguard-and-platform.md` for tunnel/transport/OS changes and `secure-development.md` for security-sensitive changes.
