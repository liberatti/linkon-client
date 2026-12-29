---
name: desktop-ui-tray
description: Use when implementing or changing LinkOn Client's embedded local Web UI, loopback HTTP API, native window/webview launchers, system tray menu, or embedded tray icons.
---

# LinkOn Client Desktop UI & Systray Changes

1. Read `.agents/rules/project-overview.md` and `.agents/rules/secure-development.md`.
2. Inspect the relevant files in `internal/ui/` (`server.go`, `static/index.html`,
   `window_{linux,darwin,windows}.go`), `internal/tray/tray.go`, `assets/icons/`,
   and `tests/ui_test.go` before editing.
3. Keep `internal/ui/server.go` bound exclusively to loopback (`127.0.0.1`) and ensure
   every API response (`ProfileView`, status, logs) remains free of WireGuard secrets
   (`PrivateKey`, `PresharedKey`).
4. Keep the embedded Web UI (`internal/ui/static/index.html`) self-contained (no external
   CDN dependencies or frontend build step) and synchronized with the JSON endpoints in
   `internal/ui/server.go`.
5. Keep tray state icons (`connected`, `connecting`, `disconnected`, `error` in
   `assets/icons/`), menu updates, and profile-change callbacks synchronized between
   `internal/tray/` and `internal/ui/`.
6. Preserve OS-specific windowing (`go-webview2` on Windows, native/browser launchers on
   Linux/macOS) without breaking `CGO_ENABLED=0` builds on Linux and Windows.
7. Validate with `go vet ./...` and `go test -race -v ./...`, and report what was validated.
