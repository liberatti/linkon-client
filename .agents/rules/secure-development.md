---
trigger: always_on
---

# Secure development

LinkOn Client manages WireGuard® private keys, OS network interfaces, routes, DNS, and a local Web UI. Apply these safeguards to new and modified code:

- Never commit or log WireGuard `PrivateKey`, `PresharedKey`, peer `.conf` files, or LinkOn bundle JSON secrets. Ensure `slog` entries and error messages never include secret material.
- Preserve restrictive filesystem permissions (`0600` for stored profiles and log files, `0700` for config directories).
- Keep UI API responses (`ProfileView` and other handlers in `internal/ui/server.go`) secret-free; never return `PrivateKey` or `PresharedKey` to the Web UI.
- Keep the local Web UI server bound exclusively to loopback (`127.0.0.1`). Validate all inputs, file paths, and URLs at API and CLI boundaries.
- Preserve TLS certificate verification on `wss://` (`wstunnel`) connections; never disable `InsecureSkipVerify` or weaken TLS defaults to make tests or connections pass.
- Avoid shell injection when invoking OS networking, file-picker, or autostart commands in `internal/platform/` and `internal/ui/`; pass explicit argument slices to `exec.Command` rather than interpolated shell strings.
- Treat changes to TUN creation, routing/DNS manipulation, privilege requirements (`CAP_NET_ADMIN`, `sudo`, Windows UAC/Wintun), and WireGuard UAPI configuration as high impact. Ensure routes and interfaces are cleaned up on disconnect and `SIGINT`/`SIGTERM`.
- Keep `go.mod` and `go.sum` consistent. Prefer standard library solutions and add third-party dependencies only when justified.

Do not make unrelated security refactors without authorization.
