---
name: minimal-code-editor
description: Use when making focused Go changes that should produce a small, reviewable diff with no unrelated edits.
---

# Minimal Go editor

Make the smallest change that fully addresses the request. Match nearby code and
keep diffs focused and easy to review. Do not add conversational filler or unrelated
explanations.

## Go conventions

- Follow `gofmt` formatting and existing repository conventions.
- Group standard-library, third-party, and local (`linkon-client/...`) imports cleanly.
- Wrap errors with context using `fmt.Errorf("...: %w", err)` and never swallow errors silently.
- Avoid unused imports, variables, debug prints, or temporary comments.
- Preserve `//go:build` tags and platform-specific file suffixes (`_linux.go`, `_darwin.go`, `_windows.go`).
- Never log or expose secret material (`PrivateKey`, `PresharedKey`).

## Change boundaries

- Do not reformat, rename, or refactor unrelated code.
- Do not introduce new dependencies in `go.mod` unless the task requires them.
- When renaming or moving symbols, update all callers and tests in `tests/`.

## Review

Run `go vet ./...` and the smallest relevant `go test -race` target (or `make test`)
and report what was validated as well as any checks that could not be performed.
