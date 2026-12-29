# Copilot Instructions for `testssl-rs`

Follow [`AGENTS.md`](../AGENTS.md) as the authoritative runbook for repository layout, exact build/test commands, CI exit-code and JSON/NDJSON/CSV contracts, secret-redaction rules, safe vulnerability-probe boundaries, classical-only scope (no PQC), and when to defer to legacy `testssl.sh`.

Quick checks before finishing any change:
- `cargo test --workspace` (expect 0 failures, 0 warnings)
- `cargo check -p tls-scanner --no-default-features`
- `cargo build --release -p tls-audit-cli -p tls-tui`
- Never add `ratatui`/`crossterm` to `tls-wire`, `tls-scanner`, or `tls-audit-cli`.
- Never enable `--phone-out`, `--mx-scan`, or `--opossum` without explicit authorization.
