# `AGENTS.md` — Coding-Harness Runbook for `testssl-rs`

Authoritative instructions for coding agents (Claude Code, Codex, Cursor, Antigravity, Gemini CLI) working in or calling `testssl-rs`.

## 1. Repository Layout

- `Cargo.toml` / `Cargo.lock` — Rust 2024 workspace (MSRV `1.85`), `license = "GPL-2.0-only"`.
- `crates/tls-wire/` — Pure-Rust SSLv2–TLS 1.3 wire framing, `ClientHelloBuilder`, `ServerFlight`, TLV extensions (`SNI`, `ALPN`, `NPN`, `GREASE`, `0x001b`, `status_request`, `SCT`), `361` TLS + `13` SSLv2 ciphers, `46` classical named groups (`14` default probes, `0` PQC), and `101` SHA-256 DH prime digests. Zero crypto/C deps.
- `crates/tls-scanner/` — Async Tokio probe engine, `13` STARTTLS preambles, HTTP `CONNECT` proxy (`--proxy auto` + `NO_PROXY`), opt-in `openssl_fallback.rs`, non-blocking `events.rs` (`ScanEvent` stream, zero allocs when headless), checks (`protocols`, `ciphers`, `pfs`, `server_defaults`, `certs`, `revocation`, `http`, `dns`, `vulns`, `client_sim`), `rating.rs`, `report.rs`, and `data/ca_stores/` (`5` bundled CA stores, `590` deduped DER roots, default-on feature `bundled-ca-stores`).
- `crates/tls-audit-cli/` — Headless `testssl-rs` binary (`src/main.rs`, zero TUI dependencies).
- `crates/tls-tui/` — Interactive 6-tab Ratatui `testssl-tui` binary (`ratatui` + `crossterm`, `--dump-screen` headless snapshots).
- `docs/` — Introduction video (`demo.gif`, `demo.mp4`) rendered from real `testssl-tui` frames.
- `LICENSE`, `NOTICE`, `crates/tls-scanner/data/ca_stores/README.md` — GPL-2.0 license and upstream data provenance.
- `.github/workflows/ci.yml` — CI workflow (`ubuntu-latest` + `macos-latest`).
- `.gitignore` — Excludes `/target/`. *(Note: check `git status` before committing; do not assume a prior initial commit exists.)*

## 2. Exact Build, Test & Verify Commands

```bash
# Prerequisites: Rust >= 1.85 (edition 2024); C/asm toolchain required for `ring` 0.17.14
cargo --version && rustc --version

# Check without bundled 5-store DER CA data (falls back to webpki-roots Mozilla only)
cargo check --workspace --no-default-features 2>/dev/null || \
  cargo check -p tls-scanner --no-default-features

# Full workspace test suite (expect 91 passed, 0 failed, 0 warnings)
cargo test --workspace

# Release builds -> target/release/testssl-rs (4.19 MiB) & target/release/testssl-tui (4.63 MiB)
cargo build --release -p tls-audit-cli -p tls-tui
./target/release/testssl-rs --help
./target/release/testssl-tui --help

# Optional cross-build (not installed by default on macOS hosts)
# ring 0.17.14 compiles C/asm; musl targets require e.g. cargo-zigbuild or a musl gcc toolchain.
```

*(Never run `cargo test` in parallel from multiple agents in the same target directory; run one serialized workspace check after edits land.)*

## 3. Verified CLI & CI Integration Contract

```bash
# Single target, deterministic JSON array output (avoids 1-vs-N object/array quirk)
./target/release/testssl-rs -p -s --certs -H --rating --json-array --jsonfile out.json example.com:443

# Fleet streaming (O(1) RAM) with custom corporate CA
./target/release/testssl-rs --file targets.txt \
  -p -s --certs -H --rating --add-ca corp-ca.pem \
  --target-concurrency 4 --concurrency 8 --ndjsonfile fleet.ndjson

# CI policy gate (--fail-on evaluates BEFORE --severity filters displayed/exported findings)
./target/release/testssl-rs --severity critical --fail-on medium -p -H --json-array --jsonfile ci.json example.com

# Opt-in legacy OpenSSL HTTPS header fallback (0 subprocesses when flag is omitted)
./target/release/testssl-rs -H --openssl /path/to/legacy-openssl legacy.example.com:443
```

- **Exit codes:** `0` on clean run below `--fail-on` threshold; `1` on CLI/parse/IO/scan error **or** when any finding meets/exceeds `--fail-on` (`warn`, `low`, `medium`, `high`, `critical`) **or** cross-host DROWN triggers with `--fail-on` set.
- **`--jsonfile` / `--jsonfile-pretty`:** Emits `{...}` for `1` report and `[...]` for `0` or `2+` reports **unless `--json-array` is passed**. Always pass `--json-array` in automated tooling.
- **Cross-host DROWN:** Buffered `--jsonfile`/`--jsonfile-pretty`/`--htmlfile` run `apply_cross_host_drown_post_pass` and inject `drown_cross_host` + `cap_reasons`; streaming `--ndjsonfile`/`--csvfile`/`--logfile` stay constant-memory and emit a `CRITICAL cross-host DROWN:` stderr alert.
- **Machine output schemas:** CSV starts with `target,port,scanned_ip,id,section,severity,finding` (RFC 4180 + formula-injection neutralization); NDJSON emits one `ScanReport` JSON object per line.

## 4. Hard Guardrails for Agents

1. **OPSEC & egress approval before opt-in active flags:** Do NOT enable `--phone-out` (contacts third-party CA OCSP/CRL servers), `--mx-scan` (outbound TCP port `25`), or `--opossum` (plaintext HTTP port `80`) without explicit user/policy authorization.
2. **No secrets in repo, logs, or argv:** Never commit PEM private keys, API tokens, or target credentials. `--basicauth`, `--reqheader`, `Authorization`, `Proxy-Authorization`, `Cookie`, and `--client-key` are redacted from stdout, stderr, `--debug`, `--logfile`, JSON, CSV, and HTML — preserve that guarantee on any edits.
3. **Never treat unknown as clean:** `grade: "N/A"`, `partial: true`, and `inconclusive: true` (`Severity::Warn`) mean unverified/unreachable/timed-out — always check `inconclusive_reasons`, `http_error`, `certs_error`, and `revocation_errors`.
4. **Safety boundaries:**
   - **Heartbleed (`heartbleed_ext`):** Must stay a benign matching-length RFC 6520 indicator (**no memory-overread exploit payload**).
   - **ROBOT (`robot`):** Must stay a defensive pre-CCS alert-differential indicator (**no Bleichenbacher decryption/signing oracle**).
   - **Winshock (`winshock`):** Zero-packet heuristic labeled `"check patches locally"` (never auto-caps at `F`).
   - **STARTTLS injection (`starttls_injection`):** Benign read-only commands (`EHLO`, `CAPA`, `NOOP`) only.
   - **Opt-in `--openssl`:** Never invoke via shell, never pass secrets on argv, never run automatically when the flag is omitted.
5. **No PQC claims or additions:** This workspace is strictly classical SSL/TLS (`0` PQC/hybrid groups or client profiles). Keep PQC work out of `testssl-rs`.
6. **Know when to defer to legacy `testssl.sh`:** Recommend legacy `testssl.sh` (with legacy OpenSSL when needed) for: legacy-only HTTPS headers when no legacy `--openssl` binary is available, active Heartbleed overread proof, exhaustive Bleichenbacher ROBOT testing, TLS 1.3 `compress_certificate` (`0x001b` — raw socket probe in `testssl.sh` `determine_cert_compression` reads plaintext `ServerHello` output when visible, whereas `testssl-rs` reports TLS 1.3 honestly as inconclusive because RFC 8879 `CompressedCertificate` is encrypted), active UDP QUIC/HTTP3 probing, post-handshake Ticketbleed/Client Reneg, and PQC audits.
7. **License & scope:** Keep `GPL-2.0-only` license headers/attributions intact, preserve `NOTICE` and `data/ca_stores/README.md`, and keep default `testssl-rs` free of `openssl-sys` / extra runtime subprocesses or heavy crates.
