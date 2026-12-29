# `testssl-rs` — Standalone Classical Rust Migration of `testssl.sh`

`testssl-rs` is a standalone, single-binary Rust migration of [`testssl/testssl.sh`](https://github.com/testssl/testssl.sh) (`3.3dev`, commit `e64c0d8`) built across three workspace crates (`tls-wire`, `tls-scanner`, `tls-audit-cli`).

- **License:** `GPL-2.0-only` (see `Cargo.toml`; note embedded root CA stores under `crates/tls-scanner/data/ca_stores/` carry their own upstream licenses — see [`data/ca_stores/README.md`](crates/tls-scanner/data/ca_stores/README.md)).
- **Scope:** Classical SSL/TLS auditing only (post-quantum cryptography is intentionally out of scope).

## Footprint, Build & Registries

| Metric | Value |
| :--- | :--- |
| Release binary (arm64 macOS, stripped) | **`4,341,760` B (`4.14 MiB`)**, **0 subprocesses** unless `--openssl` is passed |
| Dynamic OS libraries (`otool -L`) | **2 only**: `/usr/lib/libiconv.2.dylib`, `/usr/lib/libSystem.B.dylib` |
| Workspace test suite | **`86` passed, `0` failed, `0` warnings** (`tls-wire`: 21, `tls-scanner`: 60, `tls-audit-cli`: 5) |
| Cipher registry | **`361` TLS/SSLv3 + `13` SSLv2 = `374`** unique suites (`etc/cipher-mapping.txt` parity; `std` mode filters `is_default_probeable()` and chunks `<= 64` suites/ClientHello concurrently via `FuturesUnordered` to avoid F5 512B intolerance) |
| Named groups & DH primes | **`46`** classical named groups (`41` EC + `5` FFDHE, **0 PQC/hybrid**; `14` default probes) + **`101`** SHA-256-indexed common DH primes (`etc/common-primes.txt`, e.g., `weakdh` / `nginx` 1024-bit MODP) |
| Client simulations | **`166`** pure-classical TLS profiles (`etc/client-simulation.txt`, **0 PQC/hybrid**, 2 SSLv2-record profiles excluded; **`26`** default via `current`, all `166` via `--client-sim-all`) |
| Bundled CA trust stores | **`5`** stores (`Mozilla` 118, `Apple` 156, `Java` 106, `Linux` 148, `Microsoft` 553 — **`590` SHA-256-deduped DER roots**, `667.3 KiB`, default-on feature `bundled-ca-stores`) + `--add-ca` |
| STARTTLS preambles | **`13`** (`smtp`, `imap`, `pop3`, `ftp`, `postgres`, `xmpp`, `xmpp-server`, `ldap`, `lmtp`, `nntp`, `mysql`, `telnet`, `sieve`) |
| Crypto / cross-build note | Pure Rust networking/parsing **except `ring` `0.17.14`** (C/assembly crypto primitives; static `musl` cross-builds need a C/asm toolchain — this host has `aarch64-apple-darwin` installed only) |

## One-Stop Setup for Coding Agents (Claude Code, Codex, Antigravity & Other Harnesses)

See [`AGENTS.md`](AGENTS.md) for the full coding-harness runbook, guardrails, and architecture map. Quick copy-paste setup:

```bash
# 1. Build & verify (Rust >= 1.85; C/asm toolchain needed for ring 0.17.14)
cargo test --workspace
cargo check -p tls-scanner --no-default-features
cargo build --release -p tls-audit-cli

# 2. Scan with deterministic JSON array + CI gate (--fail-on runs BEFORE --severity)
./target/release/testssl-rs -p -s --certs -H --rating --json-array --jsonfile report.json example.com:443

# 3. Fleet streaming (O(1) RAM) & exit-code policy check
./target/release/testssl-rs --file targets.txt -p -s --certs -H --rating --ndjsonfile fleet.ndjson --fail-on high
```

**CI / agent parsing contract:** Exit `0` = passed below `--fail-on`; exit `1` = CLI/IO/scan error **or** finding `>= --fail-on` (or cross-host DROWN when `--fail-on` is set). Always pass `--json-array` when parsing `--jsonfile`/`--jsonfile-pretty`, and treat `grade: "N/A"`, `partial: true`, and `inconclusive: true` as **unknown** (inspect `inconclusive_reasons`, `http_error`, `certs_error`, `revocation_errors`).

**Optional MCP / tool-schema wrapper** *(wraps the `testssl-rs` CLI binary directly — no separate MCP daemon required)*:

```json
{
  "name": "testssl_rs_scan",
  "description": "Run classical SSL/TLS audit via testssl-rs CLI and return JSON array output. Confirm user authorization before setting phone_out, mx_scan, or opossum.",
  "input_schema": {
    "type": "object",
    "required": ["target"],
    "properties": {
      "target": { "type": "string", "description": "host[:port] or URL" },
      "std": { "type": "boolean", "default": true },
      "full_ciphers": { "type": "boolean", "default": false },
      "starttls": { "type": "string", "enum": ["none","smtp","imap","pop3","ftp","postgres","xmpp","xmpp-server","ldap","lmtp","nntp","mysql","telnet","sieve"] },
      "add_ca": { "type": "string", "description": "Custom CA PEM/DER file or dir" },
      "phone_out": { "type": "boolean", "default": false, "description": "Opt-in live CA OCSP/CRL fetches" },
      "mx_scan": { "type": "boolean", "default": false, "description": "Opt-in outbound TCP/25 MX STARTTLS scan" },
      "opossum": { "type": "boolean", "default": false, "description": "Opt-in port-80 Upgrade: TLS/1.0 probe" },
      "fail_on": { "type": "string", "enum": ["warn","low","medium","high","critical"] }
    }
  }
}
```

## Quick Start

```bash
# Run workspace tests / check without bundled CA stores / build release binary
cargo test --workspace
cargo check -p tls-scanner --no-default-features
cargo build --release -p tls-audit-cli

# Full default scan with JSON array, CSV, HTML, and ANSI-stripped log via -o/--outprefix
./target/release/testssl-rs -o out/example --json-array example.com:443

# Fast standard audit with custom corporate CA & streaming NDJSON fleet output
./target/release/testssl-rs --file targets.txt \
  -p -s --certs -H --rating --add-ca corp-root.pem \
  --target-concurrency 4 --concurrency 8 --ndjsonfile fleet.ndjson

# Opt-in live OCSP/CRL revocation, Opossum probe, extra BREACH paths, and all 166 clients
./target/release/testssl-rs --phone-out --opossum --breach-path /login --client-sim-all example.com

# Mutual TLS, custom headers (redacted from logs/reports), and opt-in legacy OpenSSL fallback
./target/release/testssl-rs -H --client-cert client.pem --client-key client.key \
  --basicauth user:pass --reqheader "X-Audit: 1" --openssl /path/to/legacy-openssl example.com

# Active MX STARTTLS port-25 scan & CI policy gate (evaluated BEFORE --severity output filter)
./target/release/testssl-rs --mx-scan --fail-on high example.com
./target/release/testssl-rs --severity critical --fail-on medium -p -H example.com
```

## CLI Reference (Matches `testssl-rs --help`)

| Flag | Purpose |
| :--- | :--- |
| `[TARGET]` / `--file <FILE>` | Single `host[:port]`/URL (default port `443`) or newline-delimited target file (`#` comments ignored) |
| `-p, --protocols` | Test SSLv2–TLS 1.3, ALPN, RFC 7507 `TLS_FALLBACK_SCSV`, downgrade sentinels |
| `--sslv2` / `--no-sslv2` | Include SSLv2/DROWN probe alone, or disable SSLv2 during `-p` / default scans |
| `-f, --ciphers` (`-E`, `--cipher-per-proto`) | Enumerate all `361` TLS suites + per-protocol server preference |
| `-s, --std` | Standard cipher category sweep (default-probeable suites, `<= 64`/ClientHello, concurrent `FuturesUnordered` chunks) |
| `--pfs` | Test Forward Secrecy, `14` default classical groups (`46` known), DHE bit size, and `101` common DH primes |
| `-S, --server-defaults` | TLS extensions (EMS, ETM, RenegInfo, OCSP-Ext, SCT-Ext, Ticket), NPN (`0x3374`), GREASE tolerance, honest `0x001b` cert-compression probe, pure-Rust TLS 1.2/1.3 session ID & ticket resumption, and certs |
| `-P, --server-preference` | Check server cipher preference |
| `-x, --single-cipher <SINGLE_CIPHER>` | Probe one cipher suite by hex ID (`0xXXXX`), IANA name, or OpenSSL name |
| `--show-each` | Include rejected cipher suites in cipher check output |
| `--certs` | X.509 chain, 5-store trust, hostname match, stapled OCSP DER TLV, Must-Staple DER, weak keys/sigs |
| `--add-ca <ADD_CA>` | Custom CA PEM/DER file(s) or directories (repeatable or comma-separated; parsed once, fail-fast) |
| `--client-cert <CERT>` / `--client-key <KEY>` | Mutual TLS client certificate + private key PEM files (must be passed together; key redacted from `Debug`/logs) |
| `--phone-out` | Opt-in live AIA OCSP & CRL revocation checks (off by default; SSRF-guarded, cached per fleet) |
| `-H, --headers` | HTTPS security headers & cookies (`1xx` skip, IPv6 `Host` bracketing, first-HSTS RFC 6797 §8.1, exact `Content-Encoding` tokens, `HPKP`/`-Report-Only`, RFC 9110 `Date` clock skew, passive `Alt-Svc: h3=`) |
| `--assume-http` | Attempt HTTP header check even on STARTTLS targets |
| `--breach-path <BREACH_PATH>` | Extra HTTPS path(s) for BREACH check (repeatable, max 3, leading `/`, no CR/LF; adds `Referer`) |
| `--sneaky` / `--user-agent <UA>` | Browser `User-Agent` preset or custom `User-Agent` (max 256 B, no CR/LF/control chars) |
| `--basicauth <USER:PASS>` | HTTP Basic Auth credentials (never logged, debug-printed, or serialized) |
| `--reqheader <"Name: Value">` | Custom HTTP request header (repeatable, max 8, max 1 KiB, rejects CR/LF & `Host`/`Connection`/`Content-Length`; auth/cookie values redacted) |
| `--opossum` | Opt-in Opossum (`CVE-2025-49812`) HTTP `Upgrade: TLS/1.0` probe on port `80` |
| `--caa` / `--mx` / `--mx-scan` | DNS CAA parent walk, DNS MX listing, or active port-25 SMTP STARTTLS scan (skips RFC 7505 null MX `0 .`); default scans also query DNS HTTPS RR (`SVCB`/`65`) and rDNS `PTR` when `--nodns normal` |
| `--nodns <normal\|min\|none>` | `normal` (all DNS), `min` (skip CAA/MX/HTTPS-RR/rDNS), or `none` (forbids hostname targets without `--ip <IP>` or `--proxy`) |
| `-U, --vulnerable` | Vulnerability suite (18 default checks incl. `winshock` heuristic, plus conditional `opossum`, `starttls_injection`, `drown_cross_host`) |
| `-c, --client-simulation` / `--client-sim-all` | Run `26` default `current` profiles or all **`166`** pure-classical client profiles |
| `--ids-friendly` | Gentle preset: caps `concurrency <= 2`, raises `delay_ms >= 250`, uses `std_ciphers_only` unless `-f`, skips aggressive vuln probes (`inconclusive: true`) |
| `--bugs` | Compact legacy-tolerant ClientHello mode (omits optional EMS/ETM/SCT/OCSP extensions, skips NPN/GREASE) |
| `--openssl <PATH>` | Strictly opt-in legacy OpenSSL CLI fallback binary for HTTPS headers when `rustls` fails (off by default; zero subprocesses without flag) |
| `--rating` | SSL Labs-style grade (`A+`–`F`, `T`, or `N/A`); rejected if passed with zero check flags |
| `-t, --starttls <PROTO>` / `--xmpphost <DOMAIN>` | STARTTLS preamble (`none` default; 13 protocols) and XMPP stream `to` domain override |
| `--ip <one\|all\|IP>` | Scan one resolved IP (with fallback), all IPs, or an explicit IP |
| `--proxy <host:port\|auto>` | Plaintext HTTP `CONNECT` proxy tunnel (`auto` reads `HTTPS_PROXY`/`ALL_PROXY`/`HTTP_PROXY` and honors `NO_PROXY`/`no_proxy`; rejects `https://` and `socks*://`) |
| `--servername <HOST>` | Override TLS SNI hostname |
| `--concurrency <N>` / `--target-concurrency <N>` | Per-target probe permits (`16`) and fleet target parallelism (`4`) |
| `--timeout-ms <MS>` / `--delay-ms <MS>` | Connect/read timeout (`4000`) and optional inter-probe delay (`0`) |
| `--jsonfile` / `--jsonfile-pretty` / `--json-array` | Pretty JSON output; `--json-array` forces `[...]` even for a single target |
| `--ndjsonfile` / `--csvfile` / `--htmlfile` / `--logfile` | Streaming O(1)-RAM NDJSON, streaming CSV (`target,port,scanned_ip` + formula neutralization), multi-target HTML, and ANSI-stripped streaming log |
| `-o, --outprefix <PREFIX>` *(alias `--oA`)* | Writes `<PREFIX>.{log,json,csv,html}` for any unspecified output path |
| `--severity <LEVEL>` | Output/export filter (`ok`, `info`, `warn`, `low`, `medium`, `high`, `critical`), applied **after** `--fail-on` |
| `--fail-on <SEVERITY>` | Exit non-zero if any finding meets/exceeds `warn`, `low`, `medium`, `high`, or `critical` |
| `--warnings <batch\|off>` | Stderr warning verbosity (`batch` default or `off`) |
| `--mapping <iana\|openssl>` | Primary cipher suite naming (`iana` default or `openssl`) |
| `--wide` / `--hints` / `--colorblind` | Wide cipher metadata, remediation hints, and blue/amber colorblind-safe ANSI palette |
| `--debug <0-6>` | Structured stderr diagnostics (secrets redacted) |
| `--color <auto\|always\|never>`, `-q, --quiet` | Terminal ANSI color control and quiet mode |

## Important Semantics, Privacy & Safety Notes

- **`--jsonfile` / `--jsonfile-pretty` 1-vs-N quirk:** Without `--json-array`, a single completed report writes a JSON object `{...}`, while `0` or `2+` reports write a JSON array `[...]`. Pass **`--json-array`** in CI scripts for a uniform array schema.
- **`--fail-on` vs `--severity`:** `--fail-on` always runs **before** `--severity` filters output/exports, so e.g. `--severity critical --fail-on medium` still exits `1` when a `MEDIUM` finding exists (even though it is hidden from display/export).
- **Cross-host DROWN (`drown_cross_host`):** Streaming outputs (`--ndjsonfile`, `--csvfile`, `--logfile`) stay constant-memory and emit a `CRITICAL cross-host DROWN:` stderr alert (plus trigger `--fail-on`), while buffered outputs (`--jsonfile`, `--jsonfile-pretty`, `--htmlfile`) run `apply_cross_host_drown_post_pass` and inject `drown_cross_host` + `cap_reasons` into the affected report(s).
- **Secret redaction:** `--basicauth`, `--reqheader`, `Authorization`, `Proxy-Authorization`, `Cookie`, and `--client-key` bytes are never printed in stdout, stderr, `--debug 3+`, `--logfile`, JSON, CSV, or HTML (verified with zero leaks).
- **Pure-Rust TLS 1.2/1.3 session resumption:** Uses `rustls 0.23.49` `ObservingSessionStore` (`session_id_resumption_supported`, `session_ticket_resumption_supported`) with zero OpenSSL deps. On TLS 1.3, post-Finished `NewSessionTicket` uses a `200ms` poll, which can report `false` on high-RTT links (e.g., `example.com` at ~`125ms` RTT).
- **Opt-in `--openssl <PATH>` fallback:** Disabled by default (`0` subprocesses without flag). When explicitly passed and `rustls` fails on HTTPS headers, invokes `<PATH>` directly (no shell, rejects leading-`-` hostnames and CR/LF, sends HTTP `GET /` on stdin only, `256 KiB` cap, bounded timeout). Note: macOS Homebrew OpenSSL `3.6.4` / `4.0.3` lacks SSLv3/RC4/legacy suites unless you supply a custom legacy OpenSSL `1.0.2`/`1.1.1` binary.
- **Privacy & egress flags:** `--phone-out` contacts third-party CA OCSP/CRL servers (SSRF-guarded: `http://`/`https://` only, blocks `localhost`, loopback, RFC 1918, CGNAT, link-local, ULA, unspecified/multicast pre- and post-DNS; `4s` timeout, `3` redirects, `10 MiB` CRL / `64 KiB` OCSP, fleet cache). `--mx-scan` connects outbound to TCP port `25`. `--opossum` connects to port `80` (proxy-safe via `CONNECT <host>:80`, `2s` timeout).
- **Safe/defensive vuln probes:** Heartbleed (`heartbleed_ext`) sends only a benign matching-length RFC 6520 heartbeat (**zero memory-overread exploit payload**). ROBOT (`robot`) is a pre-CCS alert-differential indicator (**zero Bleichenbacher oracle**). `winshock` is a zero-packet heuristic (`"check patches locally"`, never auto-caps at `F`). `starttls_injection` uses benign read-only commands (`EHLO`, `CAPA`, `NOOP`).
- **Inconclusive / `N/A` grading:** Unreachable hosts or targets with zero negotiated SSL/TLS protocols return grade **`N/A` (`0/100`)** with dependent checks marked `inconclusive: true` (`Severity::Warn`). Partial timeouts set `partial: true` and suppress misleading `"No TLS 1.2 or TLS 1.3 support"` caps. `--fail-on warn` catches inconclusive targets; `medium`/`high`/`critical` fire only on observed findings (plus hard errors).

## Verified Performance vs. Legacy `testssl.sh` (`3.3dev`, `e64c0d8`)

Measured sequentially on arm64 macOS (`/usr/bin/time -l`; legacy `testssl.sh` runs `/opt/homebrew/bin/openssl` OpenSSL `4.0.3` + `/bin/bash 3.2.57` with `-4 --ip one` on dual-stack hosts; `v5` is the current binary with concurrent `FuturesUnordered` `-s` chunking):

| Case | `testssl-rs` (`v5`) | `testssl-rs` (`v4`) | Pre-P0 `testssl-rs` (`v2`) | Legacy `testssl.sh` (`v2`) | Speedup / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Local `-p` (`A1`) | **`0.04s`** (`3.77 MB` RSS) | `0.06s` (`3.47 MB`) | `0.11s` (`3.20 MB`) | `14.58s` (`15.30 MB`) | Local loopback |
| Local core (`A2`) | `0.41s` (`7.31 MB` RSS) | **`0.23s`** (`6.95 MB`) | `0.27s` (`4.81 MB`) | `106.60s` (`15.41 MB`) | Local jitter; `+2.1–2.5 MB` RSS for 5 CA stores |
| `cloudflare.com` `-p` (`B3`) | `0.62s` (`10.61 MB` RSS) | **`0.48s`** (`10.47 MB`) | `0.52s` (`10.16 MB`) | `15.74s` (`19.58 MB`) | WAN jitter |
| `cloudflare.com` audit (`B4`) | **`2.40s`** (`14.05 MB` RSS, `0.04s` CPU) | `2.96s` (`13.91 MB`) | `0.96s` (`11.81 MB`) | `27.97s` (`22.50 MB`) | **`1.23×` vs `v4`**, **`~11.7×` vs `testssl.sh`**; **`24` ciphers** (vs `18` in `v2`) |
| `example.com` core (`B2`) | `14.92s` (`14.03 MB` RSS, `0.09s` CPU) | `13.77s` (`13.66 MB`) | `6.68s` (`12.25 MB`) | TIMEOUT `>180s` (Client Reneg) | **`24` ciphers**, `pfs=8`, `csim=26` |
| 2-host fleet parallel (`D2`) | **`4.59s`** (`14.38 MB` RSS, `0.09s` CPU) | `7.21s` (`13.47 MB`) | `2.67s` (`12.20 MB`) | `32.82s` (`22.41 MB`) | **`1.57×` vs `v4`**, **`~7.2×` vs `testssl.sh`** (`24`/`24` ciphers) |

## For Users & AI Agents: Where `testssl-rs` Helps, Where It Fails, and When to Use Legacy `testssl.sh`

**Now closed in `testssl-rs` `0.1.0` (`v5`):** `361` TLS + `13` SSLv2 ciphers, `46` classical named groups (`14` default probes), `101` common DH primes, `166` pure-classical client profiles (`--client-sim-all`), `5` bundled CA stores + `--add-ca`, opt-in `--phone-out` cached CRL/OCSP, `--mx-scan`, NPN (`0x3374`), GREASE, HPKP/`Date` clock skew/passive `Alt-Svc: h3=`, DNS HTTPS RR (`65`) & rDNS (`PTR`), pure-Rust TLS 1.2/1.3 session ID & ticket resumption, `--client-cert`/`--client-key` mTLS, `--xmpphost`, `--proxy auto` + `NO_PROXY`, `--bugs`, `-P`, `-x`, `--assume-http`, `--show-each`, opt-in `--openssl`, cross-host `DROWN`, `winshock` heuristic, opt-in `--opossum`, `starttls_injection`, and full CLI UX/output flags (`--severity`, `--fail-on`, `--warnings`, `--nodns`, `--sneaky`, `--user-agent`, `--basicauth`, `--reqheader`, `--ids-friendly`, `--mapping`, `--colorblind`, `--wide`, `--hints`, `--logfile`, `-o`/`--outprefix`, `--jsonfile-pretty`, `--json-array`, `--debug`).

| Still Deferred / Safe / Legacy-Only Area | `testssl-rs` (`0.1.0`) | Legacy `testssl.sh` (`3.3dev`) | Recommendation |
| :--- | :--- | :--- | :--- |
| Legacy-only HTTPS headers (TLS 1.0/1.1, CBC, RSA, DHE, RC4, 3DES, export) | Default `rustls` handles TLS 1.2/1.3 ECDHE+AEAD only; pass `--openssl <legacy-bin>` or see `http_error` | Uses bundled/custom legacy OpenSSL + raw sockets | **Use `--openssl <legacy-bin>` or legacy `testssl.sh`** |
| Active Heartbleed overread / exhaustive Bleichenbacher ROBOT | Safe/benign indicator probes only | Active Heartbleed payload (`18 <ver> 00 03 01 40 00`) & deeper ROBOT oracle | **Use legacy `testssl.sh`** for authorized exploitation proof |
| TLS 1.3 `compress_certificate` (`0x001b`) | Honest `inconclusive` (RFC 8879 `CompressedCertificate` msg `0x19` is encrypted; `rustls`/`ring` lacks codecs) | Raw TLS 1.3 `tls_sockets` probe (`determine_cert_compression`, `testssl.sh:8554-8595`) parsing `Certificate Compression Algorithm:` from `parse_tls_serverhello` output (returns `none` if absent) | **Use legacy `testssl.sh`** if testing `0x001b` directly |
| Active UDP QUIC/HTTP3 Initial probe | Passive `Alt-Svc: h3=` header only (no UDP QUIC stack) | Active QUIC/HTTP3 check (if tools available) | **Use legacy `testssl.sh`** when active UDP QUIC probing is needed |
| Post-handshake Ticketbleed & Client-Initiated Renegotiation | Raw pre-Finished / pre-CKE only (marks post-handshake inconclusive) | Full handshake via OpenSSL | **Use legacy `testssl.sh`** for authoritative proof |
| `POODLE_TLS`, `tls_truncation`, `youknowwho` | Not implemented | **Also unimplemented stubs** (`#FIXME` / `return 0`) | Neither implements these |
| Post-quantum cryptography (ML-KEM / hybrid groups) | Out of scope (0 PQC IDs) | Supported in `3.3dev` (`11` PQC/hybrid groups, `9` profiles) | **Use legacy `testssl.sh`** |

### AI-Agent Guidance Checklist

1. **Never declare a target safe from `testssl-rs` alone** for legacy-only HTTPS headers (`http_error != null` without a legacy `--openssl` binary), active Heartbleed overread, exhaustive Bleichenbacher ROBOT, encrypted TLS 1.3 `0x001b` cert compression, active UDP QUIC/HTTP3, or post-handshake Ticketbleed/Client Reneg.
2. **Treat `inconclusive: true`, `partial: true`, and `grade: "N/A"` as unknown — not clean.** Inspect `inconclusive_reasons`, `http_error`, `certs_error`, and `revocation_errors` in JSON/NDJSON.
3. **Expect environment-specific external limits:** ISP egress commonly blocks outbound TCP port `25` (`--mx-scan` against `google.com` timed out locally); `smtp.gmail.com:587 -t smtp -p -U` throttles aggressive multi-wave scans; local port-`80` mocks require root (`EACCES`) for `--opossum` unit testing outside `101`/`200` loopback tests; `badssl.com:443` (`104.154.89.105`) drops/resets SYNs for both scanners.
4. **Respect streaming vs. buffered cross-host DROWN:** `--ndjsonfile`/`--csvfile`/`--logfile` emit the stderr alert and trigger `--fail-on`, while only buffered `--jsonfile`/`--jsonfile-pretty`/`--htmlfile` rewrite affected reports with `drown_cross_host`.
5. **Confirm OPSEC/egress before enabling `--phone-out`, `--mx-scan`, or `--opossum`**, and pass `--json-array` when downstream parsers expect a JSON array unconditionally.
6. **Note repository hygiene:** `testssl-rs/.gitignore` excludes `/target/`; check `git status` before committing (`testssl-rs` may start without an initial commit). `ring` `0.17.14` requires a C/asm toolchain for `musl` cross-builds. See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`AGENTS.md`](AGENTS.md).
