# `testssl-rs`

**Standalone, zero-subprocess classical SSL/TLS auditing in Rust — with a live 6-tab Ratatui TUI.**

[![Rust 2024](https://img.shields.io/badge/Rust-2024%20(MSRV%201.85)-orange?logo=rust)](Cargo.toml)
[![License: GPL-2.0-only](https://img.shields.io/badge/License-GPL--2.0--only-blue.svg)](LICENSE)
[![Tests: 91 passing](https://img.shields.io/badge/tests-91%20passing%20%7C%200%20warnings-brightgreen)](#footprint-build--registries)
[![CLI: 4.19 MiB](https://img.shields.io/badge/testssl--rs-4.19%20MiB%20%7C%202%20OS%20dylibs-teal)](#footprint-build--registries)
[![TUI: Ratatui](https://img.shields.io/badge/testssl--tui-Ratatui%20%7C%204.63%20MiB-purple)](#interactive-terminal-ui-testssl-tui)

<p align="center">
  <img src="docs/demo.gif" alt="testssl-tui Ratatui Introduction Demo — Pre-Release Mixed-Fleet TLS Audit" width="960" />
</p>

<p align="center">
  <b>Use-case demo:</b> Pre-release mixed-fleet audit of <code>cloudflare.com</code>, <code>example.com</code>, and <code>tls-v1-0.badssl.com:1010</code> inside <b><code>testssl-tui</code></b> — concurrent triage, 5/5 CA trust stores, real <code>1024-bit weakdh/nginx MODP</code> DHE matching, 5-byte header + TLV + hex dump, and policy gating.<br/>
  <a href="docs/demo.mp4"><b>Watch full 1280×720 MP4 (26s, 1.1 MiB)</b></a> &nbsp;·&nbsp; <a href="#why-testssl-rs-when-testsslsh-already-exists">Why Rust?</a> &nbsp;·&nbsp; <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp; <a href="#one-stop-setup-for-coding-agents">Coding Agents</a> &nbsp;·&nbsp; <a href="#where-testssl-rs-helps-vs-when-to-use-legacy-testsslsh">When to Use Legacy</a>
</p>

`testssl-rs` is a classical SSL/TLS migration of [`testssl/testssl.sh`](https://github.com/testssl/testssl.sh) (`3.3dev`, commit `e64c0d8`) organized into four workspace crates:

- **`tls-wire`** — Zero-I/O, zero-crypto SSLv2–TLS 1.3 record framing, `ClientHelloBuilder`, `ServerFlight`, TLV extension decoder, `374` ciphers, `46` classical groups, and `101` SHA-256 DH primes.
- **`tls-scanner`** — Async Tokio probing library, `13` STARTTLS preambles, `5` deduplicated CA trust stores + `--add-ca`, cached live OCSP/CRL (`--phone-out`), vulnerability suite, grading engine, report formatters, and non-blocking `ScanEvent` stream.
- **`tls-audit-cli`** — Headless **`testssl-rs`** binary (`4.19 MiB`, `2` OS dylibs, **zero TUI dependencies**).
- **`tls-tui`** — Optional interactive **`testssl-tui`** Ratatui binary (`4.63 MiB`, `6` live tabs, `2` OS dylibs).

> **Scope:** Classical SSL/TLS auditing only. Post-quantum cryptography (ML-KEM / hybrid groups) is intentionally out of scope.

---

## Why `testssl-rs` When `testssl.sh` Already Exists?

`testssl.sh` is the gold standard for interactive, single-host TLS auditing — and we still recommend it for several deep legacy checks below. However, its 26,935-line Bash + `openssl` subprocess architecture hits real walls in CI/CD gates, multi-target fleet scans, ARM64 environments, and embedded Rust tooling.

`testssl-rs` replaces shell loops, text scraping, and hundreds of `fork()`/`exec()` calls with typed Rust wire state machines, async Tokio concurrency, constant-memory streaming exports, and a live 6-tab terminal debugger.

### Side-by-Side Comparison: `testssl-rs` (`0.1.0`) vs. Legacy `testssl.sh` (`3.3dev`, `e64c0d8`)

| # | Dimension | Legacy `testssl.sh` (`3.3dev`) | `testssl-rs` (`0.1.0`) | Advantage / Tradeoff |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Speed (wall clock)** | `14.58s` local `-p`; `106.60s` local core; `27.97s` `cloudflare.com`; `>180s` timeout on `example.com` | **`0.04s`–`0.11s`** local `-p`; **`0.23s`–`0.41s`** local core; **`2.40s`** `cloudflare.com` (`24` ciphers); **`14.92s`** `example.com` | **`~11.7×`–`365×` faster** (up to **`395×`** in matched `v2` core benchmark) |
| **2** | **Concurrency** | Sequential Bash loops (or per-target background shell processes under `--mode parallel`) | Multi-threaded `tokio` runtime + bounded `Semaphore` + `FuturesUnordered` concurrent `-s` cipher chunks + `--target-concurrency` | **`~7.2×` faster** on 2-host fleet (`4.59s` vs. `32.82s`); scales without process storms |
| **3** | **CPU Efficiency** | `6.05s` local `-p`, **`39.10s`** local core, `14.23s` `cloudflare.com`, `30.02s` 2-host fleet | **`<0.01s`** local `-p`, **`0.01s`–`0.02s`** local core, **`0.04s`** `cloudflare.com`, **`0.09s`** 2-host fleet | **`~334×`–`3,910×` less CPU** (`v2`/`v5` `/usr/bin/time -l`) |
| **4** | **Peak Memory (RSS)** | `15.30–22.69 MB` single peak child process *(excludes sum of concurrent children)* | **`3.20–3.77 MB`** local `-p`, **`4.81–7.31 MB`** local core, **`14.05–14.38 MB`** WAN w/ 5 CA stores | **`1.6×`–`4.8×` lower RSS** (single process, predictable ceiling) |
| **5** | **Memory Footprint & Page Reclaims** | `14.55–15.80 MB` peak footprint; **`550k`–`4.14M`** page reclaims from repeated forks | **`1.63–1.91 MB`** local `-p`, **`2.41–4.63 MB`** core/WAN; **`350`–`847`** page reclaims (`v2`) | **`~3.4×`–`8.9×` smaller footprint**, **`~791×`–`11,771×` fewer reclaims** |
| **6** | **Subprocess `exec()` Churn** | **`56`** `openssl` execs (`-p`) / **`216`** (core audit), plus ~20 Unix CLI tools (`grep`/`awk`/`sed`/`dig`/`hexdump`) | **`0` subprocesses** *(unless user explicitly passes opt-in `--openssl <PATH>`)* | Eliminates `fork()`/`exec()` storms and shell-pipe parsing overhead |
| **7** | **Disk & Binary Footprint** | `23M` repo (`1.3M` script, `2.4M` `etc/`, `11M` `bin/` w/ 3 prebuilt x86_64/amd64 OpenSSL binaries; **no arm64 macOS binary**) | **`4.19 MiB`** stripped CLI (`testssl-rs`) · **`4.63 MiB`** TUI (`testssl-tui`); zero companion files | Single self-contained binary; native arm64 macOS support |
| **8** | **Runtime Dependencies** | `bash`, `openssl`, `coreutils`, `grep`, `sed`, `awk`, `hexdump`, `dig`, `curl`, `socat`, GNU `timeout` *(absent on stock macOS)* | **2 OS dylibs only** (`libiconv.2.dylib`, `libSystem.B.dylib`); `rustls` + `ring 0.17.14` | Runs on minimal containers & stock macOS without Homebrew tools |
| **9** | **Codebase Structure & Embeddability** | Single `26,935`-line Bash script with global mutable state; callers must scrape stdout/files | `4` typed Rust crates (`23,583` core LOC + `5,658` TUI LOC); import `tls-wire` / `tls-scanner` directly via Cargo | Compile-time checked structs, `ScanReport` API, zero stdout scraping |
| **10** | **Wire Parsing & Timeout Honesty** | Mix of Bash socket hex strings and regex parsing of `openssl s_client` text; `--ip one` leaks IPv6 in `3.3dev` without `-4` | Deterministic 5-byte TLS record + 4-byte TLV parser; explicit `timed_out`, `read_error`, `invalid_record`, `N/A`, `[partial]`, and `INCONCLUSIVE` | No false green `OK` or bogus `F`/`D` grades on unreachable/lossy hosts |
| **11** | **Cipher, Group, DH & Client Registries** | `374` ciphers (`etc/cipher-mapping.txt`, but Homebrew OpenSSL 4.0.3 exposes ~98 on arm64 macOS), `34` curves, `101` DH primes, `177` clients (`9` PQC) | **`374` ciphers** (`361` TLS + `13` SSLv2, OpenSSL-independent!), **`46` classical groups** (`14` default probes), **`101` DH primes**, **`166` classical clients** (`26` default) | Full raw-wire legacy cipher visibility even on OpenSSL 4.x hosts |
| **12** | **CA Trust Stores & Revocation** | `5` PEM stores (`1,081` certs) + `--add-ca`; stapled + opt-in live OCSP/CRL (`--phone-out`) | **`5` bundled stores** (`590` SHA-256-deduped DER roots, `667.3 KiB`, `OnceLock`) + `--add-ca`; stapled OCSP DER TLV + opt-in cached, SSRF-guarded `--phone-out` | Fleet CRL downloads once via `OnceCell` dedup; zero repeated PEM parsing |
| **13** | **Output Streaming & Injection Safety** | Terminal, CSV, HTML, JSON; buffered text/script generation | `O(1)`-RAM streaming **`--ndjsonfile`**, **`--csvfile`** (`target,port,scanned_ip` + formula-injection neutralization), ANSI-free `--logfile`, `-o`/`--outprefix`, `--json-array`, multi-target HTML | Safe for DuckDB/SIEM pipelines and spreadsheet viewers at fleet scale |
| **14** | **CI Policy Exit Gates & Filtering** | Exit codes not designed around strict severity-threshold filtering | **`--fail-on <SEVERITY>`** evaluated **before** `--severity` display filter; `N/A`/`INCONCLUSIVE` map to `WARN` so `--fail-on medium`/`high` never false-alarm on blackholes | Drop-in GitHub Actions / GitLab CI gate |
| **15** | **Secret Hygiene & Safe Probing** | `--basicauth`/`--reqheader`/active exploits depend on shell/OpenSSL handling | Strict CR/LF & reserved-header checks; `--basicauth`/`--reqheader`/`Authorization`/`Cookie`/`--client-key` **redacted everywhere** (verified 0 leaks); benign Heartbleed & defensive ROBOT | Safe for corporate CI, internal PKI, and coding-agent harnesses |
| **16** | **Interactive Visual Debugging** | Scrolling ANSI text output | **`testssl-tui`** (`ratatui`): 6 live tabs (Fleet, Overview, **Wire/TLV/Hex**, Ciphers/Clients, Certs/CAs, Vulns/Policy), colorblind-safe, `80×24` fallback | Watch live handshakes, alerts, `1024b` DH primes, and CA mismatches in real time |

> **Fairness note:** Where legacy `testssl.sh` is **still ahead** (legacy-only HTTPS headers without `--openssl`, active Heartbleed overread, exhaustive Bleichenbacher ROBOT, TLS 1.3 `0x001b` cert compression, active UDP QUIC/HTTP3, post-handshake Ticketbleed/Client Reneg, and PQC), see the [honest gap table below](#where-testssl-rs-helps-vs-when-to-use-legacy-testsslsh).

---

## Verified Benchmarks vs. Legacy `testssl.sh`

Measured sequentially on arm64 macOS (`/usr/bin/time -l`). Legacy `testssl.sh` (`3.3dev`, `e64c0d8`) fell back to `/opt/homebrew/bin/openssl` (OpenSSL `4.0.3`, ~98 ciphers) + `/bin/bash 3.2.57` and used `-4 --ip one` on dual-stack hosts to work around its `3.3dev` `--ip one` IPv6-leak bug.

| Case | `testssl-rs` (`v5`, current) | `testssl-rs` (`v2`, pre-P0) | Legacy `testssl.sh` (`v2`) | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Local `-p`** (`A1`) | **`0.04s`** (`3.77 MB` RSS, `0.00s` CPU) | `0.11s` (`3.20 MB`, `0.00s` CPU) | `14.58s` (`15.30 MB`, `6.05s` CPU) | **`~365×` faster**; `56` `openssl` execs in `testssl.sh` |
| **Local core** (`A2`) | `0.41s` (`7.31 MB` RSS, `0.02s` CPU) | `0.27s` (`4.81 MB`, `0.01s` CPU) | `106.60s` (`15.41 MB`, `39.10s` CPU) | **`~260×`–`395×` faster**; `216` `openssl` execs in `testssl.sh` |
| **`cloudflare.com` `-p`** (`B3`) | `0.62s` (`10.61 MB` RSS, `0.00s` CPU) | `0.52s` (`10.16 MB`, `0.01s` CPU) | `15.74s` (`19.58 MB`, `8.45s` CPU) | **`~25×`–`30×` faster** (WAN jitter) |
| **`cloudflare.com` audit** (`B4`) | **`2.40s`** (`14.05 MB` RSS, `0.04s` CPU) | `0.96s` (`11.81 MB`, `0.04s` CPU) | `27.97s` (`22.50 MB`, `14.23s` CPU) | **`~11.7×` faster**; `v5` discovers **`24` ciphers** (vs. `18` in `v2`) |
| **`example.com` core** (`B2`) | **`14.92s`** (`14.03 MB` RSS, `0.09s` CPU) | `6.68s` (`12.25 MB`, `0.10s` CPU) | **TIMEOUT `>180s`** (Client Reneg) | `24` ciphers, `pfs=8`, `csim=26` *(no GNU `timeout` on macOS)* |
| **2-host fleet parallel** (`D2`) | **`4.59s`** (`14.38 MB` RSS, `0.09s` CPU) | `2.67s` (`12.20 MB`, `0.08s` CPU) | `32.82s` (`22.41 MB`, `30.02s` CPU) | **`~7.2×` faster**, **`1.57×`** faster vs. `v4` (`7.21s`) via `FuturesUnordered` |

> **Benchmark caveats:** Stock macOS lacks GNU `timeout`, so `--openssl-timeout` was omitted for `testssl.sh` (contributing to `B2` hanging >180s). In `B4`/`D2`, `testssl-rs` ran `--certs --rating` while `testssl.sh` ran `-p -s -h` (conversely, `testssl.sh` `-p` also checks QUIC/HTTP3, NPN, and HTTPS RR). `user+sys` CPU and page reclaims on macOS include `RUSAGE_CHILDREN`; `max RSS` is peak single process.

### Full Verified OS / Hardware Counter Matrix (`testssl.sh / testssl-rs`, `v2` matched `/usr/bin/time -l`)

*(`fp` = peak memory footprint, `ins` = instructions retired, `cyc` = cycles elapsed, `pr` = page reclaims. On nested `--file` mass runs `D1`/`D2`, macOS under-counts `fp`, `ins`, and `cyc` across forked grandchildren — marked `**`.)*

| Case | `testssl-rs` wall / CPU / RSS / fp | `testssl.sh` wall / CPU / RSS / fp | Wall | CPU | RSS | `fp` | `ins` | `cyc` | `pr` |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **A1** local `-p` | `0.11s` / `0.00s` / `3.20 MB` / `1.63 MB` | `14.58s` / `6.05s` / `15.30 MB` / `14.55 MB` | **`132.5×`** | `6.05s` vs `<0.01s` | `4.78×` | `8.95×` | `348.1×` | `259.8×` | `1,571×` |
| **A2** local core | `0.27s` / `0.01s` / `4.81 MB` / `2.41 MB` | `106.60s` / `39.10s` / `15.41 MB` / `14.64 MB` | **`394.8×`** | **`3,910.0×`** | `3.20×` | `6.08×` | `1,681.9×` | `1,013.9×` | `11,771×` |
| **B1** `example.com -p` | `0.47s` / `0.02s` / `10.20 MB` / `2.55 MB` | `19.56s` / `8.68s` / `19.13 MB` / `14.86 MB` | **`41.6×`** | **`434.0×`** | `1.87×` | `5.83×` | `235.4×` | `155.4×` | `999×` |
| **B2** `example.com` core | **`6.68s`** / `0.10s` / `12.25 MB` / `3.55 MB` | **TIMEOUT `>180s`** (Client Reneg) | **`>26.9×`** | — | — | — | — | — | — |
| **B3** `cloudflare.com -p` | `0.52s` / `0.01s` / `10.16 MB` / `2.49 MB` | `15.74s` / `8.45s` / `19.58 MB` / `15.49 MB` | **`30.3×`** | **`845.0×`** | `1.93×` | `6.23×` | `421.1×` | `233.0×` | `801×` |
| **B4** `cloudflare.com` audit | `0.96s` / `0.04s` / `11.81 MB` / `3.17 MB` | `27.97s` / `14.23s` / `22.50 MB` / `15.55 MB` | **`29.1×`** | **`355.8×`** | `1.90×` | `4.90×` | `366.1×` | `199.8×` | `1,370×` |
| **C1** `tls-v1-0:1010 -p` | `1.94s` / `0.01s` / `10.89 MB` / `2.72 MB` | `43.67s` / `7.60s` / `22.69 MB` / `15.80 MB` | **`22.5×`** | **`760.0×`** | `2.08×` | `5.81×` | `178.5×` | `111.2×` | `791×` |
| **C1_full** `tls-v1-0:1010` | **`16.53s`** / `0.05s` / `11.03 MB` / `2.99 MB` | **TIMEOUT `>45s`** (`-p -s -U`) | **`>2.7×`** | — | — | — | — | — | — |
| **C2** `wrong.host` | `25.56s` (`T`/20, `host=false`, ALPN `http/1.1`; `Tls11`/`12` timed out — `D` cap & SSLv2 RST reporting fixed post-`v2`) | `rc=246` (`Can't connect`, `10.02s`) | — | — | — | — | — | — | — |
| **C3** `expired` | `17.67s` (`F`/0, `-4277d`, ALPN `http/1.1`) | `rc=246` (`Can't connect`, `10.36s`) | — | — | — | — | — | — | — |
| **C4/C5/C6** `dh1024`/`rc4`/`sha256` | **TIMEOUT `>45s`** (all 3, `badssl.com` drops) | **TIMEOUT `>45s`** (all 3, `badssl.com` drops) | — | — | — | — | — | — | — |
| **D1** 2-host fleet serial | `4.46s` / `0.08s` / `12.11 MB` / `3.44 MB` | `64.57s` / `31.57s` / `22.45 MB` / `9.11 MB**` | **`14.5×`** | **`394.6×`** | `1.85×` | `2.65×**` | `10.8×**` | `6.3×**` | `2,995×` |
| **D2** 2-host fleet parallel | `2.67s` / `0.08s` / `12.20 MB` / `3.53 MB` | `32.82s` / `30.02s` / `22.41 MB` / `9.13 MB**` | **`12.3×`** | **`375.2×`** | `1.84×` | `2.58×**` | `11.6×**` | `7.4×**` | `2,982×` |

---

## Footprint, Build & Registries

| Metric | Value |
| :--- | :--- |
| Release binary — `testssl-rs` CLI (arm64 macOS, stripped) | **`4,391,984` B (`4.19 MiB`)**, **0 subprocesses** unless `--openssl` is passed, **0 TUI deps** |
| Release binary — `testssl-tui` Ratatui UI (arm64 macOS) | **`4,850,848` B (`4.63 MiB`)**, **`+458.9 KiB`** vs. CLI, `6` live tabs |
| Dynamic OS libraries (`otool -L`) | **2 only** (both binaries): `/usr/lib/libiconv.2.dylib`, `/usr/lib/libSystem.B.dylib` |
| Workspace test suite | **`91` passed, `0` failed, `0` warnings** (`tls-wire`: 21, `tls-scanner`: 62, `tls-audit-cli`: 5, `tls-tui`: 3) |
| Cipher registry | **`361` TLS/SSLv3 + `13` SSLv2 = `374`** unique suites (`etc/cipher-mapping.txt` parity; `std` mode filters `is_default_probeable()` and chunks `<= 64` suites/ClientHello concurrently via `FuturesUnordered`) |
| Named groups & DH primes | **`46`** classical named groups (`41` EC + `5` FFDHE, **0 PQC/hybrid**; `14` default probes) + **`101`** SHA-256-indexed common DH primes (`etc/common-primes.txt`) |
| Client simulations | **`166`** pure-classical TLS profiles (`etc/client-simulation.txt`, **0 PQC/hybrid**, 2 SSLv2-record profiles excluded; **`26`** default via `current`, all `166` via `--client-sim-all`) |
| Bundled CA trust stores | **`5`** stores (`Mozilla` 118, `Apple` 156, `Java` 106, `Linux` 148, `Microsoft` 553 — **`590` SHA-256-deduped DER roots**, `667.3 KiB`, default-on feature `bundled-ca-stores`) + `--add-ca` |
| STARTTLS preambles | **`13`** (`smtp`, `imap`, `pop3`, `ftp`, `postgres`, `xmpp`, `xmpp-server`, `ldap`, `lmtp`, `nntp`, `mysql`, `telnet`, `sieve`) |
| Crypto / cross-build note | Pure Rust networking/parsing **except `ring` `0.17.14`** (C/assembly crypto primitives; static `musl` cross-builds need a C/asm toolchain — this host has `aarch64-apple-darwin` installed only) |

---

## Interactive Terminal UI (`testssl-tui`)

`testssl-tui` is a separate workspace crate (`crates/tls-tui/`) consuming non-blocking `try_send` `ScanEvent`s (`512 B` frame preview cap, bounded ring buffers, zero allocations when headless):

- **`[1] Fleet`** — Multi-target table (`Host`, `Status`, `Proto`, `Grade`, `Progress`, `RTT`, `DROWN!` badge), semaphore utilization, probes/sec sparkline, and live event stream.
- **`[2] Overview`** — Grade & component score gauges, protocols, TLS defaults (`NPN`, `GREASE`, `0x001b`, resumption), HTTP/DNS (`HSTS`, `HPKP`, `Date` skew, `Alt-Svc: h3=`, `HTTPS RR`, `PTR`), and top findings.
- **`[3] Wire & TLS`** — Handshake sequence strip, `DHE` common-prime badge, RTT sparkline, 5-byte record header decoder, `TlvIter` extension tree, and offset-synced color-coded Hex + ASCII dump.
- **`[4] Ciphers & Clients`** — `374`-suite matrix (`-s`/`-f`/`--show-each`, `IANA`/`OpenSSL`) + `166`-profile classical client-simulation grid (`current 26` ↔ `all 166`).
- **`[5] Certs & CAs`** — `5+1` CA store chips highlighting disagreement, chain tree, expiry gauge, leaf RSA `spki_sha256` DROWN link, and stapled/live revocation bar.
- **`[6] Vulns & Policy`** — `18+` checks unambiguously separating `OK`, `INCONCLUSIVE`, `HEURISTIC` (`winshock`), and `MEDIUM`/`HIGH`/`CRITICAL`, live `--fail-on` gate pill, `--severity` filter, and collapsible `--hints` drawer.

Keybindings: `1`–`6` / `Tab` switch tabs · `j`/`k` move rows · `←`/`→` focus rail/pane · `t` toggle rail · `/` search · `f` severity filter (never changes `--fail-on`) · `h` hints drawer · `s` cipher mode · `a` client `26↔166` · `m` `IANA↔OpenSSL` · `c` colorblind palette · `p` pause UI drain · `z` zoom (`80×24` mode) · `e` export modal (`j`/`n`/`c`/`h`) · `?` help · `q` quit.

```bash
# Single-host interactive audit (opens on Tab 2 Overview)
./target/release/testssl-tui example.com

# Multi-host fleet audit (opens on Tab 1 Fleet)
./target/release/testssl-tui --file targets.txt -p -s --pfs -S --certs -H -U -c --rating

# Headless snapshot dump (no PTY required; ideal for CI screenshots/tests)
./target/release/testssl-tui example.com -p --exit-after-scan \
  --dump-tab all --dump-size 140x42 --dump-screen tui_dump.txt
```

---

## One-Stop Setup for Coding Agents

See [`AGENTS.md`](AGENTS.md) for the complete runbook, guardrails, and architecture map for **Claude Code, Codex, Cursor, Antigravity, and Gemini CLI**. Ready-to-copy bootstrap:

```bash
# 1. Build & verify (Rust >= 1.85; C/asm toolchain needed for ring 0.17.14)
cargo test --workspace
cargo check -p tls-scanner --no-default-features
cargo build --release -p tls-audit-cli -p tls-tui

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

---

## Quick Start

```bash
# Run workspace tests / check without bundled CA stores / build CLI + TUI release binaries
cargo test --workspace
cargo check -p tls-scanner --no-default-features
cargo build --release -p tls-audit-cli -p tls-tui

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

---

## CLI Reference (`testssl-rs --help`)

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

---

## Important Semantics, Privacy & Safety Notes

- **`--jsonfile` / `--jsonfile-pretty` 1-vs-N quirk:** Without `--json-array`, a single completed report writes `{...}` while `0` or `2+` reports write `[...]`. Pass **`--json-array`** in CI scripts for a uniform array schema.
- **`--fail-on` vs `--severity`:** `--fail-on` always runs **before** `--severity` filters output/exports, so e.g. `--severity critical --fail-on medium` still exits `1` when a `MEDIUM` finding exists.
- **Cross-host DROWN (`drown_cross_host`):** Streaming outputs (`--ndjsonfile`, `--csvfile`, `--logfile`) stay constant-memory and emit a `CRITICAL cross-host DROWN:` stderr alert (plus trigger `--fail-on`), while buffered outputs (`--jsonfile`, `--jsonfile-pretty`, `--htmlfile`) run `apply_cross_host_drown_post_pass` and inject `drown_cross_host` + `cap_reasons`.
- **Secret redaction:** `--basicauth`, `--reqheader`, `Authorization`, `Proxy-Authorization`, `Cookie`, and `--client-key` bytes are never printed in stdout, stderr, `--debug 3+`, `--logfile`, JSON, CSV, HTML, or TUI screen dumps.
- **Pure-Rust TLS 1.2/1.3 session resumption:** Uses `rustls 0.23.49` `ObservingSessionStore` (`session_id_resumption_supported`, `session_ticket_resumption_supported`). On TLS 1.3, post-Finished `NewSessionTicket` uses a `200ms` poll, which can report `false` on high-RTT links (e.g., `example.com` at ~`125ms` RTT).
- **Opt-in `--openssl <PATH>` fallback:** Disabled by default (`0` subprocesses without flag). Invokes `<PATH>` directly (no shell, rejects leading-`-` hostnames and CR/LF, sends HTTP `GET /` on stdin only, `256 KiB` cap, bounded timeout). macOS Homebrew OpenSSL `3.6.4`/`4.0.3` lacks SSLv3/RC4/legacy suites unless you supply a custom legacy OpenSSL `1.0.2`/`1.1.1` binary.
- **Privacy & egress flags:** `--phone-out` contacts third-party CA OCSP/CRL servers (SSRF-guarded pre- and post-DNS; `4s` timeout, `3` redirects, `10 MiB` CRL / `64 KiB` OCSP, fleet cache). `--mx-scan` connects outbound to TCP port `25`. `--opossum` connects to port `80` (`CONNECT <host>:80`, `2s` timeout).
- **Safe/defensive vuln probes:** Heartbleed (`heartbleed_ext`) sends only a benign matching-length RFC 6520 heartbeat (**zero overread payload**). ROBOT (`robot`) is a pre-CCS alert-differential indicator (**zero Bleichenbacher oracle**). `winshock` is a zero-packet heuristic (`"check patches locally"`, never auto-caps at `F`). `starttls_injection` uses benign read-only commands (`EHLO`, `CAPA`, `NOOP`).
- **Inconclusive / `N/A` grading:** Unreachable hosts or targets with zero negotiated SSL/TLS protocols return grade **`N/A` (`0/100`)** with dependent checks marked `inconclusive: true` (`Severity::Warn`). Partial timeouts set `partial: true` and suppress misleading `"No TLS 1.2 or TLS 1.3 support"` caps. `--fail-on warn` catches inconclusive targets; `medium`/`high`/`critical` fire only on observed findings (plus hard errors).

---

## Where `testssl-rs` Helps vs. When to Use Legacy `testssl.sh`

| Still Deferred / Safe / Legacy-Only Area | `testssl-rs` (`0.1.0`) | Legacy `testssl.sh` (`3.3dev`) | Recommendation |
| :--- | :--- | :--- | :--- |
| Legacy-only HTTPS headers (TLS 1.0/1.1, CBC, RSA, DHE, RC4, 3DES, export) | Default `rustls` handles TLS 1.2/1.3 ECDHE+AEAD only; pass `--openssl <legacy-bin>` or see `http_error` | Uses bundled/custom legacy OpenSSL + raw sockets | **Use `--openssl <legacy-bin>` or legacy `testssl.sh`** |
| Active Heartbleed overread / exhaustive Bleichenbacher ROBOT | Safe/benign indicator probes only | Active Heartbleed payload (`18 <ver> 00 03 01 40 00`) & deeper ROBOT oracle | **Use legacy `testssl.sh`** for authorized exploitation proof |
| TLS 1.3 `compress_certificate` (`0x001b`) | Honest `inconclusive` (RFC 8879 `CompressedCertificate` msg `0x19` is encrypted; `rustls`/`ring` lacks codecs) | Raw TLS 1.3 `tls_sockets` probe (`determine_cert_compression`, `testssl.sh:8554-8595`) parsing `Certificate Compression Algorithm:` from `parse_tls_serverhello` output | **Use legacy `testssl.sh`** if testing `0x001b` directly |
| Active UDP QUIC/HTTP3 Initial probe | Passive `Alt-Svc: h3=` header only (no UDP QUIC stack) | Active QUIC/HTTP3 check (if tools available) | **Use legacy `testssl.sh`** when active UDP QUIC probing is needed |
| Post-handshake Ticketbleed & Client-Initiated Renegotiation | Raw pre-Finished / pre-CKE only (marks post-handshake inconclusive) | Full handshake via OpenSSL | **Use legacy `testssl.sh`** for authoritative proof |
| `POODLE_TLS`, `tls_truncation`, `youknowwho` | Not implemented | **Also unimplemented stubs** (`#FIXME` / `return 0`) | Neither implements these |
| Post-quantum cryptography (ML-KEM / hybrid groups) | Out of scope (`0` PQC IDs) | Supported in `3.3dev` (`11` PQC/hybrid groups, `9` profiles) | **Use legacy `testssl.sh`** |

### AI-Agent Guidance Checklist

1. **Never declare a target safe from `testssl-rs` alone** for legacy-only HTTPS headers (`http_error != null` without a legacy `--openssl` binary), active Heartbleed overread, exhaustive Bleichenbacher ROBOT, encrypted TLS 1.3 `0x001b` cert compression, active UDP QUIC/HTTP3, or post-handshake Ticketbleed/Client Reneg.
2. **Treat `inconclusive: true`, `partial: true`, and `grade: "N/A"` as unknown — not clean.** Inspect `inconclusive_reasons`, `http_error`, `certs_error`, and `revocation_errors`.
3. **Expect environment-specific external limits:** ISP egress commonly blocks outbound TCP port `25` (`--mx-scan` on `google.com`); `smtp.gmail.com:587 -t smtp -p -U` throttles aggressive multi-wave scans; local port-`80` mocks require root (`EACCES`) for `--opossum`; `badssl.com:443` (`104.154.89.105`) drops/resets SYNs for both scanners.
4. **Respect streaming vs. buffered cross-host DROWN:** `--ndjsonfile`/`--csvfile`/`--logfile` emit the stderr alert and trigger `--fail-on`, while only buffered `--jsonfile`/`--jsonfile-pretty`/`--htmlfile` rewrite affected reports with `drown_cross_host`.
5. **Confirm OPSEC/egress before enabling `--phone-out`, `--mx-scan`, or `--opossum`**, and pass `--json-array` when downstream parsers expect a JSON array unconditionally.

---

## License & Provenance

- **License:** `GPL-2.0-only` — see [`LICENSE`](LICENSE).
- **Upstream attributions & CA bundle licenses:** see [`NOTICE`](NOTICE) and [`crates/tls-scanner/data/ca_stores/README.md`](crates/tls-scanner/data/ca_stores/README.md) (disable embedded CA bundles via `--no-default-features`).
- **Coding-agent runbook:** see [`AGENTS.md`](AGENTS.md).
- **CI workflow:** see [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
