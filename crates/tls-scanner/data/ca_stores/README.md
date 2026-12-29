# Bundled Root CA Stores (`data/ca_stores/`)

This directory contains SHA-256-deduplicated DER root certificates and per-store
index mappings derived from `testssl/testssl.sh` (`etc/*.pem`, commit
`e64c0d860402822413e86116dfaa17151ad146ad`, branch `3.3dev`).

## Files

- `roots_der.bin`: `683,332` bytes containing **`590` unique DER certificates**
  deduplicated by SHA-256 across the 5 stores (saving ~1.05 MiB vs. `1.65 MiB`
  of raw PEM files and avoiding runtime PEM/base64 parsing).
- `index.rs`: Static `(offset, len)` slices into `roots_der.bin` and per-store
  `u16` index lists.

## Store Counts & Provenance

| Store | Source File | Certs | Notes |
| :--- | :--- | ---: | :--- |
| `Mozilla` | `etc/Mozilla.pem` | 118 | From `curl.haxx.se/docs/caextract.html` (MPL 2.0) |
| `Apple` | `etc/Apple.pem` | 156 | Exported from macOS System Root / `apple-oss-distributions/security_certificates` |
| `Java` | `etc/Java.pem` | 106 | Extracted from JDK `lib/security/cacerts` (includes 1 v1 root) |
| `Linux` | `etc/Linux.pem` | 148 | Copied from Debian Linux CA bundle |
| `Microsoft` | `etc/Microsoft.pem` | 553 | From Windows Update / CCADB (contains legacy v1/MD2/MD5/expired roots; `webpki` skips malformed DER safely) |

Total store references: `1,081` (`590` unique certificates).

## Licensing Notice

Per `testssl.sh`'s `etc/README.md`, individual root CA stores are **not** all
GPL-2.0 licensed: Mozilla's bundle is MPL 2.0, Microsoft participates in CCADB,
and Apple/Oracle/Debian distribute their respective CA trust bundles under their
own terms. The `bundled-ca-stores` Cargo feature is enabled by default and can
be disabled (`--no-default-features`) when building without these embedded stores
(falling back to `webpki-roots` Mozilla anchors only).
