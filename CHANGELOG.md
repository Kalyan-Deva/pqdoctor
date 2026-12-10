# Changelog

## 0.6.2 (core) — 2026-12-10

The first open-source release of pqdoctor's core, under the Apache License 2.0. It is the core of
pqdoctor 0.6.2: the checks (`check`, `diagnose`, `verify`, `scan`, `ssh`, `quic`, `dtls`, `ech`,
`mail`, `grade`, `diff`, `devices`) and the fixes (`fix`, `plan`, `local`, `sidecar`), with the
same output formats and exit codes.

- `pqdoctor::cli` is the command line as a library module; `cli::run` takes extra commands
  (`cli::Extension`).
- Cargo features: `trust`, `handshake` (one full TLS handshake with rustls and aws-lc-rs) and
  `locate`, all on by default. Without `handshake`, `--confirm`, `--resumption`,
  `--ticket-lineage`, `--prove-auth` and `ech` exit 64 and name the feature.
- `sidecar`: when cloudflared doesn't fit, this build proposes Caddy 2.10+.
- A command of the full build (`proxy`, `rollout`, `dash`, `inventory`, `tickets`, `push`, `agent`, `converge`,
  `assure`, `pki`, `exposure`, `identity-bridge`) says it is part of the full build and exits 64.
- Prebuilt binaries for Linux x86_64 and arm64 (static, musl) and Windows x86_64, with `SHA256SUMS.txt`. On macOS,
  `cargo install --git https://github.com/Kalyan-Deva/pqdoctor pqdoctor`.

Versions 0.1.0 to 0.4.0 were published under the MIT licence; 0.5.0 to 0.6.2 as free-to-use
binaries under a proprietary licence. See the README.
