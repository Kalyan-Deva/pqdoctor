# Changelog

## Unreleased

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

Versions 0.1.0 to 0.4.0 were published under the MIT licence; 0.5.0 to 0.6.2 as free-to-use
binaries under a proprietary licence. See the README.
