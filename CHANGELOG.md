# Changelog

## Unreleased

- **Releases carry their signed provenance:** `pqdoctor-core-<version>.sigstore.json` next to the
  archives, for `gh attestation verify <file> --repo Kalyan-Deva/pqdoctor --bundle <it>`.
- **cargo-fuzz targets** in `fuzz/` (TLS records, certificates, QUIC, DTLS, SSH, DNS, STARTTLS,
  text inputs), run for 60 seconds each every week next to the built-in fuzzer.
- Every GitHub Action in the workflows is pinned to a commit.

## 0.6.5 (core) — 2026-12-12

- **`cargo binstall pqdoctor`** installs the release binary for your platform (the same archives,
  built and attested by GitHub Actions) instead of compiling. On Linux with glibc it takes the
  static musl build.
- **CodeQL** checks the Rust code and the workflows on every pull request and once a week; results
  are under Security > Code scanning.
- **OpenSSF Scorecard** rates the repository's security practices each week; the score is
  public at scorecard.dev.
- **The fuzzer runs longer every week:** 60 seconds per parser with a new seed each run, on top of
  the 300 inputs per parser in every `cargo test`. A failure uploads the input and prints the seed
  to replay it.
- No change to what pqdoctor sends, finds or prints.

## 0.6.4 (core) — 2026-12-11

- **On crates.io:** `cargo install pqdoctor` installs the core. Versions 0.1.0 to 0.4.0 there are
  yanked; 0.6.4 is the first since.
- **`pqdoctor … | head` no longer panics.** When the reader closes the pipe early, pqdoctor stops
  quietly with exit status 141 (128 + SIGPIPE, what a shell shows for a command stopped by a closed
  pipe) instead of "failed printing to stdout: Broken pipe" and exit 101.
- rustls 0.23.48 and aws-lc-rs 1.19 (used for `--confirm`, `--prove-auth`, `--resumption` and
  `ech`); webpki-roots 1.0.12, the Mozilla root certificates `--trust` and `--prove-auth` check
  against; serde 1.0.230 and pin-project-lite 0.2.19 (the versions before were yanked).
- `--locate`'s `libc` and `socket2` are now Linux-only dependencies, like `--locate` itself.
- Three tests that could fail by chance are fixed: two QUIC and DTLS tests (a two-byte match on random
  data, and fake servers that stopped on Windows' `ConnectionReset`) and a certificate test that
  found the signature by searching random bytes.

## 0.6.3 (core) — 2026-12-10

The first release built in the open: GitHub Actions builds every file from the tagged commit
(`.github/workflows/release.yml`) and signs a build-provenance attestation for each archive.

- **macOS binaries**, for Apple silicon (`aarch64-apple-darwin`) and Intel (`x86_64-apple-darwin`).
- Windows is now built with MSVC (`x86_64-pc-windows-msvc`, the C runtime linked in), in place of the
  MinGW build.
- Check a file's origin with `gh attestation verify <file> --repo Kalyan-Deva/pqdoctor`.
- rustls 0.23.46 (used for `--confirm`, `--prove-auth`, `--resumption` and `ech`), for four rustls
  advisories. The one closest to pqdoctor's job, GHSA-w44r-93j7-qv28: an unauthenticated ServerHello
  could leave later ClientHellos to the same name with only a classical X25519 share.

The version moves past 0.6.2 because the core already has work that the full build on npm and apt
(0.6.2) doesn't. It was in the 0.6.2 core files too, but under the same number:

- `pqdoctor devices`: the TLS, SSH and DTLS services on your own network's devices.
- `pqdoctor ech`: a server's Encrypted Client Hello configuration, and whether it accepts it.
- `--prove-auth` (with `--anchor`): a full handshake offering only ML-DSA, verifying the signature
  and the chain.
- `--ticket-lineage N`: a chain of resumptions, where each ticket came from, and 0-RTT.
- `--size-limit`, `--locate` (experimental, Linux), `--adaptive` (with `--history`), `--hrr-cost`,
  `--group-order` and `--normal-profile`.
- The QSL v0.1 draft block (`--no-qsl`, `--origin`, `--controlled`, `--cloudflare-logs`).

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
