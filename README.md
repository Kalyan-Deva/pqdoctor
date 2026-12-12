# pqdoctor

[![CI](https://github.com/Kalyan-Deva/pqdoctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Kalyan-Deva/pqdoctor/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/pqdoctor.svg)](https://crates.io/crates/pqdoctor)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Kalyan-Deva/pqdoctor/badge)](https://scorecard.dev/viewer/?uri=github.com/Kalyan-Deva/pqdoctor)

**Is this server post-quantum? If not, why not, and what's the one change that fixes it?**

![pqdoctor finds an nginx server that isn't post-quantum, finds the cause, fixes the config and verifies it](docs/demo/demo.gif)

<sub>A real, unedited run against nginx 1.30 on OpenSSL 3.6.5 with its curves pinned to classical ones. Reproduce it with [docs/demo](docs/demo).</sub>

Traffic recorded today can be decrypted once a large quantum computer exists. The defence is hybrid post-quantum key
exchange (X25519MLKEM768). Browsers already offer it, but many servers don't accept it, often because of one line of
config. pqdoctor finds those servers, tells you why, and fixes the config.

| Step | Command | What you get |
|---|---|---|
| Detect | `pqdoctor example.com` | post-quantum or not, and the cause (exit 0, 1 or 2) |
| Diagnose | `pqdoctor example.com --local`, on the server | the TLS library, or a config line, with the version it found |
| Fix | `pqdoctor fix --config nginx.conf --apply --host example.com` | the change written, tested, reloaded and re-checked from outside, or rolled back |
| Verify | `pqdoctor verify example.com` | a full handshake that confirms it |

It also scans lists (`scan`), SSH, QUIC, DTLS and mail servers, and the devices on your own network (`devices`).

**Why not just `openssl s_client`?** One handshake tells you which group it ended on. It doesn't tell you whether
that's an old library, curves pinned by hand, the old Kyber draft, TLS 1.2 only, or a middlebox that drops large
hellos, and each of those has a different fix. pqdoctor sends a set of probes to tell them apart, then gives the fix
for your stack and can apply it.

**Install:** `cargo install pqdoctor`, or a binary from
[Releases](https://github.com/Kalyan-Deva/pqdoctor/releases) (Linux, macOS, Windows). The full build, with
the proxy and fleet commands, is `npm install -g pqdoctor`. Details under [Install](#install).

**Why trust the results**

- Every verdict shows its evidence: each probe pqdoctor sent and what the server answered, a confidence, and an
  `openssl s_client` command to check it yourself. When it can't tell from outside, it says so.
- Checking changes nothing: the probes are TLS handshakes that pqdoctor ends early (`verify` completes one).
  See [What it does on the wire](#what-it-does-on-the-wire).
- It doesn't change a server without asking. `fix` prints a diff, `--write` keeps a `.bak`, and `--apply` asks
  for a typed `yes`, then rolls back if the config test, the reload or the re-check fails.
- It's open source (Apache-2.0). The tests run on Linux, macOS and Windows on every push. The lab tests against
  real TLS servers (OpenSSL, Go, Node.js, Python and Perl, in [lab/servers](lab/servers)) run with
  `cargo test -- --ignored`.

## How it works

`pqdoctor` sends hand-made TLS ClientHellos to a server and reads only its first reply. It tells you whether the
server negotiates hybrid ML-KEM key exchange (X25519MLKEM768). If it doesn't, pqdoctor tells you why not and gives
the fix for your stack. The usual reasons:

- an old TLS library
- curves pinned to classical ones
- only the old Kyber draft
- TLS 1.2 only
- a middlebox that drops large or split hellos
- only a non-X25519 post-quantum group (SecP256r1MLKEM768, SecP384r1MLKEM1024, pure ML-KEM-768 or ML-KEM-1024)

It then goes one level down. Is it a **config change** (the library already has ML-KEM), a **library** that can't do
it, a **provider** (a cloud load balancer, an appliance, a hosting platform), or unknown? Each answer comes with the
evidence, a confidence and the one next step.

## Install

There are two builds of the same command:

| Build | Where | Licence | Commands |
|---|---|---|---|
| This repository (the core) | `cargo install pqdoctor` (or `cargo binstall pqdoctor` for the release binary, no compiling), or a binary from [GitHub Releases](https://github.com/Kalyan-Deva/pqdoctor/releases) | Apache-2.0 | everything under [Use](#use) |
| The full build | `npm install -g pqdoctor` (or `npx pqdoctor example.com`); the APT repository at https://apt.pqdoctor.com for Debian and Ubuntu (amd64, arm64) | free to use, under the pqdoctor binary licence (it ships with the package) | the core plus the commands in [What isn't in this repository](#what-isnt-in-this-repository) |

The core's results, output formats and exit codes are the same in both builds.

Prebuilt core binaries (`pqdoctor-core-<version>-<target>`, with `SHA256SUMS.txt`) cover Linux x86_64 and arm64
(both static, musl), macOS (Apple silicon and Intel) and Windows x86_64. GitHub Actions builds them from the tagged
commit ([release.yml](.github/workflows/release.yml)), with a signed build-provenance attestation for each file:

```
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify pqdoctor-core-<version>-<target>.tar.gz --repo Kalyan-Deva/pqdoctor
```

A command of the full build (`proxy`, `rollout`, `dash`, `inventory`, …) run with the core prints
`"proxy" is part of the full pqdoctor build (npm install -g pqdoctor). This is the open-source core.` and exits 64.

### Build from source

You need Rust 1.87 or newer.

```
git clone https://github.com/Kalyan-Deva/pqdoctor
cd pqdoctor
cargo build --release -p pqdoctor      # → target/release/pqdoctor
cargo test -p pqdoctor
```

Features: `trust` (certificate validation against Mozilla's roots, in pure Rust) and `handshake` (one full TLS
handshake with rustls and aws-lc-rs, for `verify`, `--resumption`, `--prove-auth` and `ech`) are both on by default.
`cargo build --no-default-features --features trust` builds without aws-lc-rs. The flags that need a full handshake
then exit 64 and say why.

## Use

```
pqdoctor example.com                      # one server (port 443): key exchange, PQ groups, certificate, trust
pqdoctor check example.com                # the same
pqdoctor diagnose example.com             # = --audit --middlebox --groups --fingerprint
pqdoctor verify example.com               # = --confirm: one full handshake with a second TLS library (rustls)
pqdoctor mail.example.com:587             # STARTTLS, picked by port (or --starttls)
pqdoctor db.example.com:5432              # PostgreSQL; also FTP, XMPP, LDAP, MySQL, RDP
pqdoctor quic cloudflare.com              # the same over QUIC v1 (UDP)
pqdoctor dtls vpn.example.com:4433        # DTLS 1.3 / 1.2 (UDP)
pqdoctor ssh github.com                   # an SSH server's key exchange
pqdoctor mail example.com                 # the domain's mail servers (MX), each on port 25 (STARTTLS)
pqdoctor grade example.com                # one letter, A+ to F: the domain, www., the certificate, mail
pqdoctor ech example.com                  # the ECH config in DNS, and a handshake that tries it
pqdoctor example.com --audit              # TLS versions, TLS 1.2 suites, weak features
pqdoctor example.com --middlebox          # split / fragmented / resized hellos
pqdoctor example.com --proxy socks5h://127.0.0.1:1080
pqdoctor scan hosts.txt --format sarif > pq.sarif
pqdoctor scan hosts.txt --history pq.jsonl --cbom cbom.json
pqdoctor scan hosts.txt --all-addresses --family both   # IPv4 and IPv6 pairs
pqdoctor scan hosts.txt --out r.jsonl --resume --retry-errors
pqdoctor diff last-week.jsonl today.jsonl # fixed / regressed / changed (exit 1 on a regression)
pqdoctor devices 192.168.1.0/24           # the TLS, SSH and DTLS services on your own network's devices
pqdoctor fix --config /etc/nginx/nginx.conf            # prints a diff, and names the library upgrade if needed
pqdoctor fix --config /etc/nginx/nginx.conf --write    # applies it, keeps nginx.conf.bak
pqdoctor fix --config /etc/nginx/nginx.conf --apply --host example.com
                                          # write, test, reload, re-check; roll back on any failure
pqdoctor example.com --local              # on the server: read nginx -V / openssl version too
pqdoctor local                            # which TLS library each server program here uses
pqdoctor sidecar example.com              # a post-quantum front end to put before a server that can't upgrade
pqdoctor scan top.csv --fingerprint --out results.jsonl
pqdoctor plan results.jsonl --ranks top.csv --budget 50  # the fixes that move the most traffic
pqdoctor completions bash > /etc/bash_completion.d/pqdoctor
pqdoctor man > pqdoctor.1
```

Exit status for one host (and `ssh`, `quic`, `dtls`): 0 post-quantum, 1 not post-quantum, 2 unreachable or error.
`diff` exits 1 when something regressed. `pqdoctor --help` and `pqdoctor man` list every option.

`fix --config` knows nginx, Apache, HAProxy, Caddy, IIS, Postfix, Dovecot, sshd, strongSwan and WireGuard (with Rosenpass). `fix --apply` keeps a
backup, runs the stack's own config test and reload, and re-checks the host until it's post-quantum. Otherwise it puts
the original back. It asks for a typed `yes` first.

`devices` accepts only private and local ranges unless you pass `--allow-public`. Run it only on networks you own or
may test.

### Ranked lists

`plan --ranks` and the scans in the research labs take a ranked list of sites (for example Tranco). Those lists
aren't in this repository, because their licences don't allow redistribution here. `scripts/fetch-lists.sh` downloads
them to `data/` (ignored by git), and you accept the list's own terms when you run it. If you publish results from
Tranco, cite Le Pochat et al., NDSS 2019.

## What it does on the wire

- **Key exchange:** 7 handshake-only probes, one at a time: classical TLS 1.3, ML-KEM only, PQ preference, the old
  Kyber draft, split and same-size padded hellos, NIST curves only. An 8th runs only to confirm a result. Every probe
  also offers ML-DSA-44/65/87. Only the server's first reply (ServerHello or alert) is read; no application data is sent.
- **Retries and rate limits:** "broken" (the server answers classical hellos but not the post-quantum one) is reported
  only when the group the server took on the classical probe was in the post-quantum hello too. A silent probe gets
  more tries. A server that rate limits is detected, and its silent probes are left out of the diagnosis, with a warning.
- **Group survey:** one more hello per post-quantum group (SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024),
  with a CNSA 2.0 note.
- **Certificate check:** completes one key exchange to decrypt the server's Certificate and CertificateVerify, then
  hangs up without sending Finished. It reports the chain, the signature scheme, and whether the server serves ML-DSA.
- **Trust** (feature `trust`): the chain checked against Mozilla's roots (webpki-roots), expiry and host name, with
  rustls-webpki and pure-Rust signature code. No revocation check.
- **QUIC:** a QUIC v1 Initial carrying the ClientHello, protected with the RFC 9001 Initial keys. The server's
  Initial is decrypted to read its ServerHello.
- **DTLS:** DTLS 1.3 and 1.2 hellos over UDP. HelloVerifyRequest / HelloRetryRequest cookies are answered once.
- **SSH:** reads the server's KEXINIT and hangs up, with no key exchange and no login.
- **`--audit`:** about 60 ordinary hellos, paced. Weak features are mapped to known issues **by configuration only**:
  no exploit or padding-oracle probe is ever sent.
- **Fingerprint:** six more hellos, each offering one classical group with no key share. The server's exact group
  list identifies the TLS library's default list, or shows that the list was set by hand.

## As a library

```toml
[dependencies]
pqdoctor = { git = "https://github.com/Kalyan-Deva/pqdoctor", tag = "v<version>" }
```

`pqdoctor::check_with(host, port, &Options::default())` runs the seven key-exchange probes, the certificate check, the
HTTP `Server` header request and every address. Every other check is off in `Options::default()` and turned on per
field. New JSON fields are left out when a check didn't run, and cause codes are only ever added.
`crates/pqdoctor-wasm` builds the engine for WebAssembly (`default-features = false`).

## What isn't in this repository

The binaries on npm and apt.pqdoctor.com are built from this code plus modules whose source isn't public: the
TLS proxy (`pqdoctor proxy`, `identity-bridge`), `rollout`, `converge`, `assure`, `pki`, `exposure`, `dash`, and the
team commands (`inventory`, `tickets`, `push`, `agent`). A build from this repository has everything listed under
[Use](#use). One difference: `sidecar`, when cloudflared doesn't fit, proposes Caddy here and `pqdoctor proxy` in the
full build. Flarebox, the desktop app, is a separate product.

## Repository layout

| Path | What |
|---|---|
| `crates/pqdoctor` | the engine (library) and the `pqdoctor` command |
| `crates/pqdoctor-wasm` | the engine as a WebAssembly module |
| `lab/servers` | small TLS servers (Perl, Python, Node, Go) used by the ignored lab tests |
| `lab/devices` | the `devices` lab: software stand-ins for network devices in Linux network namespaces |
| `lab/consistency` | the consistency lab: one name's addresses and IPv4/IPv6 with known mixes, in network namespaces |
| `lab/idn/gen_tables.py` | generates `src/idn_tables.rs` from the Unicode data |
| `scripts/fetch-lists.sh` | downloads the ranked site lists (not redistributed here) |

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Every commit needs a `Signed-off-by` line
(the [Developer Certificate of Origin](https://developercertificate.org/)). There is no CLA.

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Licence

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attributions.

Versions 0.1.0 to 0.4.0 were published under the MIT licence (on crates.io, where they are now yanked; 0.6.4 is the next there; and 0.4.0
also on npm and apt). Versions 0.5.0, 0.5.1, 0.6.0 and 0.6.2 were published as free-to-use binaries under a proprietary
licence. There were no versions 0.4.1 or 0.6.1. The npm and apt packages are the full build, under the pqdoctor binary
licence; the code in this repository is Apache-2.0 whichever way you get it.

pqdoctor is not affiliated with Cloudflare or with any TLS library or vendor it names.
