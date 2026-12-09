# Contributing to pqdoctor

Thanks for helping. Bug reports, test cases from real servers, fixes and documentation are all
welcome.

- **Security problems:** please don't open an issue. See [SECURITY.md](SECURITY.md).
- **Bugs:** open an issue with `pqdoctor --version`, your OS, the command, what you expected and what
  happened. `--format json` output helps a lot. Leave out hostnames you aren't allowed to share.
- **Larger changes:** open an issue first so we can agree on the approach before you spend time on
  it. A change to what pqdoctor sends on the wire, or to a verdict, needs a reason and a test.

## Build and test

You need Rust stable, at least the version in `rust-version` in `crates/pqdoctor/Cargo.toml`
(1.87 today).

```sh
cargo build --release -p pqdoctor        # → target/release/pqdoctor (pqdoctor.exe on Windows)
cargo test -p pqdoctor                   # unit and integration tests
```

Feature sets that must keep building:

```sh
cargo build -p pqdoctor                                          # default features
cargo check -p pqdoctor --no-default-features --features http    # the smallest CLI build
```

On Windows, `pqdoctor-wasm` doesn't link as a native test binary (duplicate symbols), so leave it
out of workspace-wide runs:

```sh
cargo test --workspace --exclude pqdoctor-wasm
```

The WebAssembly module is built with:

```sh
cargo build -p pqdoctor-wasm --target wasm32-unknown-unknown --release
```

### Golden ClientHellos

`tests/golden_hellos.rs` compares every ClientHello pqdoctor builds with the bytes in
`crates/pqdoctor/tests/fixtures/hellos/`. If you change a hello on purpose, rewrite the files and say
why in the commit message:

```sh
PQDOCTOR_BLESS=1 cargo test -p pqdoctor --test golden_hellos
```

### Lab tests (optional)

Some tests start real TLS servers (Perl with Net::SSLeay, Python, Node, Go) from `lab/servers/` and
are marked `#[ignore]`, so a normal `cargo test` skips them:

```sh
cargo test -p pqdoctor --test apply_lab -- --ignored --nocapture
cargo test -p pqdoctor --test fingerprint_lab -- --ignored --nocapture
```

Only run pqdoctor against servers you own or are allowed to test. Tests must not reach the internet
unless they are `#[ignore]` and say so.

## Pull requests

- One topic per pull request, with a test that fails before the change and passes after it.
- Keep `cargo test -p pqdoctor` passing.
- Write commit messages that say what changed and why.
- Every commit must be signed off (see below).

## Developer Certificate of Origin (DCO)

pqdoctor uses the Developer Certificate of Origin instead of a contributor licence agreement. By
signing off a commit you state that you wrote it, or otherwise have the right to submit it, under
this project's licence. The full text:

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

To sign off, add a `Signed-off-by` line with your real name and an email you can be reached at. Git
does it for you with `-s`:

```sh
git commit -s -m "fix: read a HelloRetryRequest split across two records"
```

which adds:

```
Signed-off-by: Your Name <you@example.org>
```

Forgot? Amend the last commit with `git commit --amend -s --no-edit`, or sign off a whole branch with
`git rebase --signoff main`, then force-push your branch.

You can use GitHub's no-reply address (`ID+username@users.noreply.github.com`) if you don't want to
publish your email; it has to match the commit's author.

## Licence

By contributing, you agree that your contribution is licensed under the project's licence
(see [LICENSE](LICENSE)).

<Review notes, delete before publishing:
 - Commands assume the proposed public layout (workspace root with crates/pqdoctor and
   crates/pqdoctor-wasm). In today's private repo the same commands run from src-tauri/
   (README.md:146-147, :179) and the fixtures are at src-tauri/crates/pqdoctor/tests/fixtures/hellos.
 - The "smallest CLI build" line assumes the split in 01-scope.md; today the binary needs feature
   "http" (Cargo.toml [[bin]] required-features) and the no-proxy set checked was "trust,http".
 - The lab tests need lab/servers/ to be published with the crate (01-scope.md section 2).
 - No rustfmt.toml, clippy.toml or rust-toolchain file exists in the repo, so no fmt/clippy rule is
   stated; add one if the owner wants it enforced.
 - If the licence chosen is AGPL-3.0 and the owner keeps shipping closed modules in the same binary,
   a DCO is not enough; see 00-summary.md, decision 2.>
