//! The apply lab: `pqdoctor fix --apply`'s flow (backup → write → test → reload → re-check →
//! keep or roll back) against real TLS servers and real config files. Writes `lab/APPLY-LAB.md`.
//!
//! Servers: `lab/servers/conf-tls-server.pl` (Perl Net::SSLeay, OpenSSL 3.6) re-reads an
//! nginx-style `ssl_ecdh_curve` on every connection, so "reload" is instant; `perl-tls-server.pl`
//! ignores the file (a TLS terminator the config doesn't control). Config tests, like `nginx -t`:
//! `conf-check.pl` (OpenSSL 3.6) and `conf-check.py` (Python's OpenSSL 3.0, which has no ML-KEM).
//!
//! Needs Go (certificates), Perl with IO::Socket::SSL on OpenSSL 3.5+ (LAB_PERL) and Python on
//! OpenSSL < 3.5 (LAB_PYTHON). Opt-in:
//!     cargo test -p pqdoctor --test apply_lab -- --ignored --nocapture

mod ports;

use pqdoctor::apply::{self, Outcome, Probe, RecheckPolicy, ShellRunner};
use pqdoctor::{check_with, fix, Options, Verdict};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The repository's lab/ folder: the first ancestor of this crate that has lab/servers (the crate
/// sits at crates/pqdoctor in the public repository and at src-tauri/crates/pqdoctor in Flarebox).
fn lab_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().map(|d| d.join("lab")).find(|l| l.join("servers").is_dir()).expect("no lab/servers above this crate")
}

fn perl() -> String {
    std::env::var("LAB_PERL").unwrap_or_else(|_| "perl".into())
}

fn python() -> String {
    std::env::var("LAB_PYTHON").unwrap_or_else(|_| "python".into())
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    ports::tcp()
}

fn wait_listening(port: u16) {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(20) {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            std::thread::sleep(Duration::from_millis(200));
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("server on {port} never listened");
}

fn probe(port: u16) -> Probe {
    let opts = Options { http_header: false, auth: false, groups: false, fingerprint: false, all_addresses: false, ..Default::default() };
    match check_with("127.0.0.1", port, &opts) {
        Ok(r) => {
            let pq = matches!(r.verdict, Verdict::Pq | Verdict::PqWithWarning);
            Probe { pq, reachable: r.verdict != Verdict::Unreachable, addresses: 1, pq_addresses: pq as usize, summary: format!("{} ({})", r.headline, r.cause_code.code()) }
        }
        Err(e) => Probe { pq: false, reachable: false, addresses: 1, pq_addresses: 0, summary: e },
    }
}

const CONF: &str = "server {\n    listen 443 ssl;\n    ssl_certificate cert.pem;\n    ssl_certificate_key key.pem;\n    ssl_ecdh_curve X25519:prime256v1;\n}\n";

struct Case {
    name: &'static str,
    /// The server reads the config file (true) or ignores it (false).
    reads_conf: bool,
    /// The config test: "pl" (OpenSSL 3.6) or "py" (OpenSSL 3.0).
    test: &'static str,
    /// "ok", "new" (fails only on the new config), "always"
    reload: &'static str,
    expect: Outcome,
}

#[test]
#[ignore]
fn apply_lab() {
    let tmp = std::env::temp_dir().join(format!("pqdoctor-apply-lab-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    // Copies of the checkers in a path without spaces (cmd /C quoting).
    for f in ["conf-check.pl", "conf-check.py"] {
        std::fs::copy(lab_dir().join("servers").join(f), tmp.join(f)).unwrap();
    }
    // Reloads as script files (cmd /C mangles quoted -e code): one that fails only when the
    // config names ML-KEM, one that always fails.
    std::fs::write(tmp.join("reload-new.pl"), r#"open(my $f, '<', $ARGV[0]) or exit 0; local $/; my $t = <$f>; if ($t =~ /MLKEM/) { print STDERR "Job for nginx.service failed\n"; exit 3 } exit 0;"#).unwrap();
    std::fs::write(tmp.join("reload-always.pl"), r#"print STDERR "Job for nginx.service failed\n"; exit 3;"#).unwrap();
    let go_bin = tmp.join("labserver.exe");
    assert!(Command::new("go").args(["build", "-o"]).arg(&go_bin).arg(".").current_dir(lab_dir().join("servers").join("go")).status().expect("go").success());
    let certs = tmp.join("certs");
    assert!(Command::new(&go_bin).arg("gencert").arg(&certs).status().unwrap().success());

    let cases = [
        Case { name: "Library has ML-KEM (OpenSSL 3.6), group list pinned to X25519:prime256v1", reads_conf: true, test: "pl", reload: "ok", expect: Outcome::Applied },
        Case { name: "Library without ML-KEM (OpenSSL 3.0 rejects the group, like nginx -t would)", reads_conf: true, test: "py", reload: "ok", expect: Outcome::TestFailed },
        Case { name: "Config accepted, but something else terminates TLS (the file doesn't control it)", reads_conf: false, test: "pl", reload: "ok", expect: Outcome::RolledBack },
        Case { name: "Config accepted, but the reload fails on the new config", reads_conf: true, test: "pl", reload: "new", expect: Outcome::RolledBack },
        Case { name: "The reload fails every time, so the rollback's reload fails too", reads_conf: true, test: "pl", reload: "always", expect: Outcome::RollbackFailed },
    ];

    let mut md = String::from("# Apply lab — `pqdoctor fix --apply` against real servers\n\nGenerated by `cargo test -p pqdoctor --test apply_lab -- --ignored`. Each case: a real TLS server, a real nginx-style config file, the fix pqdoctor plans for it (`fix::plan`), then the apply flow (backup → write → config test → reload → re-check from outside → keep or roll back). \"Restored\" means the file is byte-identical to the original afterwards.\n\n| Case | Expected | Outcome | File afterwards | Server afterwards | Steps |\n|---|---|---|---|---|---|\n");
    let mut failures = Vec::new();
    for (i, c) in cases.iter().enumerate() {
        let dir = tmp.join(format!("case{i}"));
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("nginx.conf");
        std::fs::write(&conf, CONF).unwrap();
        let port = free_port();
        let script = if c.reads_conf { "conf-tls-server.pl" } else { "perl-tls-server.pl" };
        let mut cmd = Command::new(perl());
        cmd.arg(lab_dir().join("servers").join(script)).arg(port.to_string());
        if c.reads_conf {
            cmd.arg(&conf);
        } else {
            cmd.arg("X25519:P-256");
        }
        let _server = Server(cmd.arg(&certs).stdout(Stdio::null()).spawn().expect("perl"));
        wait_listening(port);
        let before = probe(port);
        assert!(before.reachable && !before.pq, "{}: starts not PQ ({})", c.name, before.summary);

        let plan = fix::plan(fix::Stack::Nginx, CONF);
        let new = plan.new_text.expect("the fix changes the file");
        let test = vec![match c.test {
            "pl" => format!("{} {} {}", perl(), tmp.join("conf-check.pl").display(), conf.display()),
            _ => format!("{} {} {}", python(), tmp.join("conf-check.py").display(), conf.display()),
        }];
        let reload = vec![match c.reload {
            "new" => format!("{} {} {}", perl(), tmp.join("reload-new.pl").display(), conf.display()),
            "always" => format!("{} {}", perl(), tmp.join("reload-always.pl").display()),
            _ => format!("{} -e 1", perl()),
        }];
        let mut runner = ShellRunner;
        let mut prober = || probe(port);
        let rep = apply::apply(&conf, &new, &test, &reload, &mut runner, &mut prober, RecheckPolicy { attempts: 3, wait: Duration::from_millis(400) }, &mut |s| println!("  [{i}] {} {} {}", if s.ok { "ok " } else { "ERR" }, s.step, s.detail));

        let now = std::fs::read_to_string(&conf).unwrap();
        let file = if now == CONF { "restored ✅".to_string() } else if now == new { "fixed".to_string() } else { "CHANGED ❌".to_string() };
        let after = probe(port);
        let server = format!("{} ({})", if after.pq { "PQ" } else if after.reachable { "answering, not PQ" } else { "DOWN" }, after.summary);
        let ok = rep.outcome == c.expect && match rep.outcome {
            Outcome::Applied => after.pq && now == new,
            // The file is still restored; the report must hand over the manual steps.
            Outcome::RollbackFailed => now == CONF && !rep.manual.is_empty(),
            _ => after.reachable && now == CONF,
        };
        if !ok {
            failures.push(c.name);
        }
        let steps = rep.steps.iter().map(|s| format!("{}{}", s.step, if s.ok { "" } else { "✘" })).collect::<Vec<_>>().join(" → ");
        md += &format!("| {} | {:?} | {:?} {} | {file} | {server} | {steps} |\n", c.name, c.expect, rep.outcome, if ok { "✅" } else { "❌" });
        println!("{}: {:?} — {}", c.name, rep.outcome, rep.reason.unwrap_or_default());
    }
    md += &format!("\n**{} / {} cases as expected.** Whenever the fix wasn't kept, the file is byte-identical to the original; when even the rollback's reload fails, the run says so (`RollbackFailed`) and prints the manual restore commands instead of claiming success.\n", cases.len() - failures.len(), cases.len());
    std::fs::write(lab_dir().join("APPLY-LAB.md"), md).unwrap();
    assert!(failures.is_empty(), "failed: {failures:?}");
}
