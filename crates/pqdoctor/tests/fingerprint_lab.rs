//! Fingerprint calibration: how real TLS libraries answer when offered one group at a time, and
//! a few key-share / preference probes. The remote fingerprint's rules come from this table, not
//! from memory. Writes `lab/fingerprint/CALIBRATION.md`.
//!
//! Needs Go 1.24+, Node 24+ (OpenSSL 3.5), Python whose `ssl` links an OpenSSL older than 3.5
//! (`python`, or LAB_PYTHON), and Perl with IO::Socket::SSL on OpenSSL 3.5+ (`perl`, or LAB_PERL,
//! e.g. Strawberry Perl's). `openssl s_server` on Windows stalls on one connection, so it isn't used.
//! Opt-in:
//!     cargo test -p pqdoctor --test fingerprint_lab -- --ignored --nocapture

mod ports;

use pqdoctor::{group_name, hello_for, probe, Hello, Reply, Send, TLS13};
use pqdoctor::{SECP256R1, SECP256R1_MLKEM768, SECP384R1, SECP384R1_MLKEM1024, MLKEM768, X25519, X25519_MLKEM768};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SECP521R1: u16 = 0x0019;
const X448: u16 = 0x001e;
const FFDHE2048: u16 = 0x0100;
const FFDHE3072: u16 = 0x0101;

/// Offered one at a time, with no key share: a group the server supports comes back as a
/// HelloRetryRequest naming it.
const SINGLE: [u16; 11] = [X25519, SECP256R1, SECP384R1, SECP521R1, X448, FFDHE2048, FFDHE3072, X25519_MLKEM768, SECP256R1_MLKEM768, SECP384R1_MLKEM1024, MLKEM768];

/// The repository's lab/ folder: the first ancestor of this crate that has lab/servers (the crate
/// sits at crates/pqdoctor in the public repository and at src-tauri/crates/pqdoctor in Flarebox).
fn lab_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().map(|d| d.join("lab")).find(|l| l.join("servers").is_dir()).expect("no lab/servers above this crate")
}

fn free_port() -> u16 {
    ports::tcp()
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_listening(port: u16) {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(20) {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            // s_server takes the readiness connection as a client; let it give up on it.
            std::thread::sleep(Duration::from_millis(300));
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("server on {port} never listened");
}

#[derive(Clone)]
enum Setup {
    /// Python ssl: one curve (set_ecdh_curve) or "default"
    Py(String),
    /// Perl Net::SSLeay: an OpenSSL group list or "default"
    Perl(String),
    Node(String),
    /// Go: (curves or "default", GODEBUG=tlsmlkem=0)
    Go(String, bool),
}

struct Case {
    name: String,
    /// What the fingerprint should conclude about ML-KEM support in the library.
    library_has_mlkem: bool,
    setup: Setup,
}

fn py() -> String {
    std::env::var("LAB_PYTHON").unwrap_or_else(|_| "python".into())
}

fn perl() -> String {
    std::env::var("LAB_PERL").unwrap_or_else(|_| "perl".into())
}

fn stdout_of(cmd: &str, args: &[&str]) -> String {
    String::from_utf8_lossy(&Command::new(cmd).args(args).output().expect(cmd).stdout).trim().to_string()
}

fn start(setup: &Setup, certs: &Path, go_bin: &Path) -> (Server, u16) {
    let port = free_port();
    let child = match setup {
        Setup::Py(curve) => Command::new(py()).arg(lab_dir().join("servers").join("py-tls-server.py")).args([port.to_string(), curve.clone()]).arg(certs).stdout(Stdio::null()).spawn().expect("python"),
        Setup::Perl(groups) => Command::new(perl()).arg(lab_dir().join("servers").join("perl-tls-server.pl")).args([port.to_string(), groups.clone()]).arg(certs).stdout(Stdio::null()).spawn().expect("perl"),
        Setup::Node(groups) => Command::new("node")
            .arg(lab_dir().join("servers").join("node-tls-server.mjs"))
            .args([port.to_string(), groups.clone(), "default".into()])
            .arg(certs)
            .stdout(Stdio::null())
            .spawn()
            .expect("node"),
        Setup::Go(curves, off) => {
            let mut c = Command::new(go_bin);
            c.args(["serve", &port.to_string(), curves]).arg(certs).stdout(Stdio::null());
            if *off {
                c.env("GODEBUG", "tlsmlkem=0");
            }
            c.spawn().unwrap()
        }
    };
    let s = Server(child);
    wait_listening(port);
    (s, port)
}

fn tls13_only(groups: &[u16], shares: &[u16]) -> Hello {
    Hello { versions: vec![TLS13], ..hello_for(&Some("localhost".into()), groups, shares) }
}

fn ask(addr: SocketAddr, h: &Hello) -> Reply {
    std::thread::sleep(Duration::from_millis(60));
    let r = probe(addr, h, Send::Whole);
    if r.silent() {
        std::thread::sleep(Duration::from_millis(400));
        return probe(addr, h, Send::Whole);
    }
    r
}

/// A short code for a reply: "HRR:X448", "SH:X25519", "alert:handshake_failure", …
fn code(r: &Reply) -> String {
    match r {
        Reply::Hello { hrr, version, group, .. } => {
            let g = group.map(group_name).unwrap_or_else(|| "-".into());
            let v = if *version == TLS13 { "" } else { "(1.2)" };
            format!("{}{v}:{g}", if *hrr { "HRR" } else { "SH" })
        }
        Reply::Alert { description, .. } => format!("alert:{}", pqdoctor::alert_name(*description)),
        other => pqdoctor::summarize(other),
    }
}

struct Row {
    name: String,
    has_mlkem: bool,
    single: Vec<String>,
    extra: Vec<(String, String)>,
    sh_exts: String,
}

fn measure(addr: SocketAddr) -> (Vec<String>, Vec<(String, String)>, String) {
    let single: Vec<String> = SINGLE.iter().map(|g| code(&ask(addr, &tls13_only(&[*g], &[])))).collect();
    // Preference and key-share handling: which group does it pick or ask for?
    let probes: Vec<(&str, Vec<u16>, Vec<u16>)> = vec![
        ("[P-256, X25519] no share", vec![SECP256R1, X25519], vec![]),
        ("[X25519, P-256] no share", vec![X25519, SECP256R1], vec![]),
        ("[X25519, P-256] share P-256", vec![X25519, SECP256R1], vec![SECP256R1]),
        ("[P-384, P-256, X25519] no share", vec![SECP384R1, SECP256R1, X25519], vec![]),
        ("[X448, X25519] no share", vec![X448, X25519], vec![]),
        ("[MLKEM, X25519, P-256] share P-256", vec![X25519_MLKEM768, X25519, SECP256R1], vec![SECP256R1]),
        ("[ffdhe2048, P-256] no share", vec![FFDHE2048, SECP256R1], vec![]),
    ];
    let extra = probes.into_iter().map(|(n, g, s)| (n.to_string(), code(&ask(addr, &tls13_only(&g, &s))))).collect();
    let sh = ask(addr, &tls13_only(&[X25519, SECP256R1], &[X25519]));
    let sh_exts = match sh {
        Reply::Hello { extensions, .. } => extensions.iter().map(|e| format!("{e}")).collect::<Vec<_>>().join(","),
        r => code(&r),
    };
    (single, extra, sh_exts)
}

#[test]
#[ignore]
fn fingerprint_lab() {
    let vo = format!("OpenSSL {}", stdout_of(&py(), &["-c", "import ssl; print(ssl.OPENSSL_VERSION.split()[1])"]));
    let vn = format!("OpenSSL {}", stdout_of(&perl(), &["-MNet::SSLeay", "-e", "print((split ' ', Net::SSLeay::SSLeay_version(0))[1])"]));

    let tmp = std::env::temp_dir().join(format!("pqdoctor-fp-lab-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let go_bin = tmp.join("labserver.exe");
    assert!(Command::new("go").args(["build", "-o"]).arg(&go_bin).arg(".").current_dir(lab_dir().join("servers").join("go")).status().expect("go").success());
    let certs = tmp.join("certs");
    assert!(Command::new(&go_bin).arg("gencert").arg(&certs).status().unwrap().success());
    let node_ssl = String::from_utf8_lossy(&Command::new("node").args(["-p", "process.versions.openssl"]).output().unwrap().stdout).trim().to_string();

    let ossl30_default = "X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192";
    let cases = vec![
        Case { name: format!("Python / {vo}, default groups"), library_has_mlkem: false, setup: Setup::Py("default".into()) },
        Case { name: format!("Python / {vo}, one curve: prime256v1"), library_has_mlkem: false, setup: Setup::Py("prime256v1".into()) },
        Case { name: format!("Python / {vo}, one curve: X25519"), library_has_mlkem: false, setup: Setup::Py("X25519".into()) },
        Case { name: format!("Perl / {vn}, default groups"), library_has_mlkem: true, setup: Setup::Perl("default".into()) },
        Case { name: format!("Perl / {vn}, groups X25519:P-256"), library_has_mlkem: true, setup: Setup::Perl("X25519:P-256".into()) },
        Case { name: format!("Perl / {vn}, groups P-256:P-384"), library_has_mlkem: true, setup: Setup::Perl("P-256:P-384".into()) },
        Case { name: format!("Perl / {vn}, groups prime256v1"), library_has_mlkem: true, setup: Setup::Perl("prime256v1".into()) },
        Case { name: format!("Perl / {vn}, OpenSSL 3.0's default list spelled out"), library_has_mlkem: true, setup: Setup::Perl(ossl30_default.into()) },
        Case { name: format!("Node / OpenSSL {node_ssl}, default groups"), library_has_mlkem: true, setup: Setup::Node("default".into()) },
        Case { name: format!("Node / OpenSSL {node_ssl}, groups X25519:P-256"), library_has_mlkem: true, setup: Setup::Node("X25519:P-256".into()) },
        Case { name: "Go, default curves, GODEBUG=tlsmlkem=0 (pre-1.24)".into(), library_has_mlkem: false, setup: Setup::Go("default".into(), true) },
        Case { name: "Go, CurvePreferences X25519,P-256".into(), library_has_mlkem: true, setup: Setup::Go("X25519,P-256".into(), false) },
        Case { name: "Go, default curves".into(), library_has_mlkem: true, setup: Setup::Go("default".into(), false) },
    ];

    let mut rows = Vec::new();
    for c in &cases {
        let (_server, port) = start(&c.setup, &certs, &go_bin);
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let (single, extra, sh_exts) = measure(addr);
        println!("{}\n  single: {}\n  extra: {:?}\n  SH exts: {sh_exts}", c.name, single.join(" "), extra);
        rows.push(Row { name: c.name.clone(), has_mlkem: c.library_has_mlkem, single, extra, sh_exts });
    }

    let mut md = String::new();
    md += "# Fingerprint calibration\n\nGenerated by `cargo test -p pqdoctor --test fingerprint_lab -- --ignored`. ";
    md += &format!("Servers: Python ssl ({vo}), Perl Net::SSLeay ({vn}), Node (OpenSSL {node_ssl}), Go lab server. Every probe is a TLS 1.3-only ClientHello.\n\n");
    md += "## One group at a time, no key share\n\nA supported group comes back as a HelloRetryRequest naming it (`HRR:<group>`).\n\n";
    md += "| Server | ML-KEM in library |";
    for g in SINGLE {
        md += &format!(" {} |", group_name(g));
    }
    md += "\n|---|---|";
    md += &"---|".repeat(SINGLE.len());
    md += "\n";
    for r in &rows {
        md += &format!("| {} | {} |", r.name, if r.has_mlkem { "yes" } else { "no" });
        for s in &r.single {
            md += &format!(" {} |", if s.starts_with("HRR:") { "✅".to_string() } else { s.replace('|', "/") });
        }
        md += "\n";
    }
    md += "\n## Preference and key-share probes\n\n| Server |";
    let names: Vec<String> = rows[0].extra.iter().map(|(n, _)| n.clone()).collect();
    for n in &names {
        md += &format!(" {n} |");
    }
    md += " ServerHello extensions |\n|---|";
    md += &"---|".repeat(names.len() + 1);
    md += "\n";
    for r in &rows {
        md += &format!("| {} |", r.name);
        for (_, v) in &r.extra {
            md += &format!(" {v} |");
        }
        md += &format!(" {} |\n", r.sh_exts);
    }
    let dir = lab_dir().join("fingerprint");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("CALIBRATION.md"), md).unwrap();
}
