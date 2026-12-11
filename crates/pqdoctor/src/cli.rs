//! The pqdoctor command line: parsing, the commands, `--help`, the man page and the completions.
//! A binary calls [`run`] with the commands it adds ([`Extension`]); the public binary adds none.
//!
//! ```text
//! pqdoctor <host[:port]> [options]
//! pqdoctor scan <file> [options]
//! pqdoctor ssh | quic | dtls <host[:port]>
//! pqdoctor mail <domain> [--resolver IP] [--submission]
//! pqdoctor grade <domain> [--no-mail]
//! pqdoctor diff <old.jsonl> <new.jsonl>
//! pqdoctor devices <CIDR|host|file>... [--ports LIST] [--udp-ports LIST]
//! pqdoctor fix --config PATH [--stack S] [--write]
//! pqdoctor local
//! pqdoctor sidecar <host> [--kind cloudflared|pqdoctor|caddy]
//! pqdoctor plan <results.jsonl>... [--ranks FILE] [--budget N]
//! pqdoctor completions <shell> | man
//! ```
//!
//! Same engine (and the same verdicts, causes and fixes) as Flarebox's PQ check.

use crate::grade::{Evidence, GradeReport};
use crate::mail::{MailReport, MailVerdict};
use crate::output::{self, Format, Item};
use crate::quic::QuicReport;
use crate::scan::{self, Record, ScanOptions, Target};
use crate::ssh::{SshReport, SshVerdict};
use crate::{Options, Proxy, Report, Starttls, StarttlsMode, Verdict};
use std::collections::HashSet;
use std::io::{IsTerminal, Write};
use std::process::ExitCode;


/// One row of the option table: name without `--`, the value's placeholder, a one-line help.
pub type Opt = (&'static str, Option<&'static str>, &'static str);

/// How an extension's command runs.
pub enum Run {
    /// Its own parser: everything after the command name, before the config file or any option is read.
    Raw(fn(&[String]) -> ExitCode),
    /// The shared parser (with this extension's options added); gets the parsed options and the arguments
    /// after the command name.
    Parsed(fn(&Args, &[String]) -> ExitCode),
}

/// A command the binary adds to the core command line: its name, where it shows in the command list,
/// `--help`, the man page and the completions, and what runs it. The public binary has none.
pub struct Extension {
    pub name: &'static str,
    /// Listed after this command (completions, the dashboard's command list).
    pub after: &'static str,
    /// Lines for `--help`'s command list, and the core command they follow (`devices` or `sidecar`).
    pub usage: &'static str,
    pub usage_after: &'static str,
    /// A `--help` section of its own (title line included), put before "Fix options:".
    pub section: &'static str,
    /// roff for the man page's SYNOPSIS (after sidecar's lines), and a DESCRIPTION paragraph (plain text).
    pub synopsis: &'static str,
    pub man: &'static str,
    /// Options this extension adds to the shared parser, listed after the core option `options_after`.
    pub options: &'static [Opt],
    pub options_after: &'static str,
    /// Checks one of its options' values as it is read (`--github OWNER/REPO`).
    pub check_value: fn(&str, &str) -> Result<(), String>,
    /// Checks the parsed command line as a whole (also for commands that aren't its own).
    pub validate: fn(&Args) -> Result<(), String>,
    pub run: Run,
}

/// For [`Extension::check_value`] and [`Extension::validate`] when there is nothing to check.
pub fn no_check(_: &str, _: &str) -> Result<(), String> {
    Ok(())
}
pub fn no_validate(_: &Args) -> Result<(), String> {
    Ok(())
}

impl Args {
    /// The last value given for an extension's option (`--to URL`).
    pub fn ext_value(&self, name: &str) -> Option<&str> {
        self.ext.iter().rev().find(|(n, _)| n == name).and_then(|(_, v)| v.as_deref())
    }
    /// Whether an extension's flag was given (`--once`).
    pub fn ext_flag(&self, name: &str) -> bool {
        self.ext.iter().any(|(n, _)| n == name)
    }
}

fn ext_option<'a>(ext: &'a [Extension], name: &str) -> Option<(&'a Extension, bool)> {
    ext.iter().find_map(|e| e.options.iter().find(|o| o.0 == name).map(|o| (e, o.1.is_some())))
}

fn parsed_extension<'a>(ext: &'a [Extension], name: &str) -> Option<&'a Extension> {
    ext.iter().find(|e| e.name == name && matches!(e.run, Run::Parsed(_)))
}

/// `--help`: the core text with each extension's lines and sections in their places.
pub fn usage(ext: &[Extension]) -> String {
    let mut o = USAGE_CORE.to_string();
    for slot in ["devices", "sidecar"] {
        let lines: String = ext.iter().filter(|e| e.usage_after == slot).map(|e| e.usage).collect();
        o = o.replacen(&format!("\u{1}{slot}\n"), &lines, 1);
    }
    let sections: String = ext.iter().map(|e| e.section).collect();
    o.replacen("\u{1}sections\n", &sections, 1)
}

/// The option table: the core's, with each extension's options after the row it names.
pub fn options(ext: &[Extension]) -> Vec<Opt> {
    let mut o: Vec<Opt> = OPTIONS_CORE.to_vec();
    for e in ext.iter().filter(|e| !e.options.is_empty()) {
        let at = o.iter().position(|x| x.0 == e.options_after).map_or(o.len(), |i| i + 1);
        o.splice(at..at, e.options.iter().copied());
    }
    o
}

/// The command names (completions, the dashboard): the core's, each extension after the one it names.
pub fn commands(ext: &[Extension]) -> Vec<&'static str> {
    let aliases = COMMANDS_CORE.len() - ALIASES.len();
    let (mut o, tail): (Vec<_>, Vec<_>) = (COMMANDS_CORE[..aliases].to_vec(), COMMANDS_CORE[aliases..].to_vec());
    for e in ext {
        let at = o.iter().position(|c| *c == e.after).map_or(o.len(), |i| i + 1);
        o.insert(at, e.name);
    }
    o.extend(tail);
    o
}

const USAGE_CORE: &str = "pqdoctor — is this server post-quantum, and if not, why?

Usage:
  pqdoctor <host[:port]> [options]        check one server ([v6addr]:port for IPv6)
  pqdoctor scan <file|-> [options]        check a list (one host per line, host:port,
                                          https:// URLs or Tranco 'rank,domain' CSV)
  pqdoctor ssh <host[:port]>              an SSH server's key exchange (port 22; also
                                          ssh://[user@]host[:port])
  pqdoctor quic <host[:port]>             the key exchange over QUIC v1 (UDP, port 443)
  pqdoctor dtls <host:port>               DTLS 1.3 / 1.2 over UDP
  pqdoctor ech <host[:port]> [--resolver IP] [--json]
                                          Encrypted Client Hello: the config in DNS (HTTPS
                                          record), whether its HPKE key exchange is
                                          post-quantum, and a handshake that tries it
  pqdoctor mail <domain>                  the domain's mail servers (MX), each checked on
                                          port 25 (SMTP STARTTLS): post-quantum, mixed or not
  pqdoctor grade <domain>                 one letter for the domain (A+ to F): <domain> and
                                          www.<domain> on 443, the certificate, and mail
  pqdoctor diff <old.jsonl> <new.jsonl>   what got fixed, regressed or changed
  pqdoctor devices <CIDR|host|file>...    the TLS, SSH and DTLS services on the devices of your
                                          own network (private ranges only unless
                                          --allow-public), each checked, with what the device
                                          is from its certificate and banners
                                          (pqdoctor devices --help)
\u{1}devices\n  pqdoctor fix --config PATH [--stack S] [--write]
                                          put the PQ group first in a server config, or
                                          ML-KEM in a strongSwan VPN
                                          (prints a diff; --write keeps a .bak)
  pqdoctor sidecar <host>                 a PQ sidecar for a server whose library can't do
                                          ML-KEM: cloudflared, pqdoctor proxy or Caddy config,
                                          steps, undo
\u{1}sidecar\n  pqdoctor local                          on the server itself: which TLS library each
                                          server program uses, and whether it has ML-KEM
  pqdoctor plan <results.jsonl>...        from scan results: the few fixes that make the
                                          most traffic post-quantum, in order
  pqdoctor completions bash|zsh|fish|powershell
  pqdoctor man                            the manual page (roff)
  pqdoctor --help | --version

Workflow names (each is the command on the right: same options, output and exit codes):
  pqdoctor check <host>                   = pqdoctor <host>
  pqdoctor diagnose <host>                = pqdoctor <host> --audit --middlebox --groups
                                            --fingerprint
  pqdoctor verify <host>                  = pqdoctor <host> --confirm
  Options given explicitly still win (diagnose h --no-groups).

Output:
  --format F        text (default), json, csv, html, sarif or junit
  --json            the same as --format json
  --cbom FILE       write a CycloneDX 1.6 CBOM of what was checked
  --history FILE    append one JSON record per check to FILE (for `pqdoctor diff`)

Checks:
  --port N          port for hosts without one (default 443)
  --no-http         don't fetch the HTTP Server header (port 80) used to tailor fixes
  --no-auth         skip the certificate / ML-DSA check (on by default for one host)
  --auth            run it for scans too (2 to 5 more connections a host)
  --no-trust        don't validate the chain against Mozilla's roots
  --groups          survey every post-quantum group (on for one host; scans: opt-in)
  --no-groups       skip the group survey
  --slh-dsa         one more certificate probe offering only SLH-DSA
  --audit           TLS versions, TLS 1.2 cipher suites, weak features (~60 connections)
  --middlebox       split, fragmented and resized ClientHellos (8 connections)
  --resumption      two complete handshakes (full, then resumed with a session ticket): does the
                    resumed session keep post-quantum key exchange?
  --ticket-lineage N  N resumptions in a chain (2 to 8), each offering the newest ticket: which
                    connection each ticket came from, whether the server re-issues tickets, 0-RTT,
                    and whether a classical resumption is still protected by its lineage
  --prove-auth      a full handshake offering only ML-DSA: verifies the CertificateVerify signature
                    and the chain (to --anchor, or Mozilla's roots): proved, not just read
  --anchor FILE     trust anchors (PEM): your private CA's root(s), for --trust and --prove-auth
  --hrr-cost        on a post-quantum server: what a HelloRetryRequest costs a client that sends
                    only an X25519 share (3 rounds each way, medians; 6 connections)
  --size-limit      find the hello size at which the path stops answering (10–16 connections;
                    also run by --middlebox when its fixed sizes fail from some size up)
  --adaptive        with --history FILE: add the probes the last check of this host points to
                    (re-probes after a mixed result, the middlebox checks and a size search from
                    the earlier limit after a middlebox sign; again with re-probes when the
                    verdict changed). Never fewer probes than a normal check
  --locate          experimental, Linux: send the hello that fails with TTL 1, 2, … to find
                    between which hops it is stopped (with --middlebox or --size-limit, the
                    variant that failed; up to ~60 connections; router addresses as root)
  --quic            also the QUIC check on the same port (UDP)
  --dtls            also DTLS on the same port (UDP)
  --fingerprint     not PQ? say why one level down: config, library or provider (on for
                    one host; scans: opt-in; 6 more connections, only for non-PQ hosts)
  --no-fingerprint  skip it
  --confirm         one full TLS 1.3 handshake with another TLS library (rustls) to
                    confirm the probes (on for one host; scans: opt-in; 1 more connection)
  --no-confirm      skip it
  --shuffle-probes  send the key-exchange probes after the first in a random order
  --normal-profile  also send one browser-like hello (X25519MLKEM768 + X25519 shares) and
                    record its answer apart from the probes (1 more connection; on for one
                    host, for QSL)
  --group-order     on a post-quantum server: whose group order it follows (its own, or the
                    client's), from the normal-profile hello and the same hello with X25519
                    first (up to 2 more connections)
  --no-qsl          leave out the QSL v0.1 draft block (and the normal-profile hello)
  --origin IP       QSL: also check the origin directly at IP (same name), as its own path
  --cloudflare-logs FILE  QSL: Cloudflare HTTP request logs (NDJSON with OriginTLSKeyExchangeGroup)
                    measure the Cloudflare → origin hop for this host
  --controlled      QSL: the path is yours, so measure whether classical-only is refused
  --reprobe N       not PQ? check the same address up to N more times (default 1; 0 = off,
                    at most 5); a post-quantum answer among them makes the verdict mixed
  --local           also read the server software's versions on this machine (when
                    pqdoctor runs on the origin); they override the remote guess
  --starttls P      upgrade first: smtp, imap, pop3, ftp, xmpp, ldap, postgres, mysql,
                    rdp, or none (default: by port — 25/587 smtp, 143 imap, 110 pop3,
                    21 ftp, 5222 xmpp, 389 ldap, 5432 postgres, 3306 mysql, 3389 rdp)
  --proxy URL       every TCP connection through http://, socks5:// or socks5h://
                    (user:pass@ allowed); QUIC and DTLS can't use it
  --first-address   one host: only the first address (default: every address, up to 6)
  --all-addresses   scans: every address of each host, not just the first
  --family F        4, 6 or both (default): only that family's addresses. Without an
                    IPv6 route here, 6 is refused and both lists IPv6 as not checked
  --user-agent S    User-Agent for the Server header request
  --contact S       appended to the User-Agent, e.g. an email or URL for opt-outs
  --no-config       ignore the config file

Mail and grade options:
  --resolver IP     the DNS server for the MX lookup (IP or IP:port; default: the system's,
                    from /etc/resolv.conf or ipconfig /all, else 1.1.1.1)
  --submission      mail: also 465 and 587 on the first mail server
  --no-mail         grade: leave mail out (the grade is then at most A)

Scan options:
  --concurrency N   hosts in flight at once (default 4, max 32)
  --rate R          new hosts started per second, across all workers (default 2, max 20)
  --limit N         only the first N targets
  --exclude FILE    hosts/domains not to contact (a domain covers its subdomains)
  --skip-ranges F   don't probe hosts resolving into these networks ('provider cidr'
                    lines, e.g. CDN ranges); they're recorded as skipped
  --www-fallback    try www.<domain> when a domain has no address of its own
  --resolve-only    resolve and filter only (verdict 'resolved'); contacts no host
  --out FILE        append results to FILE (JSONL) as well as stdout
  --resume          skip targets already in --out
  --retry-errors    with --resume: skip only targets that answered, so errors,
                    unreachable and DNS failures are tried again
  --quiet           no progress on stderr

Plan options:
  --ranks FILE      Tranco-style 'rank,domain' list: weights sites by Zipf(rank)
                    (without it every site counts the same)
  --zipf S          the Zipf exponent (default 1.0)
  --budget N        effort budget (config change = 1, sidecar = 3, ...); default: all
  --top N           show the first N actions (default 25)
  --costs K=V,...   override action costs (config-change, provider-setting, sidecar,
                    enable-tls13, investigate, fix-middlebox, ask-provider,
                    move-to-pq-edge)
  --odds K=V,...    override their success odds (0-1)

\u{1}sections\nFix options:
  --config PATH     the server's config file (nginx, apache, haproxy, postfix, dovecot,
                    sshd; caddy and iis are explained instead)
  --stack S         say which, if pqdoctor can't tell from the file
  --write           change the file (a backup is kept as PATH.bak) and print the reload
                    and re-check commands; without it, only a unified diff is printed
  --host H          the server to re-check afterwards (for the printed command)
  --apply           write, test the config, reload, re-check --host from outside, and
                    roll everything back if any step fails or it still isn't PQ (asks
                    for a typed 'yes' first; needs --host)
  --yes             don't ask (scripts)
  --test-cmd C      the config test to run (default: the stack's, e.g. nginx -t); repeat
  --reload-cmd C    the reload to run (default: the stack's); repeat
  --drain S         also end the connections from before the switch S seconds after the
                    reload (nginx worker_shutdown_timeout, haproxy hard-stop-after) or the
                    stop (pqdoctor drain_timeout): see `pqdoctor converge advise`
  --max-age S       also close keep-alive connections after S seconds (nginx keepalive_time)

Sidecar options:
  --kind K          cloudflared, pqdoctor or caddy (default: cloudflared when it fits, else pqdoctor)
  --upstream A      where the existing server moves to (caddy; default 127.0.0.1:8443)
  --cert F --key F  the certificate Caddy should serve (default: Caddy gets one itself)
  --cloudflare-zone the name is in a Cloudflare zone you manage (cloudflared needs one)
  --write-files DIR write the config files into DIR instead of printing them

Config file: ~/.config/pqdoctor/config (%APPDATA%\\pqdoctor\\config on Windows), one
'key = value' per line for any long option (e.g. contact = me@example.org).

Each host gets 7 handshake-only probes, one at a time (8 when a retry request for another
post-quantum group is confirmed, or when an ML-KEM-only hello is refused and the same hello
with an X25519 share too is tried): only the server's first reply (ServerHello / alert) is
read; no data is sent. The certificate check completes an X25519 or
P-256 exchange to decrypt the server's Certificate and CertificateVerify, then hangs up —
it never sends Finished. The group survey adds one hello per post-quantum group. --audit and
--middlebox send ordinary ClientHellos only (no exploit or malformed-record probes).

The SSH check sends its identification, reads the server's identification and its
KEXINIT (the algorithms it offers), and hangs up: no key exchange, no login.

Exit status (one host, ssh, quic, dtls, mail): 0 post-quantum, 1 not post-quantum, 2
unreachable or error. grade: 0 for A+ to B, 1 for C to F, 2 for no grade. diff: 1 when
something regressed. Bad arguments: 64.
";

/// Every long option: (name, value name if it takes one, help). Drives completions and the man page.
const OPTIONS_CORE: &[Opt] = &[
    ("format", Some("FORMAT"), "Output format: text, json, csv, html, sarif or junit."),
    ("json", None, "The same as --format json."),
    ("cbom", Some("FILE"), "Write a CycloneDX 1.6 CBOM of what was checked."),
    ("history", Some("FILE"), "Append one JSON record per check to FILE."),
    ("port", Some("N"), "Port for hosts without one (default 443)."),
    ("no-http", None, "Don't fetch the HTTP Server header used to tailor fixes."),
    ("no-auth", None, "Skip the certificate / ML-DSA check."),
    ("auth", None, "Run the certificate check for scans too."),
    ("no-trust", None, "Don't validate the chain against Mozilla's roots."),
    ("groups", None, "Survey every post-quantum group."),
    ("no-groups", None, "Skip the group survey."),
    ("slh-dsa", None, "One more certificate probe offering only SLH-DSA."),
    ("audit", None, "TLS versions, TLS 1.2 cipher suites and weak features."),
    ("middlebox", None, "Split, fragmented and resized ClientHellos."),
    ("size-limit", None, "The hello size at which the path stops answering."),
    ("locate", None, "Experimental: between which hops the failing hello is stopped (Linux)."),
    ("adaptive", None, "With --history: add the probes the last check of this host points to."),
    ("hrr-cost", None, "On a post-quantum server: the extra time a HelloRetryRequest costs."),
    ("resumption", None, "Does a resumed session (session ticket) keep post-quantum key exchange?"),
    ("ticket-lineage", Some("N"), "A chain of N resumptions: where each ticket came from, and what protects it."),
    ("prove-auth", None, "Prove ML-DSA authentication: CertificateVerify and the chain, verified."),
    ("quic", None, "Also the QUIC check on the same port."),
    ("dtls", None, "Also DTLS on the same port."),
    ("fingerprint", None, "Not PQ: why one level down (config, library, provider)."),
    ("no-fingerprint", None, "Skip the fingerprint."),
    ("confirm", None, "One full handshake with another TLS library to confirm the probes."),
    ("no-confirm", None, "Skip the confirmation handshake."),
    ("shuffle-probes", None, "Send the probes after the first in a random order."),
    ("normal-profile", None, "Also send one browser-like hello and record its answer."),
    ("group-order", None, "On a post-quantum server: whether it follows its own group order or the client's."),
    ("reprobe", Some("N"), "Not PQ: check again up to N times (default 1); mixed if any is PQ."),
    ("local", None, "Also read the server software's versions on this machine."),
    ("resolver", Some("IP"), "Mail/grade: the DNS server for the MX lookup."),
    ("submission", None, "Mail: also 465 and 587 on the first mail server."),
    ("no-mail", None, "Grade: leave mail out."),
    ("ranks", Some("FILE"), "Plan: a 'rank,domain' list for traffic weights."),
    ("zipf", Some("S"), "Plan: the Zipf exponent (default 1.0)."),
    ("budget", Some("N"), "Plan: the effort budget."),
    ("top", Some("N"), "Plan: how many actions to show (default 25)."),
    ("costs", Some("K=V,..."), "Plan: override action costs, e.g. sidecar=4."),
    ("odds", Some("K=V,..."), "Plan: override success odds (0-1), e.g. ask-provider=0.5."),
    ("starttls", Some("PROTO"), "smtp, imap, pop3, ftp, xmpp, ldap, postgres, mysql, rdp, auto or none."),
    ("proxy", Some("URL"), "Every TCP connection through http://, socks5:// or socks5h://."),
    ("first-address", None, "One host: only the first address."),
    ("all-addresses", None, "Scans: every address of each host."),
    ("family", Some("F"), "4, 6 or both (default): only that address family."),
    ("user-agent", Some("S"), "User-Agent for the Server header request."),
    ("contact", Some("S"), "Appended to the User-Agent."),
    ("no-config", None, "Ignore the config file."),
    ("concurrency", Some("N"), "Scan: hosts in flight at once (max 32)."),
    ("rate", Some("R"), "Scan: new hosts per second (max 20)."),
    ("limit", Some("N"), "Scan: only the first N targets."),
    ("exclude", Some("FILE"), "Scan: hosts/domains not to contact."),
    ("skip-ranges", Some("FILE"), "Scan: networks not to probe."),
    ("www-fallback", None, "Scan: try www.<domain> when a domain has no address."),
    ("resolve-only", None, "Scan: resolve and filter only."),
    ("out", Some("FILE"), "Scan: append results to FILE (JSONL)."),
    ("resume", None, "Scan: skip targets already in --out."),
    ("retry-errors", None, "Scan: with --resume, retry errors and unreachable targets."),
    ("quiet", None, "Scan: no progress on stderr."),
    ("config", Some("PATH"), "Fix: the server's config file."),
    ("stack", Some("STACK"), "Fix: nginx, apache, haproxy, postfix, dovecot, sshd, caddy, iis, strongswan or wireguard."),
    ("write", None, "Fix: change the file (keeps PATH.bak)."),
    ("host", Some("HOST"), "Fix: the server to re-check afterwards."),
    ("apply", None, "Fix: write, test, reload, re-check, roll back on failure."),
    ("yes", None, "Fix: don't ask before applying."),
    ("drain", Some("SECS"), "Fix: also bound how long old connections outlive a reload (nginx, haproxy, pqdoctor)."),
    ("max-age", Some("SECS"), "Fix: also bound a keep-alive connection's life (nginx)."),
    ("test-cmd", Some("CMD"), "Fix: the config test to run."),
    ("reload-cmd", Some("CMD"), "Fix: the reload to run."),
    ("kind", Some("KIND"), "Sidecar: cloudflared, pqdoctor (the built-in proxy) or caddy."),
    ("upstream", Some("ADDR"), "Sidecar: where the existing server moves to."),
    ("cert", Some("FILE"), "Sidecar: the certificate the proxy serves (pqdoctor, caddy)."),
    ("key", Some("FILE"), "Sidecar: its key."),
    ("cloudflare-zone", None, "Sidecar: the name is in a Cloudflare zone you manage."),
    ("write-files", Some("DIR"), "Sidecar: write the config files into DIR."),
    ("help", None, "Show the help."),
    ("version", None, "Show the version."),
];

const COMMANDS_CORE: [&str; 18] = [
    "scan", "ssh", "quic", "dtls", "ech", "mail", "grade", "diff", "devices", "fix", "local", "plan", "sidecar", "completions", "man",
    // Workflow aliases (ALIASES): each runs one of the commands above.
    "check", "diagnose", "verify",
];

/// Workflow names (0.6.2), each running an existing command with the same arguments, output
/// and exit codes. No logic of their own.   (name, what it runs)
pub const ALIASES: [(&str, &str); 3] = [
    ("check", "<host>: the one-server check"),
    ("diagnose", "<host> --audit --middlebox --groups --fingerprint"),
    ("verify", "<host> --confirm"),
];

/// Rewrites a workflow alias in first position into the command it stands for. The flags an
/// alias adds are defaults: one the user gave explicitly (`diagnose h --no-groups`) still wins.
fn resolve_alias(a: &mut Args, positional: &mut Vec<String>) -> Result<(), String> {
    let Some(word) = positional.first() else { return Ok(()) };
    let Some(&(tech, runs)) = ALIASES.iter().find(|(t, _)| word == t) else { return Ok(()) };
    let name = word.clone();
    positional.remove(0);
    if positional.len() != 1 {
        return Err(format!("{name} needs one host, e.g. pqdoctor {name} example.com (runs pqdoctor {runs})"));
    }
    match tech {
        "diagnose" => {
            a.audit = true;
            a.middlebox = true;
            a.groups.get_or_insert(true);
            a.fingerprint.get_or_insert(true);
        }
        "verify" => {
            a.confirm.get_or_insert(true);
        }
        _ => {}
    }
    Ok(())
}

#[derive(Debug, PartialEq)]
pub enum Cmd {
    One { host: String, port: u16 },
    Scan { file: String },
    Ssh { host: String, port: u16 },
    Quic { host: String, port: u16 },
    Dtls { host: String, port: u16 },
    Mail { domain: String },
    Grade { domain: String },
    Diff { old: String, new: String },
    Fix,
    Local,
    Plan { files: Vec<String> },
    Sidecar { host: String, port: u16 },
    /// A command an extension adds, with the arguments after its name (see [`Extension`]).
    Ext { name: &'static str, args: Vec<String> },
    Completions { shell: String },
    Man,
    Help,
    Version,
}

#[derive(Debug, PartialEq)]
pub struct Args {
    pub cmd: Cmd,
    pub format: Format,
    pub no_http: bool,
    pub auth: Option<bool>,
    pub trust: bool,
    pub groups: Option<bool>,
    pub confirm: Option<bool>,
    pub shuffle: bool,
    pub normal_profile: bool,
    pub group_order: bool,
    pub no_qsl: bool,
    pub origin: Option<std::net::IpAddr>,
    pub cloudflare_logs: Option<String>,
    pub controlled: bool,
    pub slhdsa: bool,
    pub audit: bool,
    pub middlebox: bool,
    pub size_limit: bool,
    pub locate: bool,
    pub adaptive: bool,
    pub hrr_cost: bool,
    pub resumption: bool,
    pub ticket_lineage: usize,
    pub prove_auth: bool,
    pub anchors: Vec<Vec<u8>>,
    pub anchor_label: Option<String>,
    pub quic: bool,
    pub dtls: bool,
    pub proxy: Option<Proxy>,
    pub user_agent: Option<String>,
    pub contact: Option<String>,
    pub concurrency: usize,
    pub rate: f64,
    pub limit: Option<usize>,
    pub exclude: Option<String>,
    pub skip_ranges: Option<String>,
    pub www_fallback: bool,
    pub resolve_only: bool,
    pub out: Option<String>,
    pub resume: bool,
    pub retry_errors: bool,
    pub quiet: bool,
    pub port: u16,
    /// --port was given (the SSH check's default is 22, not 443).
    pub port_given: bool,
    pub starttls: StarttlsMode,
    pub first_address: bool,
    pub all_addresses: bool,
    pub family: crate::Family,
    pub cbom: Option<String>,
    pub history: Option<String>,
    pub config: Option<String>,
    pub stack: Option<String>,
    pub write: bool,
    pub fix_host: Option<String>,
    pub no_config: bool,
    pub fingerprint: Option<bool>,
    pub reprobe: u8,
    pub local: bool,
    pub ranks: Option<String>,
    pub zipf: f64,
    pub budget: Option<f64>,
    pub top: usize,
    pub costs: Option<String>,
    pub odds: Option<String>,
    pub apply: bool,
    pub yes: bool,
    pub drain: Option<u64>,
    pub max_age: Option<u64>,
    pub test_cmd: Vec<String>,
    pub reload_cmd: Vec<String>,
    pub kind: Option<String>,
    pub upstream: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub cloudflare_zone: bool,
    pub write_files: Option<String>,
    /// Options that extensions added (name without `--`, value), in command-line order.
    pub ext: Vec<(String, Option<String>)>,
    /// mail / grade: the DNS server for the MX lookup.
    pub resolver: Option<std::net::SocketAddr>,
    pub submission: bool,
    pub no_mail: bool,
}

pub fn parse_args(argv: &[String], ext: &[Extension]) -> Result<Args, String> {
    let mut a = Args {
        cmd: Cmd::Help,
        format: Format::Text,
        no_http: false,
        auth: None,
        trust: true,
        groups: None,
        confirm: None,
        shuffle: false,
        normal_profile: false,
        group_order: false,
        no_qsl: false,
        origin: None,
        cloudflare_logs: None,
        controlled: false,
        slhdsa: false,
        audit: false,
        middlebox: false,
        size_limit: false,
        locate: false,
        adaptive: false,
        hrr_cost: false,
        resumption: false,
        ticket_lineage: 0,
        prove_auth: false,
        anchors: vec![],
        anchor_label: None,
        quic: false,
        dtls: false,
        proxy: None,
        user_agent: None,
        contact: None,
        concurrency: 4,
        rate: 2.0,
        limit: None,
        exclude: None,
        skip_ranges: None,
        www_fallback: false,
        resolve_only: false,
        out: None,
        resume: false,
        retry_errors: false,
        quiet: false,
        port: 443,
        port_given: false,
        starttls: StarttlsMode::AutoAll,
        first_address: false,
        all_addresses: false,
        family: crate::Family::Both,
        cbom: None,
        history: None,
        config: None,
        stack: None,
        write: false,
        fix_host: None,
        no_config: false,
        fingerprint: None,
        reprobe: 1,
        local: false,
        ranks: None,
        zipf: 1.0,
        budget: None,
        top: 25,
        costs: None,
        odds: None,
        apply: false,
        yes: false,
        drain: None,
        max_age: None,
        test_cmd: vec![],
        reload_cmd: vec![],
        kind: None,
        upstream: None,
        cert: None,
        key: None,
        cloudflare_zone: false,
        write_files: None,
        ext: Vec::new(),
        resolver: None,
        submission: false,
        no_mail: false,
    };
    let mut positional = Vec::new();
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        let mut value = |name: &str| -> Result<String, String> { inline.clone().or_else(|| it.next().cloned()).ok_or(format!("{name} needs a value")) };
        // These complete a real handshake, which a build without the `handshake` feature can't do:
        // refuse them there rather than accept them and quietly skip the work.
        #[cfg(not(feature = "handshake"))]
        if matches!(flag, "--confirm" | "--resumption" | "--ticket-lineage" | "--prove-auth") {
            return Err(format!("{flag} needs a full TLS handshake, and this pqdoctor was built without one (cargo feature `handshake`, which the npm and apt builds have)"));
        }
        match flag {
            "-h" | "--help" => return Ok(Args { cmd: Cmd::Help, ..a }),
            "-V" | "--version" => return Ok(Args { cmd: Cmd::Version, ..a }),
            "--json" => a.format = Format::Json,
            "--format" | "-f" => {
                let v = value(flag)?;
                a.format = Format::parse(&v).ok_or(format!("--format is one of {}", Format::NAMES.join(", ")))?;
            }
            "--no-http" => a.no_http = true,
            "--no-auth" => a.auth = Some(false),
            "--auth" => a.auth = Some(true),
            "--no-trust" => a.trust = false,
            "--trust" => a.trust = true,
            "--groups" => a.groups = Some(true),
            "--no-groups" => a.groups = Some(false),
            "--confirm" => a.confirm = Some(true),
            "--no-confirm" => a.confirm = Some(false),
            "--shuffle-probes" => a.shuffle = true,
            "--normal-profile" => a.normal_profile = true,
            "--group-order" => a.group_order = true,
            "--no-qsl" => a.no_qsl = true,
            "--controlled" => a.controlled = true,
            "--cloudflare-logs" => a.cloudflare_logs = Some(value(flag)?),
            "--origin" => a.origin = Some(value(flag)?.parse().map_err(|_| "--origin needs an IP address".to_string())?),
            "--slh-dsa" => a.slhdsa = true,
            "--audit" => a.audit = true,
            "--middlebox" => a.middlebox = true,
            "--size-limit" => a.size_limit = true,
            "--locate" => a.locate = true,
            "--adaptive" => a.adaptive = true,
            "--hrr-cost" => a.hrr_cost = true,
            "--resumption" => a.resumption = true,
            "--ticket-lineage" => a.ticket_lineage = value(flag)?.parse().ok().filter(|n: &usize| (2..=8).contains(n)).ok_or("--ticket-lineage must be 2 to 8")?,
            "--prove-auth" => a.prove_auth = true,
            "--anchor" => {
                let path = value(flag)?;
                let text = std::fs::read_to_string(&path).map_err(|e| format!("--anchor {path}: {e}"))?;
                let certs = crate::authproof::pem_certs(&text);
                if certs.is_empty() {
                    return Err(format!("--anchor {path}: no certificates (PEM) in it"));
                }
                a.anchors.extend(certs);
                a.anchor_label = Some(match a.anchor_label.take() {
                    Some(l) => format!("{l}, {path}"),
                    None => path,
                });
            }
            "--quic" => a.quic = true,
            "--dtls" => a.dtls = true,
            "--proxy" => a.proxy = Some(Proxy::parse(&value(flag)?)?),
            "--no-proxy" => a.proxy = None,
            "--resume" => a.resume = true,
            "--retry-errors" => a.retry_errors = true,
            "--first-address" => a.first_address = true,
            "--all-addresses" => a.all_addresses = true,
            "--family" => a.family = crate::Family::parse(&value(flag)?).ok_or("--family is 4, 6 or both")?,
            "--no-config" => a.no_config = true,
            "--starttls" => {
                let v = value(flag)?;
                a.starttls = match v.as_str() {
                    "none" | "off" => StarttlsMode::Off,
                    "auto" => StarttlsMode::AutoAll,
                    p => StarttlsMode::On(Starttls::parse(p).ok_or("--starttls is smtp, imap, pop3, ftp, xmpp, ldap, postgres, mysql, rdp, auto or none")?),
                };
            }
            "--www-fallback" => a.www_fallback = true,
            "--resolve-only" => a.resolve_only = true,
            "--skip-ranges" => a.skip_ranges = Some(value(flag)?),
            "-q" | "--quiet" => a.quiet = true,
            "--port" | "-p" => {
                a.port = value(flag)?.parse().ok().filter(|p| *p > 0).ok_or("--port must be 1–65535")?;
                a.port_given = true;
            }
            "--concurrency" | "-c" => {
                a.concurrency = value(flag)?.parse().ok().filter(|n| (1..=scan::MAX_CONCURRENCY).contains(n)).ok_or(format!("--concurrency must be 1–{}", scan::MAX_CONCURRENCY))?
            }
            "--rate" | "-r" => a.rate = value(flag)?.parse().ok().filter(|r: &f64| *r > 0.0 && *r <= scan::MAX_RATE).ok_or(format!("--rate must be above 0 and at most {}", scan::MAX_RATE))?,
            "--limit" => a.limit = Some(value(flag)?.parse().map_err(|_| "--limit must be a number")?),
            "--user-agent" => a.user_agent = Some(value(flag)?),
            "--contact" => a.contact = Some(value(flag)?),
            "--exclude" => a.exclude = Some(value(flag)?),
            "--out" | "-o" => a.out = Some(value(flag)?),
            "--cbom" => a.cbom = Some(value(flag)?),
            "--history" => a.history = Some(value(flag)?),
            "--config" => a.config = Some(value(flag)?),
            "--stack" => a.stack = Some(value(flag)?),
            "--write" => a.write = true,
            "--host" => a.fix_host = Some(value(flag)?),
            "--fingerprint" => a.fingerprint = Some(true),
            "--no-fingerprint" => a.fingerprint = Some(false),
            "--reprobe" => a.reprobe = value(flag)?.parse().ok().filter(|n: &u8| *n <= crate::MAX_REPROBES).ok_or("--reprobe must be 0 to 5")?,
            "--local" => a.local = true,
            "--costs" => a.costs = Some(value(flag)?),
            "--apply" => a.apply = true,
            "--yes" => a.yes = true,
            "--drain" => a.drain = Some(value(flag)?.trim_end_matches('s').parse().ok().filter(|n: &u64| *n > 0).ok_or("--drain needs seconds (more than 0)")?),
            "--max-age" => a.max_age = Some(value(flag)?.trim_end_matches('s').parse().ok().filter(|n: &u64| *n > 0).ok_or("--max-age needs seconds (more than 0)")?),
            "--test-cmd" => a.test_cmd.push(value(flag)?),
            "--reload-cmd" => a.reload_cmd.push(value(flag)?),
            "--kind" => a.kind = Some(value(flag)?.to_ascii_lowercase()).filter(|k| k == "cloudflared" || k == "pqdoctor" || k == "caddy").map(Some).ok_or("--kind is cloudflared, pqdoctor or caddy")?,
            "--upstream" => a.upstream = Some(value(flag)?),
            "--cert" => a.cert = Some(value(flag)?),
            "--key" => a.key = Some(value(flag)?),
            "--cloudflare-zone" => a.cloudflare_zone = true,
            "--write-files" => a.write_files = Some(value(flag)?),
            "--odds" => a.odds = Some(value(flag)?),
            "--ranks" => a.ranks = Some(value(flag)?),
            "--zipf" => a.zipf = value(flag)?.parse().ok().filter(|z: &f64| (0.0..=3.0).contains(z)).ok_or("--zipf must be between 0 and 3")?,
            "--budget" => a.budget = Some(value(flag)?.parse().ok().filter(|b: &f64| *b > 0.0).ok_or("--budget must be a positive number")?),
            "--top" => a.top = value(flag)?.parse().map_err(|_| "--top must be a number")?,
            "--resolver" => a.resolver = Some(crate::dns::parse_resolver(&value(flag)?).ok_or("--resolver is an IP address, or IP:port")?),
            "--submission" => a.submission = true,
            "--no-mail" => a.no_mail = true,
            f if f.starts_with("--") && ext_option(ext, &f[2..]).is_some() => {
                let (e, has_value) = ext_option(ext, &f[2..]).unwrap();
                let v = if has_value { Some(value(flag)?) } else { None };
                if let Some(v) = &v {
                    (e.check_value)(&f[2..], v)?;
                }
                a.ext.push((f[2..].to_string(), v));
            }
            f if f.starts_with('-') && f.len() > 1 => return Err(format!("unknown option {f}")),
            _ => positional.push(arg.clone()),
        }
    }
    resolve_alias(&mut a, &mut positional)?;
    let udp_target =|target: &str, default: u16| -> Result<(String, u16), String> {
        let (t, bad) = scan::parse_targets(target, default);
        match (t.into_iter().next(), bad) {
            (Some(t), 0) => Ok((t.host, t.port)),
            _ => crate::ssh::parse_target(target, default).ok_or(format!("{target:?} isn't a hostname")),
        }
    };
    a.cmd = match positional.as_slice() {
        [] if a.config.is_some() => return Err("--config belongs to `pqdoctor fix --config PATH`".into()),
        [] => Cmd::Help,
        [s, file] if s == "scan" => Cmd::Scan { file: file.clone() },
        [s] if s == "scan" => return Err("scan needs a file".into()),
        [s, target] if s == "ssh" => {
            // ssh://[user@]host[:port] or host[:port]; the user name is dropped (never used).
            match crate::ssh::parse_target(target, if a.port_given { a.port } else { 22 }) {
                Some((host, port)) => Cmd::Ssh { host, port },
                None => return Err(format!("{target:?} isn't a hostname")),
            }
        }
        [s] if s == "ssh" => return Err("ssh needs a host".into()),
        [s, target] if s == "quic" => {
            let (host, port) = udp_target(target, a.port)?;
            Cmd::Quic { host, port }
        }
        [s] if s == "quic" => return Err("quic needs a host".into()),
        [s, target] if s == "dtls" => {
            let (host, port) = udp_target(target, a.port)?;
            Cmd::Dtls { host, port }
        }
        [s] if s == "dtls" => return Err("dtls needs host:port".into()),
        [s, d] if s == "mail" => Cmd::Mail { domain: domain_arg(d)? },
        [s] if s == "mail" => return Err("mail needs a domain: pqdoctor mail example.com".into()),
        [s, d] if s == "grade" => Cmd::Grade { domain: domain_arg(d)? },
        [s] if s == "grade" => return Err("grade needs a domain: pqdoctor grade example.com".into()),
        [s, old, new] if s == "diff" => Cmd::Diff { old: old.clone(), new: new.clone() },
        [s, ..] if s == "diff" => return Err("diff needs two files: pqdoctor diff old.jsonl new.jsonl".into()),
        [s] if s == "fix" => {
            if a.config.is_none() {
                return Err("fix needs --config PATH".into());
            }
            if let Some(st) = &a.stack {
                crate::fix::Stack::parse(st).ok_or(format!("--stack is one of {}", crate::fix::Stack::NAMES.join(", ")))?;
            }
            Cmd::Fix
        }
        [s, shell] if s == "completions" => {
            if !["bash", "zsh", "fish", "powershell", "pwsh"].contains(&shell.as_str()) {
                return Err("completions: bash, zsh, fish or powershell".into());
            }
            Cmd::Completions { shell: shell.clone() }
        }
        [s] if s == "completions" => return Err("completions needs a shell: bash, zsh, fish or powershell".into()),
        [s] if s == "man" => Cmd::Man,
        [s] if s == "local" => Cmd::Local,
        [s, target] if s == "sidecar" => {
            let (t, bad) = scan::parse_targets(target, a.port);
            match (t.into_iter().next(), bad) {
                (Some(t), 0) => Cmd::Sidecar { host: t.host, port: t.port },
                // localhost and other dotless names, as for one host.
                _ => match crate::ssh::parse_target(target, a.port) {
                    Some((host, port)) => Cmd::Sidecar { host, port },
                    None => return Err(format!("{target:?} isn't a hostname")),
                },
            }
        }
        [s] if s == "sidecar" => return Err("sidecar needs a host".into()),
        [s, rest @ ..] if parsed_extension(ext, s).is_some() => Cmd::Ext { name: parsed_extension(ext, s).unwrap().name, args: rest.to_vec() },
        [s, files @ ..] if s == "plan" && !files.is_empty() => Cmd::Plan { files: files.to_vec() },
        [s] if s == "plan" => return Err("plan needs scan results: pqdoctor plan results.jsonl".into()),
        [target] => {
            let (t, bad) = scan::parse_targets(target, a.port);
            match (t.into_iter().next(), bad) {
                (Some(t), 0) => Cmd::One { host: t.host, port: t.port },
                _ => {
                    // localhost and other dotless names / bare IPv6: what `ssh` accepts.
                    match crate::ssh::parse_target(target, a.port) {
                        Some((host, port)) => Cmd::One { host, port },
                        None => return Err(format!("{target:?} isn't a hostname")),
                    }
                }
            }
        }
        more => return Err(format!("unexpected arguments: {}", more[1..].join(" "))),
    };
    if (a.drain.is_some() || a.max_age.is_some()) && a.cmd != Cmd::Fix {
        return Err("--drain and --max-age belong to `pqdoctor fix`".into());
    }
    if a.apply && a.fix_host.is_none() {
        return Err("--apply needs --host H: the server to re-check after the change".into());
    }
    if a.cert.is_some() != a.key.is_some() {
        return Err("--cert and --key go together".into());
    }
    for e in ext {
        (e.validate)(&a)?;
    }
    let (mail, grade) = (matches!(a.cmd, Cmd::Mail { .. }), matches!(a.cmd, Cmd::Grade { .. }));
    if a.resolver.is_some() && !mail && !grade {
        return Err("--resolver belongs to `pqdoctor mail` and `pqdoctor grade`".into());
    }
    if a.submission && !mail {
        return Err("--submission belongs to `pqdoctor mail`".into());
    }
    if a.no_mail && !grade {
        return Err("--no-mail belongs to `pqdoctor grade`".into());
    }
    if grade && !matches!(a.format, Format::Text | Format::Json) {
        return Err("grade prints text or --json".into());
    }
    if a.resume && a.out.is_none() {
        return Err("--resume needs --out".into());
    }
    if a.retry_errors && !a.resume {
        return Err("--retry-errors needs --resume".into());
    }
    if a.user_agent.as_deref().is_some_and(|u| u.contains(['\r', '\n'])) || a.contact.as_deref().is_some_and(|u| u.contains(['\r', '\n'])) {
        return Err("--user-agent / --contact can't contain line breaks".into());
    }
    Ok(a)
}

/// A domain for `mail` / `grade`: a name (no port, no IP); https:// and a path are dropped.
fn domain_arg(s: &str) -> Result<String, String> {
    let d = s.trim().trim_start_matches("https://").trim_start_matches("http://");
    let d = d.split('/').next().unwrap_or("");
    let d = crate::host_input(d).map(|n| n.ascii).unwrap_or_else(|_| d.to_string());
    if !crate::valid_host(&d) || d.contains([':', '[']) || d.parse::<std::net::IpAddr>().is_ok() {
        return Err(format!("{s:?} isn't a domain name"));
    }
    Ok(d)
}

fn is_scan(a: &Args) -> bool {
    matches!(a.cmd, Cmd::Scan { .. })
}

fn check_options(a: &Args) -> Options {
    let mut ua = a.user_agent.clone().unwrap_or_else(|| crate::DEFAULT_USER_AGENT.to_string());
    if let Some(c) = &a.contact {
        ua = match ua.strip_suffix(')') {
            Some(base) => format!("{base}; contact: {c})"),
            None => format!("{ua} (contact: {c})"),
        };
    }
    // The certificate check costs two more connections: on for one host, opt-in for scans.
    let auth = a.auth.unwrap_or(!is_scan(a));
    // Every address for one host; scans keep to one address a host unless --all-addresses.
    let all_addresses = if is_scan(a) { a.all_addresses } else { !a.first_address };
    Options {
        http_header: !a.no_http,
        user_agent: ua,
        auth,
        starttls: a.starttls,
        all_addresses,
        proxy: a.proxy.clone(),
        // The group survey: on for one host, opt-in for scans.
        groups: a.groups.unwrap_or(!is_scan(a)),
        trust: a.trust && auth,
        slhdsa: a.slhdsa,
        audit: a.audit,
        middlebox: a.middlebox,
        size_limit: a.size_limit,
        locate: a.locate,
        size_seed: None,
        hrr_cost: a.hrr_cost,
        resumption: a.resumption,
        ticket_lineage: a.ticket_lineage,
        prove_auth: a.prove_auth,
        anchors: a.anchors.clone(),
        anchor_label: a.anchor_label.clone(),
        quic: a.quic,
        dtls: a.dtls,
        // Why it isn't PQ, one level down: on for one host, opt-in for scans.
        fingerprint: a.fingerprint.unwrap_or(!is_scan(a)) || a.local,
        // A non-PQ answer is checked once more: a pool mid-rollout is "mixed", not a regression.
        reprobe: a.reprobe,
        family: a.family,
        ipv6_route: None,
        // The independent handshake: on for one host, opt-in for scans.
        confirm: a.confirm.unwrap_or(!is_scan(a)),
        shuffle: a.shuffle,
        // QSL needs it to tell offered from negotiated: on for one host unless --no-qsl.
        normal_profile: a.normal_profile || (!is_scan(a) && !a.no_qsl),
        group_order: a.group_order,
    }
}

/// The IPv6 preflight for a check or scan: `Ok(Some(has_route))` when it ran, `Ok(None)` when it
/// doesn't apply (IPv4 only, or a proxy makes the connections), `Err` to refuse (`--family 6`
/// without an IPv6 route). `literal_ok`: a one-host check of an IPv6 literal that needs no route
/// (loopback, link-local, ULA) goes ahead regardless.
fn ipv6_preflight(a: &Args, literal_ok: bool) -> Result<Option<bool>, String> {
    if !a.family.includes_v6() || a.proxy.is_some() || literal_ok {
        return Ok(None);
    }
    let route = crate::has_ipv6_route();
    match crate::preflight(a.family, route) {
        crate::Preflight::Refuse(m) => Err(m),
        _ => Ok(Some(route)),
    }
}

/// A one-host target that needs no IPv6 route off this machine: an IPv6 address that stays local
/// (loopback, link-local, ULA), or `localhost` / `*.localhost` (RFC 6761: always loopback), so
/// `localhost --family 6` checks ::1 instead of refusing for want of a route.
fn local_v6_literal(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost")
        || host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_ipv6() && !crate::needs_ipv6_route(ip))
}

struct Style {
    on: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.on {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
}

fn style() -> Style {
    Style { on: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() }
}

fn exit_for(v: Verdict) -> u8 {
    match v {
        Verdict::Pq | Verdict::PqWithWarning => 0,
        Verdict::NotPq | Verdict::NoTls13 | Verdict::Broken | Verdict::Mixed => 1,
        Verdict::Unreachable => 2,
    }
}

fn fixes_text(fixes: &[crate::Fix], st: &Style, o: &mut String) {
    for (i, f) in fixes.iter().enumerate() {
        *o += &format!("  {}. {}\n     {}\n", i + 1, st.paint("1", &f.title), f.detail);
        if let Some(snip) = &f.snippet {
            for line in snip.lines() {
                *o += &format!("       {}\n", st.paint("36", line));
            }
        }
    }
}

/// The report as a terminal reads it: verdict, why, the fixes, then the evidence.
fn render(r: &Report, st: &Style) -> String {
    let mut o = String::new();
    let (mark, color) = match r.verdict {
        Verdict::Pq => ("✔", "32"),
        Verdict::PqWithWarning => ("✔", "33"),
        Verdict::Mixed => ("◐", "33"),
        Verdict::Unreachable => ("?", "90"),
        _ => ("✘", "31"),
    };
    let ip = r.ip.as_deref().map(|i| format!(" ({i})")).unwrap_or_default();
    o += &format!("{} {}:{}{}\n", st.paint(color, mark), st.paint("1", &r.host), r.port, ip);
    if let Some(n) = &r.idn {
        o += &format!("  name: {} (checked as {})\n", n.unicode, r.host);
        if n.mixed_scripts {
            o += &format!("  {}\n", st.paint("33", "⚠ a label mixes Latin, Greek or Cyrillic letters: make sure this is the name you meant (a look-alike?)"));
        }
    }
    o += &format!("  {}\n", st.paint(&format!("1;{color}"), &r.headline));
    o += &format!("  {}\n", r.cause);
    o += &format!("  cause: {}", r.cause_code.code());
    if let Some(p) = r.starttls {
        o += &format!("   via: STARTTLS ({})", p.name());
    }
    if let Some(p) = &r.proxy {
        o += &format!("   proxy: {p}");
    }
    if let Some(s) = &r.fingerprint.server_header {
        o += &format!("   server: {s}");
    }
    o += "\n";
    for w in &r.warnings {
        o += &format!("  {} {w}\n", st.paint("33", "!"));
    }
    if let Some(m) = &r.remedy {
        o += &remedy_text(m, st);
        let route = r.route.clone().unwrap_or_else(|| crate::route_for(r, None).expect("a remedy has a route"));
        o += &format!("\n{}  {}\n  {}\n", st.paint("1", "Next step"), st.paint("1;36", &route.title), route.why);
        if let Some(c) = &route.command {
            for line in c.lines() {
                o += &format!("    {}\n", st.paint("36", line));
            }
        }
        for f in &route.fallbacks {
            o += &format!("  or: {f}\n");
        }
        if !route.upgrade.is_empty() {
            o += "  Upgrade later (instructions only — pqdoctor never runs these):\n";
            for u in &route.upgrade {
                o += &format!("    · {u}\n");
            }
        }
    }
    if !r.addresses.is_empty() {
        match &r.consistency {
            Some(c) => o += &format!("\n{}  {}\n", st.paint("1", "Addresses"), c.finding),
            None => o += &format!("\n{}\n", st.paint("1", "Addresses")),
        }
        for x in &r.addresses {
            let state = if x.unreachable { "unreachable from here".to_string() } else { format!("{} · {}", x.cause_code.code(), x.group.as_deref().unwrap_or("classical")) };
            o += &format!("  · {:<40} {state}\n", x.ip);
        }
        if let Some(c) = r.consistency.as_ref().filter(|c| c.finding != "same") {
            o += &format!("  {}\n", st.paint("90", &c.note));
        }
    }
    if !r.fixes.is_empty() {
        o += &format!("\n{}\n", st.paint("1", "Fixes"));
        fixes_text(&r.fixes, st, &mut o);
    }
    if let Some(g) = &r.groups {
        o += &format!("\n{}  {}\n", st.paint("1", "Post-quantum groups"), if g.accepted.is_empty() { "none accepted".to_string() } else { g.accepted.join(", ") });
        for x in &g.results {
            let mark = if x.accepted { st.paint("32", "✔") } else if x.silent { st.paint("90", "?") } else { st.paint("90", "·") };
            o += &format!("  {mark} {:<20} {}\n", x.group, x.summary);
        }
        o += &format!("  {}\n", g.cnsa_note);
    }
    if let Some(go) = &r.group_order {
        let code = serde_json::to_value(go.order).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let color = match go.order {
            crate::GroupOrder::ServerOrderPq => "32",
            crate::GroupOrder::ServerOrderClassical => "31",
            _ => "33",
        };
        o += &format!("\n{}  {}\n  {}\n", st.paint("1", "Group order"), st.paint(&format!("1;{color}"), &code), go.note);
    }
    if let Some(au) = &r.auth {
        let color = match au.mldsa {
            crate::auth::MlDsa::Serves => "32",
            crate::auth::MlDsa::NoCert => "33",
            crate::auth::MlDsa::Unknown => "90",
            _ => "31",
        };
        o += &format!("\n{}  {}\n", st.paint("1", "Authentication"), st.paint(&format!("1;{color}"), &au.headline));
        o += &format!("  {}\n", au.detail);
        o += &format!("  ml-dsa: {}\n", serde_json::to_value(au.mldsa).unwrap().as_str().unwrap_or("?"));
        for (i, c) in au.chain.iter().enumerate() {
            let mut name = c.subject.clone().unwrap_or_else(|| "(no CN)".into());
            if name.chars().count() > 34 {
                name = name.chars().take(33).collect::<String>() + "…";
            }
            o += &format!("  {} {:<34} {:<10} signed {:<13} {} B\n", if i == 0 { "leaf" } else { "  ↑ " }, name, c.key, c.signature, c.bytes);
        }
        if let Some(sz) = &au.size {
            o += &format!("  {}\n", st.paint("1", "With ML-DSA certificates (server's first flight)"));
            for s in std::iter::once(&sz.today).chain(sz.scenarios.iter()) {
                let (mark, note) = match s.fit {
                    crate::chainsize::Fit::Fits => (st.paint("32", "✔"), "fits"),
                    crate::chainsize::Fit::QuicExtraRtt => (st.paint("33", "!"), "+1 round trip over QUIC (HTTP/3)"),
                    crate::chainsize::Fit::TcpExtraRtt => (st.paint("31", "✘"), "+1 round trip over TCP and QUIC"),
                };
                o += &format!("  {mark} {:<34} chain {:>6} B   flight {:>6} B   {note}\n", s.name, s.chain_bytes, s.flight_bytes);
            }
            for adv in &sz.advice {
                o += &format!("    · {adv}\n");
            }
        }
        for f in &au.fixes {
            o += &format!("  → {}\n     {}\n", st.paint("1", &f.title), f.detail);
            if let Some(snip) = &f.snippet {
                for line in snip.lines() {
                    o += &format!("       {}\n", st.paint("36", line));
                }
            }
        }
    }
    #[cfg(feature = "trust")]
    if let Some(t) = &r.trust {
        let c = if t.verdict == "trusted" { "32" } else { "31" };
        o += &format!("\n{}  {} {}\n  {}\n", st.paint("1", "Trust"), st.paint(&format!("1;{c}"), &t.headline), st.paint("90", &format!("({})", t.verdict)), t.detail);
    }
    if let Some(s) = &r.signatures {
        o += &format!("\n{}\n  slh-dsa: {} ({})\n  composite: {}\n  merkle tree certificates: {}\n", st.paint("1", "Signatures"), s.slhdsa, s.slhdsa_probe, s.composite, s.merkle_tree_certificates);
    }
    if let Some(a) = &r.audit {
        o += &format!("\n{}\n", st.paint("1", "Audit"));
        let on: Vec<&str> = a.versions.iter().filter(|v| v.supported).map(|v| v.version.as_str()).collect();
        o += &format!("  versions: {}\n", if on.is_empty() { "none answered".into() } else { on.join(", ") });
        if let Some(u) = &a.suites_under {
            o += &format!("  {} suites accepted under {u} (of {} tested){}\n", a.suites.len(), a.tested, match a.server_preference {
                Some(true) => ", server's order",
                Some(false) => ", client's order",
                None => "",
            });
            for s in &a.suites {
                o += &format!("    · {}{}\n", s.name, s.key_exchange.as_deref().map(|k| format!(" ({k})")).unwrap_or_default());
            }
        }
        for f in &a.findings {
            let c = if f.severity == "high" { "31" } else { "33" };
            o += &format!("  {} {}{}\n     {}\n", st.paint(c, &format!("[{}]", f.severity)), f.title, f.known_issue.as_deref().map(|k| format!(" — {k}")).unwrap_or_default(), f.detail);
        }
        o += &format!("  {}\n", st.paint("90", &a.note));
    }
    if let Some(m) = &r.middlebox {
        o += &format!("\n{}  {}\n", st.paint("1", "Middlebox"), m.headline);
        for v in &m.variants {
            o += &format!("  {} {:<48} {:>5} B  {}\n", if v.ok { st.paint("32", "✔") } else { st.paint("31", "✘") }, v.label, v.bytes, v.summary);
        }
    }
    if let Some(s) = &r.size_limit {
        let head = match (s.largest_ok, s.smallest_failed) {
            (Some(ok), Some(fail)) => st.paint(if s.pq_hello > ok { "31" } else { "33" }, &format!("{ok} B answered, {fail} B not")),
            (Some(ok), None) => st.paint("32", &format!("no limit up to {ok} B")),
            (None, _) => st.paint("90", "not readable"),
        };
        o += &format!("\n{}  {head}  ({} connections{})\n", st.paint("1", "Hello size limit"), s.tried.len(), if s.confirmed { ", confirmed" } else { ", not confirmed" });
        o += &format!("  {}\n", s.note);
    }
    if let Some(x) = &r.adaptive {
        o += &format!("\n{}\n{}", st.paint("1", "Adaptive"), crate::adaptive::text(x));
    }
    if let Some(x) = &r.locate {
        use crate::locate::Finding as F;
        let c = match x.finding {
            F::Interferes | F::Drops | F::AtServer => "31",
            F::None => "32",
            F::Unknown => "90",
        };
        let code = serde_json::to_value(x.finding).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        o += &format!("\n{}  {}  ({} ms{})\n  {}\n", st.paint("1", "Locate (experimental)"), st.paint(c, &code), x.ms, x.distance.map(|d| format!(", server {d} hops away")).unwrap_or_default(), x.note);
        o += &crate::locate::text(x);
    }
    if let Some(x) = &r.resumption {
        use crate::resume::ResumeOutcome as R;
        let c = match x.outcome {
            R::ResumedPq => "32",
            R::ResumedClassical => "31",
            R::NotResumed | R::NoTicket | R::ResumedBothClassical => "33",
            R::Failed => "90",
        };
        let code = serde_json::to_value(x.outcome).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        o += &format!("\n{}  {}\n  {}\n", st.paint("1", "Resumption"), st.paint(c, &code), x.note);
        for l in &x.links {
            let from = match (l.resumed, l.parent) {
                (false, _) => "full handshake".to_string(),
                (true, Some(p)) => format!("resumed, ticket from connection {p}"),
                (true, None) => "resumed".to_string(),
            };
            o += &format!("  {} {}: {:<34} {:<16} {} new ticket(s){}\n", if l.protected { st.paint("32", "✔") } else { st.paint("31", "✘") }, l.n, from, l.group.as_deref().unwrap_or("-"), l.issued.len(), if l.early_data { ", 0-RTT allowed" } else { "" });
        }
        if !x.lineage_note.is_empty() {
            o += &format!("  {}\n", st.paint("90", &x.lineage_note));
        }
    }
    if let Some(x) = &r.auth_proof {
        use crate::authproof::AuthOutcome as A;
        let c = match x.outcome {
            A::Proved => "32",
            A::SignatureOnly | A::NoMldsa => "33",
            A::SignatureInvalid => "31",
            A::Failed => "90",
        };
        let code = serde_json::to_value(x.outcome).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        o += &format!("\n{}  {}\n  {}\n", st.paint("1", "Authentication proof"), st.paint(c, &code), x.note);
        if let Some(e) = x.error.as_deref().filter(|_| x.outcome == A::Failed) {
            o += &format!("  {}\n", st.paint("90", e));
        }
    }
    if let Some(h) = &r.hrr_cost {
        let head = match (h.outcome, h.extra_ms) {
            (crate::hrr::Outcome::HrrToPq, Some(e)) => st.paint("33", &format!("+{e} ms with a retry")),
            (crate::hrr::Outcome::NoHrrClassical, _) => st.paint("31", "no retry: classical"),
            _ => st.paint("90", &serde_json::to_value(h.outcome).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()),
        };
        o += &format!("\n{}  {head}\n  {}\n", st.paint("1", "HelloRetryRequest cost"), h.note);
    }
    if let Some(q) = &r.quic {
        o += &format!("\n{}  {}\n", st.paint("1", "QUIC"), q.headline);
        for p in &q.probes {
            o += &format!("  · {:<46} {} ({} ms)\n", p.label, p.summary, p.ms);
        }
        if let Some(n) = &q.note {
            o += &format!("  {n}\n");
        }
    }
    if let Some(t) = &r.transports {
        let ms = |m: Option<u64>| m.map_or("-".to_string(), |m| format!("{m} ms"));
        let c = match t.agreement.as_str() {
            "same" => "32",
            "tcp-only" | "quic-only" => "33",
            _ => "90",
        };
        o += &format!("\n{}  {}\n", st.paint("1", "TCP vs QUIC"), st.paint(c, &t.agreement));
        o += &format!("  TCP   {:<20} {}\n", t.tcp_group.as_deref().unwrap_or("-"), ms(t.tcp_ms));
        o += &format!("  QUIC  {:<20} {}\n", t.quic_group.as_deref().unwrap_or("-"), ms(t.quic_ms));
        o += &format!("  {}\n", t.note);
    }
    if let Some(d) = &r.dtls {
        o += &format!("\n{}  {}\n", st.paint("1", "DTLS"), d.headline);
        for p in &d.probes {
            o += &format!("  · {:<46} {}{} ({} ms)\n", p.label, p.summary, if p.cookie { " · cookie" } else { "" }, p.ms);
        }
        o += &format!("  {}\n", st.paint("90", &d.note));
    }
    o += &format!("\n{}\n", st.paint("1", "Probes"));
    for p in &r.probes {
        o += &format!("  · {:<46} {} ({} ms)\n", p.label, p.summary, p.ms);
    }
    o += &format!("\nVerify: {}\n", st.paint("90", &r.verify));
    o
}

fn render_ssh(r: &SshReport, st: &Style) -> String {
    let mut o = String::new();
    let (mark, color) = match r.verdict {
        SshVerdict::Pq => ("✔", "32"),
        SshVerdict::DraftOnly => ("!", "33"),
        SshVerdict::Unreachable => ("?", "90"),
        SshVerdict::NotPq => ("✘", "31"),
    };
    let ip = r.ip.as_deref().map(|i| format!(" ({i})")).unwrap_or_default();
    o += &format!("{} ssh {}:{}{}\n", st.paint(color, mark), st.paint("1", &r.host), r.port, ip);
    o += &format!("  {}\n", st.paint(&format!("1;{color}"), &r.headline));
    o += &format!("  {}\n", r.cause);
    if let Some(s) = &r.software {
        o += &format!("  server: {s}{}\n", if r.strict_kex { "   strict kex: yes" } else { "" });
    }
    for w in &r.warnings {
        o += &format!("  {} {w}\n", st.paint("33", "!"));
    }
    if !r.fixes.is_empty() {
        o += &format!("\n{}\n", st.paint("1", "Fixes"));
        fixes_text(&r.fixes, st, &mut o);
    }
    if !r.kex.is_empty() {
        o += &format!("\n{}\n", st.paint("1", "Offered (server's order)"));
        o += &format!("  kex       {}\n", r.kex.iter().map(|k| if crate::ssh::is_pq_kex(k) { st.paint("32", k) } else { k.clone() }).collect::<Vec<_>>().join(", "));
        o += &format!("  host key  {}\n", r.host_key.iter().map(|k| if crate::ssh::is_pq_host_key(k) { st.paint("33", &format!("{k} (draft)")) } else { k.clone() }).collect::<Vec<_>>().join(", "));
        o += &format!("  ciphers   {}\n", r.ciphers.join(", "));
        o += &format!("  macs      {}\n", r.macs.join(", "));
    }
    o += &format!("\nVerify: {}\n", st.paint("90", &r.verify));
    o
}

fn render_quic(r: &QuicReport, st: &Style) -> String {
    let (mark, color) = match r.verdict {
        Verdict::Pq | Verdict::PqWithWarning => ("✔", "32"),
        Verdict::Unreachable => ("?", "90"),
        _ => ("✘", "31"),
    };
    let ip = r.ip.as_deref().map(|i| format!(" ({i})")).unwrap_or_default();
    let mut o = format!("{} quic {}:{}{}\n  {}\n  cause: {}{}\n", st.paint(color, mark), st.paint("1", &r.host), r.port, ip, st.paint(&format!("1;{color}"), &r.headline), r.cause_code, if r.retry { "   retry: yes" } else { "" });
    if !r.version_negotiation.is_empty() {
        o += &format!("  server versions: {}\n", r.version_negotiation.join(", "));
    }
    if let Some(n) = &r.note {
        o += &format!("  {n}\n");
    }
    o += &format!("\n{}\n", st.paint("1", "Probes"));
    for p in &r.probes {
        o += &format!("  · {:<46} {} ({} ms)\n", p.label, p.summary, p.ms);
    }
    o += &format!("\nVerify: {}\n", st.paint("90", &format!("curl --http3-only -sv https://{}:{}/ -o /dev/null 2>&1 | grep -iE 'group|HTTP/3'", r.host, r.port)));
    o
}

pub fn write_file(path: &str, content: &str) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| format!("can't write {path}: {e}"))
}

/// Writes the CBOM / history side outputs for what ran.
fn side_outputs(a: &Args, reports: &[Report], ssh: &[SshReport], records: &[Record]) -> Result<(), String> {
    if let Some(p) = &a.cbom {
        let subject = match &a.cmd {
            Cmd::Scan { file } => format!("pqdoctor scan of {file}"),
            _ => records.first().map(|r| format!("pqdoctor check of {}", r.key())).unwrap_or_else(|| "pqdoctor".into()),
        };
        let doc = crate::cbom::build(reports, ssh, &subject, &crate::cbom::new_serial(), &crate::cbom::rfc3339(crate::now_ms()));
        write_file(p, &(serde_json::to_string_pretty(&doc).unwrap() + "\n"))?;
    }
    if let Some(p) = &a.history {
        crate::history::append(p, records)?;
    }
    Ok(())
}

/// One item in a format other than text/json.
fn print_items(f: Format, items: &[Item], artifact: &str) {
    match f {
        Format::Csv => print!("{}", output::csv(&items.iter().map(|i| i.record.clone()).collect::<Vec<_>>())),
        Format::Html => print!("{}", output::html_scan(items)),
        Format::Sarif => println!("{}", serde_json::to_string_pretty(&output::sarif(items, artifact)).unwrap()),
        Format::Junit => print!("{}", output::junit(items)),
        Format::Text | Format::Json => {}
    }
}

fn run_ssh(a: &Args, host: &str, port: u16) -> ExitCode {
    match crate::ssh::check_via(host, port, a.proxy.as_ref()) {
        Ok(r) => {
            let rec = Record::from_ssh(&r);
            match a.format {
                Format::Json => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
                Format::Text => print!("{}", render_ssh(&r, &style())),
                f => print_items(f, &[Item { record: rec.clone(), cause_text: r.cause.clone(), warnings: r.warnings.clone(), fixes: r.fixes.clone() }], "pqdoctor"),
            }
            if let Err(e) = side_outputs(a, &[], std::slice::from_ref(&r), &[rec]) {
                eprintln!("pqdoctor: {e}");
                return ExitCode::from(2);
            }
            ExitCode::from(match r.verdict {
                SshVerdict::Pq => 0,
                SshVerdict::DraftOnly | SshVerdict::NotPq => 1,
                SshVerdict::Unreachable => 2,
            })
        }
        Err(e) => {
            eprintln!("pqdoctor: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_quic(a: &Args, host: &str, port: u16) -> ExitCode {
    if a.proxy.is_some() {
        eprintln!("pqdoctor: QUIC is UDP and can't go through an HTTP or SOCKS5 CONNECT proxy");
        return ExitCode::from(2);
    }
    match crate::quic::check(host, port) {
        Ok(r) => {
            let rec = Record::from_quic(&r);
            match a.format {
                Format::Json => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
                Format::Text => print!("{}", render_quic(&r, &style())),
                f => print_items(f, &[Item::of_record(&rec)], "pqdoctor"),
            }
            if let Err(e) = side_outputs(a, &[], &[], &[rec]) {
                eprintln!("pqdoctor: {e}");
                return ExitCode::from(2);
            }
            ExitCode::from(exit_for(r.verdict))
        }
        Err(e) => {
            eprintln!("pqdoctor: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_dtls(a: &Args, host: &str, port: u16) -> ExitCode {
    if a.proxy.is_some() {
        eprintln!("pqdoctor: DTLS is UDP and can't go through an HTTP or SOCKS5 CONNECT proxy");
        return ExitCode::from(2);
    }
    let addrs = match crate::resolve_all(host, port) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("pqdoctor: {e}");
            return ExitCode::from(2);
        }
    };
    let is_ip = host.parse::<std::net::IpAddr>().is_ok();
    let r = crate::dtls::check_addr(&(!is_ip).then(|| host.to_string()), addrs[0]);
    if a.format == Format::Json {
        println!("{}", serde_json::to_string_pretty(&r).unwrap());
    } else {
        let st = style();
        let mut o = format!("{} dtls {host}:{port} ({})\n  {}\n", if r.verdict == Verdict::Pq { st.paint("32", "✔") } else { st.paint("31", "✘") }, addrs[0].ip(), st.paint("1", &r.headline));
        for p in &r.probes {
            o += &format!("  · {:<46} {}{} ({} ms)\n", p.label, p.summary, if p.cookie { " · cookie" } else { "" }, p.ms);
        }
        o += &format!("  {}\n", st.paint("90", &r.note));
        print!("{o}");
    }
    ExitCode::from(exit_for(r.verdict))
}

// ── mail and grade ─────────────────────────────────────────────────────────────

/// Each MX is checked like one host but lighter (up to 10 of them): no certificate check, group
/// survey or fingerprint unless asked for, and the first address only unless --all-addresses.
fn mail_options(a: &Args) -> Options {
    let auth = a.auth.unwrap_or(false);
    Options { auth, trust: a.trust && auth, groups: a.groups.unwrap_or(false), fingerprint: a.fingerprint.unwrap_or(false), all_addresses: a.all_addresses, ..check_options(a) }
}

fn verdict_mark(v: Verdict) -> (&'static str, &'static str) {
    match v {
        Verdict::Pq => ("✔", "32"),
        Verdict::PqWithWarning => ("✔", "33"),
        Verdict::Mixed => ("◐", "33"),
        Verdict::Unreachable => ("?", "90"),
        _ => ("✘", "31"),
    }
}

fn mail_mark(v: MailVerdict) -> (&'static str, &'static str) {
    match v {
        MailVerdict::Pq => ("✔", "32"),
        MailVerdict::Mixed => ("◐", "33"),
        MailVerdict::NotPq => ("✘", "31"),
        MailVerdict::Unreachable => ("?", "90"),
    }
}

/// Progress on stderr, only to a terminal.
fn progress(a: &Args, s: &str) {
    if !a.quiet && std::io::stderr().is_terminal() {
        eprintln!("pqdoctor: {s}");
    }
}

/// One line per mail server: preference, name, and its answer.
fn mx_lines(m: &MailReport, st: &Style, o: &mut String) {
    for x in &m.mx {
        let (mark, line) = match (&x.report, &x.error) {
            (Some(r), _) => {
                let (mk, c) = verdict_mark(r.verdict);
                let ip = r.ip.as_deref().map(|i| format!(" ({i})")).unwrap_or_default();
                (st.paint(c, mk), format!("{}{ip} · {}", r.headline, r.cause_code.code()))
            }
            (None, e) => (st.paint("90", "?"), e.clone().unwrap_or_default()),
        };
        *o += &format!("  {mark} {:>5}  {:<36} {line}\n", x.preference, x.host);
    }
}

fn render_mail(m: &MailReport, st: &Style) -> String {
    let (mark, color) = mail_mark(m.verdict);
    let mut o = format!("{} mail {}\n  {}\n", st.paint(color, mark), st.paint("1", &m.domain), st.paint(&format!("1;{color}"), &m.summary));
    o += &format!("  MX from {}{}\n", m.resolver, if m.implicit { " · no MX records, so the domain itself (implicit MX, RFC 5321)" } else { "" });
    o += &format!("\n{}\n", st.paint("1", "Mail servers (port 25, STARTTLS)"));
    mx_lines(m, st, &mut o);
    for r in m.mx.iter().filter_map(|x| x.report.as_ref()) {
        for w in &r.warnings {
            o += &format!("  {} {}: {w}\n", st.paint("33", "!"), r.host);
        }
    }
    if !m.submission.is_empty() {
        o += &format!("\n{}\n", st.paint("1", "Submission (first mail server)"));
        for r in &m.submission {
            let (mk, c) = verdict_mark(r.verdict);
            o += &format!("  {} {}:{:<5} {}\n", st.paint(c, mk), r.host, r.port, r.headline);
        }
    }
    // The fixes once, from the first mail server that isn't post-quantum.
    if let Some(r) = m.mx.iter().filter_map(|x| x.report.as_ref()).find(|r| !matches!(r.verdict, Verdict::Pq | Verdict::PqWithWarning | Verdict::Unreachable)) {
        if !r.fixes.is_empty() {
            o += &format!("\n{} ({})\n", st.paint("1", "Fixes"), r.host);
            fixes_text(&r.fixes, st, &mut o);
        }
    }
    o
}

fn run_mail(a: &Args, domain: &str) -> ExitCode {
    progress(a, &format!("looking up {domain}'s mail servers, then checking each on port 25, one at a time"));
    let m = match crate::mail::check_mail(domain, a.resolver, a.submission, &mail_options(a)) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("pqdoctor: {e}");
            return ExitCode::from(2);
        }
    };
    let reports: Vec<Report> = m.mx.iter().filter_map(|x| x.report.clone()).chain(m.submission.iter().cloned()).collect();
    match a.format {
        Format::Json => println!("{}", serde_json::to_string_pretty(&m).unwrap()),
        Format::Text => print!("{}", render_mail(&m, &style())),
        f => print_items(f, &reports.iter().map(Item::of_report).collect::<Vec<_>>(), "pqdoctor"),
    }
    let records: Vec<Record> = reports.iter().map(Record::from_report).collect();
    if let Err(e) = side_outputs(a, &reports, &[], &records) {
        eprintln!("pqdoctor: {e}");
        return ExitCode::from(2);
    }
    ExitCode::from(match m.verdict {
        MailVerdict::Pq => 0,
        MailVerdict::Mixed | MailVerdict::NotPq => 1,
        MailVerdict::Unreachable => 2,
    })
}

fn render_grade(g: &GradeReport, web: &[Report], mail: Option<&MailReport>, st: &Style) -> String {
    let color = match g.grade.as_deref() {
        Some("A+" | "A") => "32",
        Some("B" | "C") => "33",
        Some(_) => "31",
        None => "90",
    };
    let letter = g.grade.as_deref().unwrap_or("–");
    let mut o = format!("\n  {}   {}\n\n", st.paint(&format!("1;7;{color}"), &format!("  {letter:<2}  ")), st.paint("1", &format!("post-quantum grade for {}", g.domain)));
    o += &format!("  {}\n", st.paint(&format!("1;{color}"), &g.summary));
    o += &format!("\n{}\n", st.paint("1", "Why"));
    for r in &g.reasons {
        o += &format!("  · {r}\n");
    }
    o += &format!("\n{}\n", st.paint("1", "Coverage"));
    o += &format!("  {}\n", ["web", "www", "mail", "certificate"].iter().map(|p| if g.coverage.checked.iter().any(|c| c == p) { format!("{} {p}", st.paint("32", "✔")) } else { format!("{} {p}", st.paint("90", "·")) }).collect::<Vec<_>>().join("   "));
    for m in &g.coverage.missing {
        o += &format!("  not checked: {:<12} {}\n", m.part, st.paint("36", &m.how));
    }
    if !web.is_empty() {
        o += &format!("\n{}\n", st.paint("1", "Web (port 443)"));
        for r in web {
            let (mk, c) = verdict_mark(r.verdict);
            let ip = r.ip.as_deref().map(|i| format!(" ({i})")).unwrap_or_default();
            o += &format!("  {} {}:{}{ip}  {} · {}\n", st.paint(c, mk), r.host, r.port, r.headline, r.cause_code.code());
            if let Some(au) = &r.auth {
                o += &format!("      certificate: {}\n", au.headline);
            }
        }
    }
    if let Some(m) = mail {
        let (mk, c) = mail_mark(m.verdict);
        o += &format!("\n{}  {} {}\n", st.paint("1", "Mail (port 25)"), st.paint(c, mk), m.verdict.code());
        mx_lines(m, st, &mut o);
    }
    o += &format!("\n{}\n", st.paint("90", &format!("Checked from {} at {}. For any endpoint's full report: pqdoctor <host>.", g.vantage.as_deref().unwrap_or("this computer"), crate::cbom::rfc3339(g.checked_at))));
    o
}

fn run_grade(a: &Args, domain: &str) -> ExitCode {
    let opts = check_options(a);
    let mut ev = Evidence { domain: domain.into(), checked_at: crate::now_ms(), ..Default::default() };
    let hosts = if domain.starts_with("www.") { vec![domain.to_string()] } else { vec![domain.to_string(), format!("www.{domain}")] };
    let mut web = Vec::new();
    for h in hosts {
        // A resolving proxy (socks5h, http) looks names up itself.
        if opts.proxy.as_ref().is_none_or(|p| !p.remote_dns()) && crate::resolve_all(&h, 443).is_err() {
            progress(a, &format!("{h} doesn't resolve; skipped"));
            ev.absent.push(h);
            continue;
        }
        progress(a, &format!("checking {h}:443"));
        match crate::check_with(&h, 443, &opts) {
            Ok(r) => web.push(r),
            Err(e) => ev.notes.push(format!("{h}:443 couldn't be checked: {e}")),
        }
    }
    let mail = if a.no_mail {
        None
    } else {
        progress(a, &format!("checking {domain}'s mail servers on port 25"));
        match crate::mail::check_mail(domain, a.resolver, false, &mail_options(a)) {
            Ok(m) => Some(m),
            Err(e) => {
                ev.notes.push(format!("Mail couldn't be checked: {e}."));
                None
            }
        }
    };
    ev.web = web.iter().map(|r| serde_json::to_value(r).unwrap()).collect();
    ev.mail = mail.as_ref().map(|m| serde_json::to_value(m).unwrap());
    let g = crate::grade::grade(&ev);
    match a.format {
        Format::Json => println!("{}", serde_json::to_string_pretty(&g).unwrap()),
        _ => print!("{}", render_grade(&g, &web, mail.as_ref(), &style())),
    }
    let mut reports = web;
    reports.extend(mail.iter().flat_map(|m| m.mx.iter().filter_map(|x| x.report.clone())));
    let records: Vec<Record> = reports.iter().map(Record::from_report).collect();
    if let Err(e) = side_outputs(a, &reports, &[], &records) {
        eprintln!("pqdoctor: {e}");
        return ExitCode::from(2);
    }
    ExitCode::from(match g.grade.as_deref() {
        Some("A+" | "A" | "B") => 0,
        Some(_) => 1,
        None => 2,
    })
}

fn remedy_text(m: &crate::fingerprint::Remedy, st: &Style) -> String {
    use crate::fingerprint::Class;
    let (what, color) = match m.class {
        Class::Config => ("a config change — the TLS library already has ML-KEM", "32"),
        Class::Library => ("the TLS library can't do ML-KEM — upgrade it, or put something PQ in front", "33"),
        Class::Provider => ("a provider terminates TLS — its setting, its firmware, or ask it", "33"),
        Class::Unknown => ("can't tell from here — run `pqdoctor <host> --local` on the server", "90"),
    };
    let conf = serde_json::to_value(m.confidence).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let src = if m.source == crate::fingerprint::Source::Local { "local" } else { "remote" };
    let mut o = format!("\n{}  {}\n", st.paint("1", "Why, one level down"), st.paint(&format!("1;{color}"), what));
    o += &format!("  {}   confidence: {conf} ({src})", m.subcause);
    if let Some(l) = &m.library {
        o += &format!("   library: {}", l.display());
    }
    if let Some(p) = &m.provider {
        o += &format!("   provider: {}", p.name);
    }
    o += "\n";
    for e in &m.evidence {
        o += &format!("  · {e}\n");
    }
    if let Some(c) = &m.conflict {
        o += &format!("  {} {c}\n", st.paint("33", "!"));
    }
    o
}

fn run_local(a: &Args) -> ExitCode {
    let readings = crate::fingerprint::collect_local();
    if a.format == Format::Json {
        println!("{}", serde_json::to_string_pretty(&readings).unwrap());
        return ExitCode::SUCCESS;
    }
    let st = style();
    if readings.is_empty() {
        println!("No server software found on this machine (looked for nginx, apache2/httpd, haproxy, caddy, node and openssl on PATH).");
        return ExitCode::from(2);
    }
    for r in &readings {
        let (mark, verdict) = match r.library.as_ref().map(|l| l.mlkem) {
            Some(crate::fingerprint::Mlkem::Capable) => (st.paint("32", "✔"), "has ML-KEM: a config change is enough"),
            Some(crate::fingerprint::Mlkem::NotCapable) => (st.paint("31", "✘"), "no ML-KEM: upgrade, or put a PQ proxy / Cloudflare Tunnel in front"),
            _ => (st.paint("90", "?"), "unknown"),
        };
        let lib = r.library.as_ref().map(|l| l.display()).unwrap_or_else(|| "library not shown".into());
        println!("{mark} {:<8} {:<10} {lib} — {verdict}", r.program, r.version.as_deref().unwrap_or(""));
        println!("    {}", st.paint("90", &r.evidence));
    }
    ExitCode::SUCCESS
}

fn run_plan(a: &Args, files: &[String]) -> Result<(), String> {
    use crate::planner;
    let mut records = Vec::new();
    for f in files {
        let (r, bad) = crate::history::parse(&read(f)?);
        if r.is_empty() && bad > 0 {
            return Err(format!("{f} has no pqdoctor records (one JSON record per line)"));
        }
        records.extend(r);
    }
    let ranks = match &a.ranks {
        Some(p) => planner::parse_ranks(&read(p)?),
        None => Default::default(),
    };
    let zipf = (!ranks.is_empty()).then_some(a.zipf);
    let sites = planner::sites_from_records(&records, &ranks, zipf);
    if sites.is_empty() {
        return Err("no answered TLS results in those files".into());
    }
    let model = planner::CostModel::default().with_overrides(a.costs.as_deref(), a.odds.as_deref())?;
    let plan = planner::plan(&sites, &model, a.budget, zipf);
    match a.format {
        Format::Json => println!("{}", serde_json::to_string_pretty(&plan).unwrap()),
        _ => print!("{}", planner::render(&plan, a.top)),
    }
    Ok(())
}

/// The QSL v0.1 draft block for a one-host check; `--origin` adds a direct check of the origin.
fn qsl_for(a: &Args, host: &str, port: u16, opts: &crate::Options, r: &crate::Report) -> crate::qsl::Qsl {
    use crate::qsl::Obs;
    let o = Obs::from_report(r);
    let origin = a.origin.and_then(|ip| match crate::check_addrs(host, port, vec![std::net::SocketAddr::new(ip, port)], opts) {
        Ok(og) => Some(Obs::from_report(&og)),
        Err(e) => {
            eprintln!("pqdoctor: --origin {ip}: {e}");
            None
        }
    });
    // The site owner's own logs of the Cloudflare → origin hop (read from a file; no API access).
    let logs = a.cloudflare_logs.as_deref().and_then(|path| match std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}")).and_then(|t| crate::qsl::HopLog::cloudflare(&t, host, path)) {
        Ok(l) => {
            if o.edge.as_deref() != Some("cloudflare") {
                eprintln!("pqdoctor: --cloudflare-logs: {host} isn't answering through Cloudflare here, so the logs aren't used");
            }
            Some(l)
        }
        Err(e) => {
            eprintln!("pqdoctor: --cloudflare-logs {e}");
            None
        }
    });
    crate::qsl::classify_with(&o, origin.as_ref(), logs.as_ref(), a.controlled, o.observed_at)
}

fn run_one(a: &Args, host: &str, port: u16) -> ExitCode {
    let mut opts = check_options(a);
    match ipv6_preflight(a, local_v6_literal(host)) {
        Ok(route) => opts.ipv6_route = route,
        Err(e) => {
            eprintln!("pqdoctor: {e}");
            return ExitCode::from(64);
        }
    }
    // --adaptive: the last check of this host, from the history file, picks extra probes.
    let mut adapted = None;
    let mut prev = None;
    if a.adaptive {
        let Some(h) = &a.history else {
            eprintln!("pqdoctor: --adaptive needs --history FILE (the earlier checks it adapts from)");
            return ExitCode::from(64);
        };
        prev = std::fs::read_to_string(h).ok().and_then(|t| crate::adaptive::earlier(&t, host, port));
        let (o, ad) = crate::adaptive::plan(&opts, prev.as_ref());
        opts = o;
        adapted = Some(ad);
    }
    let mut result = crate::check_with(host, port, &opts);
    if let (Some(ad), Ok(r)) = (adapted.as_mut(), &result) {
        if crate::adaptive::recheck(prev.as_ref(), crate::scan::verdict_code(r.verdict), &opts) {
            progress(a, "the verdict differs from the last check's: checking again with 3 re-probes");
            opts.reprobe = 3;
            result = crate::check_with(host, port, &opts);
            ad.rechecked = true;
        }
    }
    match result {
        Ok(mut r) => {
            r.adaptive = adapted;
            if a.local {
                if let Some(m) = r.remedy.take() {
                    r.remedy = Some(crate::fingerprint::with_local(m, &crate::fingerprint::collect_local()));
                    r.route = crate::route_for(&r, None);
                }
            }
            let qsl = (!a.no_qsl).then(|| qsl_for(a, host, port, &opts, &r));
            match a.format {
                Format::Json => match &qsl {
                    Some(q) => {
                        let mut v = serde_json::to_value(&r).unwrap();
                        v["qsl"] = serde_json::to_value(q).unwrap();
                        println!("{}", serde_json::to_string_pretty(&v).unwrap())
                    }
                    None => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
                },
                Format::Text => {
                    print!("{}", render(&r, &style()));
                    if let Some(q) = &qsl {
                        print!("{}", crate::qsl::text(q));
                    }
                }
                Format::Html => print!("{}", output::html_report(&r)),
                f => print_items(f, &[Item::of_report(&r)], "pqdoctor"),
            }
            let mut records = vec![Record::from_report(&r)];
            if let Some(q) = &r.quic {
                if q.cause_code != "quic-skipped" {
                    records.push(Record::from_quic(q));
                }
            }
            if let Err(e) = side_outputs(a, std::slice::from_ref(&r), &[], &records) {
                eprintln!("pqdoctor: {e}");
                return ExitCode::from(2);
            }
            ExitCode::from(exit_for(r.verdict))
        }
        Err(e) => {
            eprintln!("pqdoctor: {e}");
            ExitCode::from(2)
        }
    }
}

pub fn read(path: &str) -> Result<String, String> {
    if path == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| format!("can't read stdin: {e}"))?;
        return Ok(s);
    }
    std::fs::read_to_string(path).map_err(|e| format!("can't read {path}: {e}"))
}

/// `ipv6_route`: the IPv6 preflight's answer (`ipv6_preflight`), when it ran.
fn run_scan(a: &Args, file: &str, ipv6_route: Option<bool>) -> Result<(), String> {
    let (mut targets, bad) = scan::parse_targets(&read(file)?, a.port);
    let total_listed = targets.len();
    let exclude: HashSet<String> = match &a.exclude {
        Some(p) => scan::parse_targets(&read(p)?, a.port).0.into_iter().map(|t| t.host).collect(),
        None => HashSet::new(),
    };
    targets.retain(|t| !scan::excluded(&t.host, &exclude));
    let excluded = total_listed - targets.len();
    if let Some(n) = a.limit {
        targets.truncate(n);
    }
    let mut skipped = 0;
    if a.resume {
        if let Some(out) = &a.out {
            let done = std::fs::read_to_string(out).map(|t| scan::done_hosts_with(&t, a.retry_errors)).unwrap_or_default();
            let before = targets.len();
            targets.retain(|t| !done.contains(&(t.host.clone(), t.port)));
            skipped = before - targets.len();
        }
    }
    // Before anything is written: a ranges file with lines that don't parse is refused (PQD-1817),
    // as each dropped line is a network the scan would probe.
    let skip = match &a.skip_ranges {
        Some(p) => {
            let (r, bad) = scan::Ranges::parse_lines(&read(p)?);
            if !bad.is_empty() {
                let lines = bad.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
                return Err(format!("{p}: {} invalid line{} ({lines}): expected '[provider] cidr', e.g. 'cdn 192.0.2.0/24'", bad.len(), if bad.len() == 1 { "" } else { "s" }));
            }
            if r.is_empty() {
                return Err(format!("{p} has no IP ranges"));
            }
            if !a.quiet {
                eprintln!("pqdoctor: skipping {} networks from {p}", r.len());
            }
            Some(r)
        }
        None => None,
    };
    let mut out_file = match &a.out {
        Some(p) => Some(std::fs::OpenOptions::new().create(true).append(true).open(p).map_err(|e| format!("can't open {p}: {e}"))?),
        None => None,
    };
    let n = targets.len();
    if !a.quiet {
        eprintln!(
            "pqdoctor: {n} targets ({bad} invalid lines, {excluded} excluded, {skipped} already done) · {} at a time · ≤{} new/s",
            a.concurrency.min(n.max(1)),
            a.rate
        );
    }
    match a.format {
        Format::Text if out_file.is_none() || !a.resume => println!("{}", scan::TSV_HEADER),
        Format::Csv => println!("{}", output::CSV_HEADER),
        _ => {}
    }
    let mut check = check_options(a);
    // IPv6 in scope: does this machine have a route? (--family 6 without one was refused in main.)
    check.ipv6_route = ipv6_route;
    if let (Some(false), false) = (check.ipv6_route, a.quiet) {
        if let crate::Preflight::Ipv6NotChecked(m) = crate::preflight(a.family, false) {
            eprintln!("pqdoctor: warning: {m}");
        }
    }
    let opts = ScanOptions { concurrency: a.concurrency, rate: a.rate, check, skip, www_fallback: a.www_fallback, resolve_only: a.resolve_only };
    let keep_reports = a.cbom.is_some() || matches!(a.format, Format::Html | Format::Sarif | Format::Junit);
    let mut records: Vec<Record> = Vec::with_capacity(n);
    let mut quic_records: Vec<Record> = Vec::new();
    let mut items: Vec<Item> = Vec::new();
    let mut reports: Vec<Report> = Vec::new();
    let mut stdout = std::io::stdout();
    let all_addresses = opts.check.all_addresses;
    scan::scan_full(
        targets,
        &opts,
        |t: &Target, addr, o: &Options| if all_addresses { scan::check_all_addresses(t, opts.skip.as_ref(), o, crate::resolve_retry) } else { crate::check_addr(&t.host, t.port, addr, o) },
        |mut r: Record, rep: Option<Report>| {
            r.ipv6_route = ipv6_route;
            // --quic: the QUIC result is its own record (protocol "quic"), as for one host.
            let quic = rep.as_ref().and_then(|x| x.quic.as_ref()).filter(|q| q.cause_code != "quic-skipped").map(|q| Record { listed: r.listed.clone(), ..Record::from_quic(q) });
            for rec in std::iter::once(&r).chain(quic.as_ref()) {
                let line = match a.format {
                    Format::Json => Some(serde_json::to_string(rec).unwrap()),
                    Format::Text => Some(rec.tsv()),
                    Format::Csv => Some(output::csv_row(rec)),
                    _ => None,
                };
                if let Some(line) = line {
                    let _ = writeln!(stdout, "{line}");
                    let _ = stdout.flush();
                }
                if let Some(f) = out_file.as_mut() {
                    let _ = writeln!(f, "{}", serde_json::to_string(rec).unwrap());
                }
            }
            if keep_reports {
                items.push(rep.as_ref().map(Item::of_report).unwrap_or_else(|| Item::of_record(&r)));
                if let Some(rep) = rep {
                    reports.push(rep);
                }
            }
            if let Some(q) = quic {
                quic_records.push(q);
            }
            records.push(r);
            if !a.quiet {
                eprint!("\r  {}/{n} done", records.len());
            }
        },
    );
    // Text, JSON and CSV were streamed line by line; the others are one document.
    if keep_reports && matches!(a.format, Format::Html | Format::Sarif | Format::Junit) {
        print_items(a.format, &items, file);
    }
    let with_quic: Vec<Record> = records.iter().cloned().chain(quic_records).collect();
    side_outputs(a, &reports, &[], &with_quic)?;
    if !a.quiet {
        let s = scan::summarize(&records);
        eprintln!();
        eprint!("{}", scan_summary_text(&s, records.iter().filter(|r| r.verdict == "skipped").count()));
        for (cause, k) in &s.by_cause {
            eprintln!("  {cause:<20} {k}");
        }
    }
    Ok(())
}

/// The end-of-run lines: the post-quantum share of hosts answering TLS and of those with TLS 1.3
/// (X25519MLKEM768 needs it, so that's the share to compare with TLS 1.3-only counts), then per
/// (hostname, address) pair by family.
fn scan_summary_text(s: &scan::Summary, skipped: usize) -> String {
    let pct = scan::share;
    let mut o = format!(
        "pqdoctor: {} targets, {skipped} skipped, {} answered TLS, {} post-quantum ({:.1}% of answered); {} support TLS 1.3 ({:.1}% of answered), post-quantum {:.1}% of those\n",
        s.total,
        s.answered,
        s.pq,
        pct(s.pq, s.answered),
        s.tls13,
        pct(s.tls13, s.answered),
        pct(s.pq, s.tls13)
    );
    if s.v4.pairs + s.v6.pairs + s.v6_not_checked > 0 {
        let fam = |c: scan::FamilyCount| if c.pairs == 0 { "none".to_string() } else { format!("{} of {} post-quantum ({:.1}%)", c.pq, c.pairs, pct(c.pq, c.pairs)) };
        o += &format!("  (host, address) pairs answering TLS: IPv4 {}; IPv6 {}; {} names disagree between IPv4 and IPv6\n", fam(s.v4), fam(s.v6), s.family_disagree);
    }
    if s.ipv6_route == Some(false) || s.v6_not_checked > 0 {
        o += &format!("  IPv6: not checked ({} IPv6 pairs) — this machine had no IPv6 route, so these are IPv4 measurements\n", s.v6_not_checked);
    }
    o
}

fn run_diff(a: &Args, old: &str, new: &str) -> Result<u8, String> {
    let (o, ob) = crate::history::parse(&read(old)?);
    let (n, nb) = crate::history::parse(&read(new)?);
    if o.is_empty() && ob > 0 {
        return Err(format!("{old} has no pqdoctor records (one JSON record per line)"));
    }
    if n.is_empty() && nb > 0 {
        return Err(format!("{new} has no pqdoctor records (one JSON record per line)"));
    }
    let d = crate::history::diff(&o, &n);
    match a.format {
        Format::Json => println!("{}", serde_json::to_string_pretty(&d).unwrap()),
        _ => print!("{}", crate::history::render(&d)),
    }
    Ok(if d.regressed.is_empty() { 0 } else { 1 })
}

fn run_fix(a: &Args) -> Result<(), String> {
    use crate::fix;
    let path = a.config.as_deref().unwrap();
    let text = std::fs::read_to_string(path).map_err(|e| format!("can't read {path}: {e}"))?;
    let stack = match &a.stack {
        Some(s) => fix::Stack::parse(s).unwrap(),
        None => fix::detect(path, &text).ok_or(format!("can't tell which server {path} is for; say --stack {}", fix::Stack::NAMES.join("|")))?,
    };
    // With --drain / --max-age: the convergence settings too, first on their own when the group
    // switch is still to come (stage 1; see fix::plan_converge).
    let (p, settings_first) = if a.drain.is_some() || a.max_age.is_some() { fix::plan_converge(stack, &text, a.drain, a.max_age)? } else { (fix::plan(stack, &text), false) };
    let st = style();
    let mut out = String::new();
    out += &format!("{} {path} ({})\n", st.paint("1", "pqdoctor fix"), stack.name());
    for n in &p.notes {
        out += &format!("  · {n}\n");
    }
    let host = a.fix_host.clone().unwrap_or_else(|| "<your-host>".into());
    let recheck = if stack == fix::Stack::Sshd { format!("pqdoctor ssh {host}") } else { format!("pqdoctor {host}") };
    match &p.new_text {
        None if p.withheld => out += "\nNo change written: this machine's OpenSSL can't use it yet. The notes above say why and what to do instead.\n",
        None => out += "\nNothing to change in this file.\n",
        Some(new) => {
            let diff = fix::unified_diff(&text, new, path);
            if a.apply {
                print!("{out}");
                return apply_fix(a, path, new, &diff, &p.reload, settings_first);
            }
            if a.write {
                let bak = fix::backup_path(path);
                std::fs::copy(path, &bak).map_err(|e| format!("can't back up {path} to {bak}: {e}"))?;
                write_file(path, new)?;
                out += &format!("\n{diff}\nWrote {path} (the original is in {bak}).\n");
            } else {
                out += &format!("\n{diff}\nNothing was changed. Run again with --write to apply (a backup is kept as {}).\n", fix::backup_path(path));
            }
        }
    }
    if !p.reload.is_empty() && (p.new_text.is_some() || matches!(stack, fix::Stack::Caddy)) {
        out += &format!("\n{}\n", if a.write { "Then test, reload and re-check:" } else { "After --write: test, reload and re-check:" });
        for c in &p.reload {
            out += &format!("  {c}\n");
        }
        out += &format!("  {recheck}\n");
    }
    print!("{out}");
    Ok(())
}

// ── Completions and the man page ───────────────────────────────────────────────

pub fn completions(shell: &str, ext: &[Extension]) -> String {
    let mut o = completions_main(shell, ext);
    let options = options(ext);
    let dev = crate::devices::FLAGS;
    let names: Vec<String> = dev.iter().map(|f| format!("--{}", f.0)).collect();
    // The devices options that the main table doesn't already have.
    let extra: Vec<_> = dev.iter().filter(|f| !options.iter().any(|g| g.0 == f.0)).collect();
    match shell {
        "bash" => {
            let block = format!("    if [[ \"${{COMP_WORDS[1]}}\" == devices ]]; then\n        if [[ \"$prev\" == --jsonl ]]; then COMPREPLY=($(compgen -f -- \"$cur\")); return; fi\n        if [[ \"$cur\" == -* ]]; then COMPREPLY=($(compgen -W \"{} --help\" -- \"$cur\")); else COMPREPLY=($(compgen -f -- \"$cur\")); fi\n        return\n    fi\n    case \"$prev\" in\n", names.join(" "));
            o = o.replacen("    case \"$prev\" in\n", &block, 1);
        }
        "zsh" => {
            let mut add = String::new();
            for (name, val, help) in &extra {
                let h = help.replace('\'', "'\\''").replace('[', "\\[").replace(']', "\\]").replace(':', "\\:");
                let action = match val { Some(v) if v.contains("FILE") => ":file:_files".to_string(), Some(v) => format!(":{}: ", v.to_lowercase()), None => String::new() };
                add += &format!("    '--{name}[devices: {h}]{action}' \\\n");
            }
            o = o.replacen("    '1:command or host:", &(add + "    '1:command or host:"), 1);
        }
        "fish" => {
            for (name, val, help) in dev {
                let extra = match val { Some(v) if v.contains("FILE") => " -r -F", Some(_) => " -x", None => "" };
                o += &format!("complete -c pqdoctor -n '__fish_seen_subcommand_from devices' -l {name}{extra} -d '{}'\n", help.replace('\'', "\\'"));
            }
        }
        _ => {
            let add: String = extra.iter().map(|(name, _, help)| format!("        @('--{name}', 'devices: {}'),\n", help.replace('\'', "''"))).collect();
            o = o.replacen("        $null\n", &(add + "        $null\n"), 1);
        }
    }
    o
}

fn completions_main(shell: &str, ext: &[Extension]) -> String {
    let (options, commands) = (options(ext), commands(ext));
    let longs: Vec<String> = options.iter().map(|o| format!("--{}", o.0)).collect();
    match shell {
        "bash" => format!(
            "# bash completion for pqdoctor\n_pqdoctor() {{\n    local cur prev\n    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n    prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"\n    case \"$prev\" in\n        --format|-f) COMPREPLY=($(compgen -W \"{}\" -- \"$cur\")); return ;;\n        --starttls) COMPREPLY=($(compgen -W \"{} auto none\" -- \"$cur\")); return ;;\n        --stack) COMPREPLY=($(compgen -W \"{}\" -- \"$cur\")); return ;;\n        completions) COMPREPLY=($(compgen -W \"bash zsh fish powershell\" -- \"$cur\")); return ;;\n        --cbom|--history|--out|-o|--exclude|--skip-ranges|--config|scan|diff) COMPREPLY=($(compgen -f -- \"$cur\")); return ;;\n    esac\n    if [[ \"$cur\" == -* ]]; then\n        COMPREPLY=($(compgen -W \"{}\" -- \"$cur\"))\n    elif [[ $COMP_CWORD -eq 1 ]]; then\n        COMPREPLY=($(compgen -W \"{}\" -- \"$cur\"))\n    fi\n}}\ncomplete -F _pqdoctor pqdoctor\n",
            Format::NAMES.join(" "),
            Starttls::ALL.iter().map(|s| s.name()).collect::<Vec<_>>().join(" "),
            crate::fix::Stack::NAMES.join(" "),
            longs.join(" "),
            commands.join(" ")
        ),
        "zsh" => {
            let mut o = String::from("#compdef pqdoctor\n# zsh completion for pqdoctor\n_pqdoctor() {\n  _arguments -s \\\n");
            for (name, val, help) in &options {
                let h = help.replace('\'', "'\\''").replace('[', "\\[").replace(']', "\\]").replace(':', "\\:");
                let action = match (*name, val) {
                    ("format", _) => format!(":format:({})", Format::NAMES.join(" ")),
                    ("starttls", _) => format!(":protocol:({} auto none)", Starttls::ALL.iter().map(|s| s.name()).collect::<Vec<_>>().join(" ")),
                    ("stack", _) => format!(":stack:({})", crate::fix::Stack::NAMES.join(" ")),
                    (_, Some(v)) if v.contains("FILE") || v.contains("PATH") => format!(":{}:_files", v.to_lowercase()),
                    (_, Some(v)) => format!(":{}: ", v.to_lowercase()),
                    _ => String::new(),
                };
                o += &format!("    '--{name}[{h}]{action}' \\\n");
            }
            o += &format!("    '1:command or host:({})' \\\n    '*:: :_files'\n}}\n_pqdoctor \"$@\"\n", commands.join(" "));
            o
        }
        "fish" => {
            let mut o = String::from("# fish completion for pqdoctor\n");
            o += &format!("complete -c pqdoctor -n '__fish_use_subcommand' -a '{}'\n", commands.join(" "));
            o += "complete -c pqdoctor -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish powershell'\n";
            for (name, val, help) in &options {
                let h = help.replace('\'', "\\'");
                let extra = match (*name, val) {
                    ("format", _) => format!(" -x -a '{}'", Format::NAMES.join(" ")),
                    ("starttls", _) => format!(" -x -a '{} auto none'", Starttls::ALL.iter().map(|s| s.name()).collect::<Vec<_>>().join(" ")),
                    ("stack", _) => format!(" -x -a '{}'", crate::fix::Stack::NAMES.join(" ")),
                    (_, Some(v)) if v.contains("FILE") || v.contains("PATH") => " -r -F".to_string(),
                    (_, Some(_)) => " -x".to_string(),
                    _ => String::new(),
                };
                o += &format!("complete -c pqdoctor -l {name}{extra} -d '{h}'\n");
            }
            o
        }
        _ => {
            let mut o = String::from("# PowerShell completion for pqdoctor: add to $PROFILE\nRegister-ArgumentCompleter -Native -CommandName pqdoctor, pqdoctor.exe -ScriptBlock {\n    param($wordToComplete, $commandAst, $cursorPosition)\n    $words = @(\n");
            for c in &commands {
                o += &format!("        @('{c}', 'command'),\n");
            }
            for (name, _, help) in &options {
                o += &format!("        @('--{name}', '{}'),\n", help.replace('\'', "''"));
            }
            o += "        $null\n    ) | Where-Object { $_ }\n    $words | Where-Object { $_[0] -like \"$wordToComplete*\" } | ForEach-Object {\n        [System.Management.Automation.CompletionResult]::new($_[0], $_[0], 'ParameterValue', $_[1])\n    }\n}\n";
            o
        }
    }
}

fn roff(s: &str) -> String {
    s.replace('\\', "\\e").replace('-', "\\-").lines().map(|l| if l.starts_with(['.', '\'']) { format!("\\&{l}") } else { l.to_string() }).collect::<Vec<_>>().join("\n")
}

pub fn man_page(ext: &[Extension]) -> String {
    let mut o = format!(".TH PQDOCTOR 1 \"{}\" \"pqdoctor {}\" \"User Commands\"\n", &crate::cbom::rfc3339(crate::now_ms())[..10], env!("CARGO_PKG_VERSION"));
    o += ".SH NAME\npqdoctor \\- is this server post\\-quantum, and if not, why?\n";
    o += ".SH SYNOPSIS\n.B pqdoctor\n\\fIhost\\fR[:\\fIport\\fR] [\\fIoptions\\fR]\n.br\n.B pqdoctor scan\n\\fIfile\\fR [\\fIoptions\\fR]\n.br\n.B pqdoctor ssh\n|\n.B quic\n|\n.B dtls\n\\fIhost\\fR[:\\fIport\\fR]\n.br\n.B pqdoctor mail\n\\fIdomain\\fR [\\fB\\-\\-resolver\\fR \\fIip\\fR] [\\fB\\-\\-submission\\fR]\n.br\n.B pqdoctor grade\n\\fIdomain\\fR [\\fB\\-\\-no\\-mail\\fR]\n.br\n.B pqdoctor diff\n\\fIold.jsonl new.jsonl\\fR\n.br\n.B pqdoctor fix \\-\\-config\n\\fIpath\\fR [\\fB\\-\\-stack\\fR \\fIstack\\fR] [\\fB\\-\\-write\\fR]\n.br\n.B pqdoctor sidecar\n\\fIhost\\fR [\\fB\\-\\-kind\\fR \\fIkind\\fR]\n";
    for e in ext {
        o += e.synopsis;
    }
    o += ".br\n.B pqdoctor devices\n\\fICIDR\\fR|\\fIhost\\fR|\\fIfile\\fR... [\\fIoptions\\fR]\n.br\n.B pqdoctor completions\n\\fIshell\\fR\n.br\n.B pqdoctor man\n";
    o += ".SH DESCRIPTION\n";
    o += &roff("pqdoctor sends hand-made TLS ClientHellos to a server and reads only its first reply. It tells you whether the server negotiates hybrid ML-KEM key exchange (X25519MLKEM768) and, if it doesn't, why not, with the fix for your stack. No handshake is ever completed and no application data is sent.");
    for e in ext.iter().filter(|e| !e.man.is_empty()) {
        o += "\n.PP\n";
        o += &roff(e.man);
    }
    o += "\n.SH OPTIONS\n";
    for (name, val, help) in options(ext) {
        o += &format!(".TP\n.B \\-\\-{}{}\n{}\n", roff(name), val.map(|v| format!(" \\fI{v}\\fR")).unwrap_or_default(), roff(help));
    }
    o += ".SH DEVICES\n";
    o += &roff("pqdoctor devices sweeps the devices of a network that is yours (routers, cameras, printers, management controllers, MQTT brokers) and checks every TLS, SSH and DTLS service it finds with the checks above, with a hint at what each device is and the evidence for it. Only private and local ranges are accepted unless --allow-public is given; pqdoctor devices --help has the details. Its options:");
    o += "\n";
    for (name, val, help) in crate::devices::FLAGS {
        o += &format!(".TP\n.B \\-\\-{}{}\n{}\n", roff(name), val.map(|v| format!(" \\fI{v}\\fR")).unwrap_or_default(), roff(help));
    }
    o += ".SH FILES\n.TP\n.I ~/.config/pqdoctor/config\n";
    o += &roff("One `key = value` line per long option, read before the command line (which wins). %APPDATA%\\pqdoctor\\config on Windows; PQDOCTOR_CONFIG names another file.");
    o += "\n.SH EXIT STATUS\n";
    o += &roff("0 post-quantum, 1 not post-quantum, 2 unreachable or error (one host, ssh, quic, dtls, mail). grade: 0 for A+ to B, 1 for C to F, 2 for no grade. diff exits 1 when something regressed. 64 for bad arguments.");
    o += "\n.SH ENVIRONMENT\n.TP\n.B NO_COLOR\nNo colours in text output.\n.TP\n.B PQDOCTOR_CONFIG\nThe config file to read.\n";
    o += ".SH SEE ALSO\n.BR openssl (1),\n.BR ssh (1)\n.PP\nhttps://pqdoctor.com\n";
    o
}

/// The config file's arguments in front of the command line's (later wins), unless --no-config.
fn with_config(argv: Vec<String>) -> Result<Vec<String>, String> {
    if argv.iter().any(|a| a == "--no-config") {
        return Ok(argv);
    }
    match crate::config::load()? {
        Some((_, mut args)) => {
            args.extend(argv);
            Ok(args)
        }
        None => Ok(argv),
    }
}

/// The pqdoctor command line: `argv` without the program name, plus the commands the binary adds.
/// The commands the full pqdoctor build (npm, apt) adds to this core. In a binary that doesn't have
/// one of them, `pqdoctor <it>` says where it is and exits 64, instead of reading it as a hostname.
pub const FULL_BUILD_COMMANDS: &[&str] =
    &["dash", "proxy", "identity-bridge", "assure", "pki", "exposure", "converge", "rollout", "inventory", "tickets", "push", "agent"];

/// The message for `cmd` if it is a full-build command that `ext` doesn't provide.
pub fn full_build_only(cmd: &str, ext: &[Extension]) -> Option<String> {
    (FULL_BUILD_COMMANDS.contains(&cmd) && !ext.iter().any(|e| e.name == cmd))
        .then(|| format!("{cmd:?} is part of the full pqdoctor build (npm install -g pqdoctor). This is the open-source core."))
}

/// Exit status when the output went away (`pqdoctor … | head`): 128 + SIGPIPE, what a shell shows
/// for a command stopped by a closed pipe.
pub const EXIT_OUTPUT_CLOSED: i32 = 141;

/// `pqdoctor … | head` closes the pipe early, and Rust's `println!` then panics ("failed printing
/// to stdout: Broken pipe"). Stop quietly instead, with EXIT_OUTPUT_CLOSED. SIGPIPE itself stays
/// ignored: the probes write to sockets a server may close, and that must stay an error, not a
/// silent exit.
fn quiet_when_output_closes() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let p = info.payload();
            let msg = p.downcast_ref::<String>().map(String::as_str).or_else(|| p.downcast_ref::<&str>().copied()).unwrap_or("");
            if msg.starts_with("failed printing to stdout") || msg.starts_with("failed printing to stderr") {
                std::process::exit(EXIT_OUTPUT_CLOSED);
            }
            default(info);
        }));
    });
}

pub fn run(argv: Vec<String>, ext: &[Extension]) -> ExitCode {
    quiet_when_output_closes();
    // Extensions with their own parser get their arguments as they are.
    if let Some(first) = argv.first() {
        for e in ext {
            if let Run::Raw(f) = e.run {
                if e.name == first {
                    return f(&argv[1..]);
                }
            }
        }
    }
    // A command of the full build that this binary doesn't have: say so, rather than read it as a host.
    if let Some(first) = argv.first() {
        if let Some(msg) = full_build_only(first, ext) {
            eprintln!("{msg}");
            return ExitCode::from(64);
        }
    }
    // Its own options (networks, port lists, caps): pqdoctor devices --help.
    if argv.first().map(String::as_str) == Some("devices") {
        return crate::devices::main(&argv[1..]);
    }
    // Its own options and config file (proxy.toml), so it gets its own parser.
    #[cfg(feature = "handshake")]
    if argv.first().map(String::as_str) == Some("ech") {
        return ech_cmd(&argv[1..]);
    }
    let argv = match with_config(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pqdoctor: config file: {e}");
            return ExitCode::from(64);
        }
    };
    let a = match parse_args(&argv, ext) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pqdoctor: {e}\n\nRun `pqdoctor --help` for usage.");
            return ExitCode::from(64);
        }
    };
    let fail = |e: String| {
        eprintln!("pqdoctor: {e}");
        ExitCode::from(2)
    };
    match &a.cmd {
        Cmd::Help => {
            print!("{}", usage(ext));
            ExitCode::SUCCESS
        }
        Cmd::Version => {
            println!("pqdoctor {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Cmd::One { host, port } => run_one(&a, host, *port),
        Cmd::Ssh { host, port } => run_ssh(&a, host, *port),
        Cmd::Quic { host, port } => run_quic(&a, host, *port),
        Cmd::Dtls { host, port } => run_dtls(&a, host, *port),
        Cmd::Mail { domain } => run_mail(&a, domain),
        Cmd::Grade { domain } => run_grade(&a, domain),
        // --family 6 with no IPv6 route here: a configuration error, like a bad flag.
        Cmd::Scan { file } => match ipv6_preflight(&a, false) {
            Err(e) => {
                eprintln!("pqdoctor: {e}");
                ExitCode::from(64)
            }
            Ok(route) => match run_scan(&a, file, route) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(e),
            },
        },
        Cmd::Diff { old, new } => match run_diff(&a, old, new) {
            Ok(c) => ExitCode::from(c),
            Err(e) => fail(e),
        },
        Cmd::Local => run_local(&a),
        Cmd::Ext { name, args } => match ext.iter().find(|e| e.name == *name).map(|e| &e.run) {
            Some(Run::Parsed(f)) => f(&a, args),
            _ => unreachable!("only a parsed extension's name becomes Cmd::Ext"),
        },
        Cmd::Sidecar { host, port } => match run_sidecar(&a, host, *port, ext.iter().any(|e| e.name == "proxy")) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("pqdoctor: {e}");
                ExitCode::from(2)
            }
        },
        Cmd::Plan { files } => match run_plan(&a, files) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("pqdoctor: {e}");
                ExitCode::from(2)
            }
        },
        Cmd::Fix => match run_fix(&a) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        },
        Cmd::Completions { shell } => {
            print!("{}", completions(shell, ext));
            ExitCode::SUCCESS
        }
        Cmd::Man => {
            print!("{}", man_page(ext));
            ExitCode::SUCCESS
        }
    }
}

// ── fix --apply and sidecar ────────────────────────────────────────────────────

/// One re-check of `host:port` for the apply flow: every address, key exchange only.
fn recheck_probe(host: &str, port: u16, proxy: Option<Proxy>) -> crate::apply::Probe {
    let opts = Options { http_header: false, auth: false, groups: false, fingerprint: false, all_addresses: true, proxy, ..Default::default() };
    match crate::check_with(host, port, &opts) {
        Ok(r) => {
            let is_pq = |v: Verdict| matches!(v, Verdict::Pq | Verdict::PqWithWarning);
            let (addresses, pq_addresses) = if r.addresses.is_empty() {
                (1, is_pq(r.verdict) as usize)
            } else {
                let reach: Vec<_> = r.addresses.iter().filter(|x| !x.unreachable).collect();
                (reach.len().max(1), reach.iter().filter(|x| is_pq(x.verdict)).count())
            };
            crate::apply::Probe {
                pq: is_pq(r.verdict) && pq_addresses == addresses,
                reachable: r.verdict != Verdict::Unreachable,
                addresses,
                pq_addresses,
                summary: format!("{} — {}", r.headline, r.group.as_deref().unwrap_or("classical")),
            }
        }
        Err(e) => crate::apply::Probe { pq: false, reachable: false, addresses: 1, pq_addresses: 0, summary: e },
    }
}

/// `settings_first`: this run only puts convergence settings in (stage 1), so the re-check wants
/// the server answering, not yet post-quantum.
fn apply_fix(a: &Args, path: &str, new: &str, diff: &str, stack_cmds: &[String], settings_first: bool) -> Result<(), String> {
    use crate::apply::{self, Outcome};
    let target = a.fix_host.as_deref().unwrap();
    let (t, bad) = scan::parse_targets(target, a.port);
    let Some(t) = t.into_iter().next().filter(|_| bad == 0) else {
        return Err(format!("--host {target:?} isn't a hostname"));
    };
    let (test, reload): (Vec<String>, Vec<String>) = if a.test_cmd.is_empty() && a.reload_cmd.is_empty() {
        // The stack's own pair: the config test first, then the reload.
        (stack_cmds.iter().take(1).cloned().collect(), stack_cmds.iter().skip(1).cloned().collect())
    } else {
        (a.test_cmd.clone(), a.reload_cmd.clone())
    };
    let st = style();
    println!("\n{diff}");
    println!("{}", st.paint("1", "pqdoctor will:"));
    println!("  1. keep the original as {}", crate::fix::backup_path(path));
    println!("  2. write {path}");
    for c in &test {
        println!("  3. test it:   {}", apply::strip_comment(c));
    }
    for c in &reload {
        println!("  4. reload:    {}", apply::strip_comment(c));
    }
    if settings_first {
        println!("  5. re-check {}:{} from here: it must still answer TLS (the switch to post-quantum is the next run)", t.host, t.port);
        println!("  If any step fails, or it doesn't answer, it puts the original back, re-tests, reloads and checks the site answers.");
    } else {
        println!("  5. re-check {}:{} from here until it's post-quantum (up to 4 tries, 1.5 s apart)", t.host, t.port);
        println!("  If any step fails, or it still isn't post-quantum, it puts the original back, re-tests, reloads and checks the site answers.");
    }
    if !a.yes {
        print!("\nType yes to apply: ");
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer).map_err(|e| format!("can't read the answer: {e}"))?;
        if answer.trim() != "yes" {
            println!("Nothing was changed.");
            return Ok(());
        }
    }
    let mut runner = apply::ShellRunner;
    let (host, port, proxy) = (t.host.clone(), t.port, a.proxy.clone());
    let mut prober = move || {
        let mut p = recheck_probe(&host, port, proxy.clone());
        if settings_first {
            // Stage 1 succeeds when the server still answers.
            p.pq = p.reachable;
            p.pq_addresses = if p.reachable { p.addresses } else { 0 };
        }
        p
    };
    let mut show = |s: &apply::StepLog| println!("  {} {:<8} {}", if s.ok { st.paint("32", "✔") } else { st.paint("31", "✘") }, s.step, s.detail);
    println!();
    let rep = apply::apply(std::path::Path::new(path), new, &test, &reload, &mut runner, &mut prober, apply::RecheckPolicy::default(), &mut show);
    println!();
    match rep.outcome {
        Outcome::Applied if settings_first => println!(
            "{} the drain settings are in, and {}:{} answers. The original is in {}. Run the same command again for stage 2, the switch to post-quantum.",
            st.paint("1;32", "Stage 1 of 2 applied:"),
            t.host,
            t.port,
            rep.backup.clone().unwrap_or_default()
        ),
        Outcome::Applied => println!("{} {}:{} is post-quantum now. The original is in {}.", st.paint("1;32", "Applied."), t.host, t.port, rep.backup.clone().unwrap_or_default()),
        Outcome::Partial => println!("{} {}", st.paint("1;33", "Applied on this server."), rep.reason.clone().unwrap_or_default()),
        Outcome::TestFailed => println!("{} {} The original is back; nothing was reloaded.", st.paint("1;31", "Not applied:"), rep.reason.clone().unwrap_or_default()),
        Outcome::RolledBack => println!("{} {} The original is back, tested, reloaded and answering.", st.paint("1;33", "Rolled back:"), rep.reason.clone().unwrap_or_default()),
        Outcome::NotApplied => println!("Nothing was changed: {}.", rep.reason.clone().unwrap_or_default()),
        Outcome::RollbackFailed => {
            println!("{} {}", st.paint("1;31", "THE ROLLBACK FAILED — act now:"), rep.reason.clone().unwrap_or_default());
            for m in &rep.manual {
                println!("    {}", st.paint("1;31", m));
            }
            return Err("rollback failed".into());
        }
    }
    if a.format == Format::Json {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
    }
    Ok(())
}

/// `proxy`: this build has `pqdoctor proxy` (the full build). Without it the default when
/// cloudflared doesn't fit is Caddy, and `--kind pqdoctor` says where the proxy is.
fn run_sidecar(a: &Args, host: &str, port: u16, proxy: bool) -> Result<(), String> {
    use crate::remedy;
    let st = style();
    let ctx = remedy::Context {
        host: host.into(),
        port,
        cloudflare_zone: a.cloudflare_zone.then_some(true),
        starttls: false,
        server_header: crate::http_server_header(host, crate::DEFAULT_USER_AGENT),
        outbound_7844: a.local.then(remedy::outbound_7844),
    };
    let e = remedy::eligibility(&ctx);
    let fallback = if proxy { "pqdoctor" } else { "caddy" };
    let kind = a.kind.clone().unwrap_or_else(|| if e.cloudflared { "cloudflared".into() } else { fallback.into() });
    println!("{} for {host}:{port}", st.paint("1", "pqdoctor sidecar"));
    println!("\ncloudflared fits when all four hold:");
    for c in &e.checks {
        let mark = match c.ok {
            Some(true) => st.paint("32", "✔"),
            Some(false) => st.paint("31", "✘"),
            None => st.paint("90", "?"),
        };
        println!("  {mark} {}", c.detail);
    }
    if a.kind.is_none() {
        println!("\n→ {}", match (e.cloudflared, proxy) {
            (true, _) => "cloudflared",
            (false, true) => "pqdoctor proxy (cloudflared doesn't fit, or not every check could be made; --kind caddy for Caddy 2.10+)",
            (false, false) => "Caddy 2.10+ (cloudflared doesn't fit, or not every check could be made; pqdoctor proxy is in the full build)",
        });
    }
    let cert = a.cert.as_deref().zip(a.key.as_deref());
    let upstream = a.upstream.as_deref().unwrap_or("127.0.0.1:8443");
    let plan = match kind.as_str() {
        "cloudflared" => remedy::cloudflared_plan(host, &format!("https://localhost:{port}"), a.cloudflare_zone),
        "caddy" => remedy::caddy_plan(host, upstream, cert),
        _ => remedy::proxy_plan(host, port, upstream, cert),
    };
    if kind == "pqdoctor" && !proxy {
        println!("  · This plan needs the full pqdoctor build (npm or apt), which has pqdoctor proxy; this build has the core commands only.");
    }
    for n in &plan.notes {
        println!("  · {n}");
    }
    for (path, text) in &plan.files {
        match &a.write_files {
            Some(dir) => {
                let name = std::path::Path::new(path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "config".into());
                let out = std::path::Path::new(dir).join(name);
                std::fs::create_dir_all(dir).map_err(|e| format!("can't create {dir}: {e}"))?;
                if out.exists() {
                    return Err(format!("{} already exists; not overwriting it", out.display()));
                }
                std::fs::write(&out, text).map_err(|e| format!("can't write {}: {e}", out.display()))?;
                println!("\nWrote {} (install it as {path}).", out.display());
            }
            None => {
                println!("\n{}", st.paint("1", path));
                for line in text.lines() {
                    println!("  {}", st.paint("36", line));
                }
            }
        }
    }
    println!("\n{}", st.paint("1", "Steps"));
    for s in &plan.steps {
        println!("  {s}");
    }
    println!("\n{}", st.paint("1", "Undo"));
    for s in &plan.undo {
        println!("  {s}");
    }
    Ok(())
}

/// `pqdoctor ech HOST[:PORT]`: the ECH config in DNS and a handshake that tries it.
#[cfg(feature = "handshake")]
fn ech_cmd(argv: &[String]) -> ExitCode {
    let (mut target, mut resolver, mut json) = (None, None, false);
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--json" => json = true,
            "--resolver" => {
                i += 1;
                match argv.get(i).and_then(|s| crate::dns::parse_resolver(s)) {
                    Some(r) => resolver = Some(r),
                    None => {
                        eprintln!("pqdoctor ech: --resolver needs an IP address (optionally :port)");
                        return ExitCode::from(64);
                    }
                }
            }
            "-h" | "--help" => {
                println!("pqdoctor ech <host[:port]> [--resolver IP] [--json]\n\nReads the ECH config from the host's DNS HTTPS record, names its HPKE KEM (post-quantum or\nnot) and tries a handshake with it. Exit 0: ECH accepted; 1: published but not working or\nnot tried; 2: no ECH; 3: DNS couldn't be read.");
                return ExitCode::SUCCESS;
            }
            s if s.starts_with("--") => {
                eprintln!("pqdoctor ech: unknown option {s}");
                return ExitCode::from(64);
            }
            s => target = Some(s.to_string()),
        }
        i += 1;
    }
    let Some(t) = target else {
        eprintln!("pqdoctor ech: give a host (pqdoctor ech example.com)");
        return ExitCode::from(64);
    };
    let (host, port) = match t.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => match p.parse::<u16>() {
            Ok(p) => (h.to_string(), p),
            Err(_) => {
                eprintln!("pqdoctor ech: {p:?} isn't a port");
                return ExitCode::from(64);
            }
        },
        _ => (t.clone(), 443),
    };
    let r = crate::ech::check(&host, port, resolver, std::time::Duration::from_secs(8));
    if json {
        println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
    } else {
        print!("{}", crate::ech::text(&r));
    }
    match (&r.dns_error, r.configs.is_empty(), r.tried.as_ref().map(|t| t.status.as_str())) {
        (Some(_), _, _) => ExitCode::from(3),
        (None, true, _) => ExitCode::from(2),
        (None, false, Some("accepted")) => ExitCode::SUCCESS,
        _ => ExitCode::from(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Result<Args, String> {
        parse_args(&s.split_whitespace().map(String::from).collect::<Vec<_>>(), &[])
    }

    /// Every workflow alias parses to exactly what its command does, with the same options, in
    /// any position; explicit options beat an alias's defaults.
    #[test]
    fn workflow_aliases_are_the_commands_they_name() {
        let same = |alias: &str, command: &str| assert_eq!(args(alias), args(command), "{alias:?} vs {command:?}");
        for (name, _) in ALIASES {
            assert!(commands(&[]).contains(&name), "{name} in completions");
        }
        same("check example.com", "example.com");
        same("check example.com:8443 --json --no-auth", "example.com:8443 --json --no-auth");
        same("--json check example.com", "--json example.com");
        same("diagnose example.com", "example.com --audit --middlebox --groups --fingerprint");
        same("diagnose example.com --no-groups", "example.com --audit --middlebox --no-groups --fingerprint");
        same("verify example.com", "example.com --confirm");
        same("verify example.com --no-confirm", "example.com --no-confirm");
        for bad in ["check", "verify a.test b.test", "diagnose"] {
            assert!(args(bad).unwrap_err().contains("needs one host"), "{bad}");
        }
        // Only these three: no second name for inventory or plan. Old commands are untouched.
        assert!(ALIASES.len() == 3 && !commands(&[]).contains(&"discover") && !commands(&[]).contains(&"migrate"));
        assert!(matches!(args("scan hosts.txt").unwrap().cmd, Cmd::Scan { .. }));
        assert!(matches!(args("plan r.jsonl").unwrap().cmd, Cmd::Plan { .. }));
    }

    #[test]
    fn parses_one_host_forms() {
        assert_eq!(args("cloudflare.com").unwrap().cmd, Cmd::One { host: "cloudflare.com".into(), port: 443 });
        assert_eq!(args("Example.org:8443 --json").unwrap().cmd, Cmd::One { host: "example.org".into(), port: 8443 });
        assert_eq!(args("--port 9443 example.org").unwrap().cmd, Cmd::One { host: "example.org".into(), port: 9443 });
        assert_eq!(args("https://example.org/x").unwrap().cmd, Cmd::One { host: "example.org".into(), port: 443 });
        assert_eq!(args("example.org --json").unwrap().format, Format::Json);
        assert_eq!(args("example.org --format=sarif").unwrap().format, Format::Sarif);
        assert!(args("example.org --format yaml").is_err());
        assert_eq!(args("").unwrap().cmd, Cmd::Help);
        assert_eq!(args("--version").unwrap().cmd, Cmd::Version);
    }

    #[test]
    fn parses_scan_and_rejects_bad_input() {
        let a = args("scan hosts.txt -c 8 --rate=5 --out r.jsonl --resume --limit 100 --skip-ranges cdn.tsv --www-fallback").unwrap();
        assert_eq!(a.cmd, Cmd::Scan { file: "hosts.txt".into() });
        assert_eq!((a.skip_ranges.as_deref(), a.www_fallback), (Some("cdn.tsv"), true));
        assert_eq!((a.concurrency, a.rate, a.limit, a.resume), (8, 5.0, Some(100), true));
        assert!(args("scan").is_err());
        assert!(args("scan h.txt --concurrency 500").is_err(), "over the concurrency cap");
        assert!(args("scan h.txt --rate 100").is_err(), "over the rate cap");
        assert!(args("scan h.txt --rate 0").is_err());
        assert!(args("scan h.txt --resume").is_err(), "--resume needs --out");
        assert!(args("scan h.txt --out r.jsonl --retry-errors").is_err(), "--retry-errors needs --resume");
        assert!(args("scan h.txt --out r.jsonl --resume --retry-errors").unwrap().retry_errors);
        assert!(args("x;rm").is_err());
        assert!(args("a.dev b.dev").is_err());
        assert!(args("a.dev --frobnicate").is_err());
        assert!(args("a.dev --port 0").is_err());
    }

    #[test]
    fn contact_goes_into_the_user_agent() {
        let a = args("a.dev --contact hi@example.org").unwrap();
        let ua = check_options(&a).user_agent;
        assert!(ua.starts_with("pqdoctor/") && ua.ends_with("; contact: hi@example.org)"), "{ua}");
        assert!(!check_options(&args("a.dev --no-http").unwrap()).http_header);
        assert!(check_options(&args("a.dev").unwrap()).auth, "auth on for one host");
        assert!(!check_options(&args("a.dev --no-auth").unwrap()).auth);
        assert!(!check_options(&args("scan h.txt").unwrap()).auth, "off for scans");
        assert!(check_options(&args("scan h.txt --auth").unwrap()).auth);
        assert!(parse_args(&["a.dev".into(), "--contact".into(), "x\r\nX-Evil: 1".into()], &[]).is_err(), "no header injection");
    }

    #[test]
    fn new_checks_default_on_for_one_host_and_opt_in_for_scans() {
        let one = check_options(&args("a.dev").unwrap());
        assert!(one.groups && one.trust && !one.audit && !one.middlebox && !one.quic && !one.dtls && !one.slhdsa);
        assert!(!check_options(&args("a.dev --no-groups").unwrap()).groups);
        assert!(!check_options(&args("a.dev --no-trust").unwrap()).trust);
        assert!(!check_options(&args("a.dev --no-auth").unwrap()).trust, "trust needs the certificate probe");
        let scan = check_options(&args("scan h.txt").unwrap());
        assert!(!scan.groups && !scan.trust && !scan.all_addresses);
        let scan = check_options(&args("scan h.txt --groups --all-addresses --audit --middlebox").unwrap());
        assert!(scan.groups && scan.all_addresses && scan.audit && scan.middlebox);
        let p = check_options(&args("a.dev --proxy socks5h://127.0.0.1:9050").unwrap()).proxy.unwrap();
        assert!(p.remote_dns());
        assert!(args("a.dev --proxy ftp://x:1").is_err());
        // The library default stays as it was (Flarebox, pqdoctor-web).
        let lib = Options::default();
        assert!(!lib.groups && !lib.trust && !lib.audit && lib.proxy.is_none() && lib.starttls == StarttlsMode::Auto);
        // The CLI knows every STARTTLS port.
        assert_eq!(args("a.dev").unwrap().starttls.resolve(5432), Some(Starttls::Postgres));
        assert_eq!(args("a.dev --starttls ldap").unwrap().starttls, StarttlsMode::On(Starttls::Ldap));
    }

    #[test]
    fn parses_ssh_quic_dtls_diff_fix_completions() {
        assert_eq!(args("ssh github.com").unwrap().cmd, Cmd::Ssh { host: "github.com".into(), port: 22 });
        assert_eq!(args("ssh git.example.org:2222").unwrap().cmd, Cmd::Ssh { host: "git.example.org".into(), port: 2222 });
        assert_eq!(args("ssh ssh://git@example.org:7999/").unwrap().cmd, Cmd::Ssh { host: "example.org".into(), port: 7999 });
        assert_eq!(args("ssh example.org --port 2200").unwrap().cmd, Cmd::Ssh { host: "example.org".into(), port: 2200 });
        assert_eq!(args("ssh [::1]:2222").unwrap().cmd, Cmd::Ssh { host: "::1".into(), port: 2222 });
        assert!(args("ssh").is_err());
        assert!(args("ssh x;rm").is_err());
        assert_eq!(args("quic cloudflare.com").unwrap().cmd, Cmd::Quic { host: "cloudflare.com".into(), port: 443 });
        assert_eq!(args("dtls vpn.example.org:4433").unwrap().cmd, Cmd::Dtls { host: "vpn.example.org".into(), port: 4433 });
        assert_eq!(args("dtls localhost:4433").unwrap().cmd, Cmd::Dtls { host: "localhost".into(), port: 4433 });
        assert_eq!(args("diff a.jsonl b.jsonl").unwrap().cmd, Cmd::Diff { old: "a.jsonl".into(), new: "b.jsonl".into() });
        assert!(args("diff a.jsonl").is_err());
        assert_eq!(args("fix --config /etc/nginx/nginx.conf --write").unwrap().cmd, Cmd::Fix);
        assert!(args("fix").is_err());
        assert!(args("fix --config x --stack lighttpd").is_err());
        assert!(args("fix --config x --drain 20s --max-age 600").is_ok_and(|a| a.drain == Some(20) && a.max_age == Some(600)));
        assert!(args("fix --config x --drain 0").is_err());
        assert!(args("example.com --drain 20").is_err());
        assert_eq!(args("completions zsh").unwrap().cmd, Cmd::Completions { shell: "zsh".into() });
        assert!(args("completions tcsh").is_err());
        assert_eq!(args("man").unwrap().cmd, Cmd::Man);
    }

    #[test]
    fn completions_and_man_cover_every_option() {
        for sh in ["bash", "zsh", "fish", "powershell"] {
            let c = completions(sh, &[]);
            for (name, ..) in options(&[]) {
                assert!(c.contains(&format!("--{name}")) || (sh == "fish" && c.contains(&format!("-l {name}"))), "{sh} misses --{name}");
            }
        }
        let m = man_page(&[]);
        assert!(m.starts_with(".TH PQDOCTOR 1") && m.contains("\\-\\-proxy") && m.contains(".SH EXIT STATUS"));
        // pqdoctor devices has its own options: in the man page and in every shell's completions.
        assert!(m.contains(".SH DEVICES") && m.contains(".B pqdoctor devices"));
        for (name, ..) in crate::devices::FLAGS {
            assert!(m.contains(&format!("\\-\\-{}", name.replace('-', "\\-"))), "man misses devices --{name}");
            for sh in ["bash", "zsh", "fish", "powershell"] {
                let c = completions(sh, &[]);
                assert!(c.contains(&format!("--{name}")) || c.contains(&format!("-l {name}")), "{sh} misses devices --{name}");
            }
        }
        assert!(completions("bash", &[]).contains("COMP_WORDS[1]}\" == devices"));
        // Every option in the table is in the help text too.
        for (name, ..) in options(&[]) {
            assert!(usage(&[]).contains(&format!("--{name}")), "--{name} isn't in --help");
        }
    }

    #[test]
    fn parses_mail_and_grade() {
        assert_eq!(args("mail Example.com.").unwrap().cmd, Cmd::Mail { domain: "example.com".into() });
        assert_eq!(args("mail https://example.com/x").unwrap().cmd, Cmd::Mail { domain: "example.com".into() });
        let a = args("mail example.com --resolver 9.9.9.9 --submission --format sarif").unwrap();
        assert_eq!((a.resolver, a.submission, a.format), (Some("9.9.9.9:53".parse().unwrap()), true, Format::Sarif));
        assert_eq!(args("mail example.com --resolver=[::1]:5353").unwrap().resolver, Some("[::1]:5353".parse().unwrap()));
        assert!(args("mail example.com --resolver dns.google").is_err(), "an IP, not a name");
        assert!(args("mail").is_err());
        assert!(args("mail 192.0.2.1").is_err(), "a domain, not an address");
        assert!(args("mail example.com:25").is_err(), "no port: it's always 25");
        assert!(args("mail x;rm").is_err());
        let a = args("grade example.com --no-mail --json").unwrap();
        assert_eq!((a.cmd, a.no_mail, a.format), (Cmd::Grade { domain: "example.com".into() }, true, Format::Json));
        assert_eq!(args("grade example.com --resolver 1.1.1.1").unwrap().resolver, Some("1.1.1.1:53".parse().unwrap()));
        assert!(args("grade").is_err());
        assert!(args("grade example.com --format csv").is_err(), "text or json");
        assert!(args("grade example.com --submission").is_err(), "--submission is mail's");
        assert!(args("mail example.com --no-mail").is_err(), "--no-mail is grade's");
        assert!(args("example.com --resolver 1.1.1.1").is_err(), "--resolver is mail's and grade's");
        // Mail servers are checked light unless asked; grade's web side is the one-host check.
        let m = mail_options(&args("mail example.com").unwrap());
        assert!(!m.auth && !m.groups && !m.fingerprint && !m.all_addresses && m.reprobe == 1);
        assert!(mail_options(&args("mail example.com --auth --all-addresses").unwrap()).auth);
        let g = check_options(&args("grade example.com").unwrap());
        assert!(g.auth && g.groups && g.all_addresses, "the certificate probe runs, as for one host");
        assert!(commands(&[]).contains(&"mail") && commands(&[]).contains(&"grade"));
        assert!(man_page(&[]).contains(".B pqdoctor grade"));
    }

    #[test]
    fn grade_text_has_the_letter_and_coverage() {
        let ev = Evidence { domain: "example.com".into(), absent: vec!["www.example.com".into()], ..Default::default() };
        let g = crate::grade::grade(&ev);
        let t = render_grade(&g, &[], None, &Style { on: false });
        let big = |t: &str, l: &str| t.lines().any(|x| x.split_whitespace().take(2).eq([l, "post-quantum"]) && x.ends_with("grade for example.com"));
        assert!(big(&t, "–"), "{t}");
        assert!(t.contains("not checked: mail") && t.contains("pqdoctor mail example.com"), "{t}");
        let mut r = crate::build_report("example.com", 443, None, vec![], None, 0, 0);
        r.verdict = Verdict::Pq;
        let ev = Evidence { web: vec![serde_json::to_value(&r).unwrap()], ..ev };
        let t = render_grade(&crate::grade::grade(&ev), std::slice::from_ref(&r), None, &Style { on: false });
        assert!(big(&t, "A"), "{t}");
        assert!(t.contains("✔ web") && t.contains("· mail"), "{t}");
    }

    #[test]
    fn exit_codes() {
        assert_eq!(exit_for(Verdict::Pq), 0);
        assert_eq!(exit_for(Verdict::PqWithWarning), 0);
        assert_eq!(exit_for(Verdict::Broken), 1);
        assert_eq!(exit_for(Verdict::NoTls13), 1);
        assert_eq!(exit_for(Verdict::Unreachable), 2);
    }

    #[test]
    fn family_flag_and_the_preflight_gate() {
        use crate::Family;
        assert_eq!(args("a.dev").unwrap().family, Family::Both);
        assert_eq!(check_options(&args("a.dev --family 6").unwrap()).family, Family::V6);
        assert_eq!(check_options(&args("scan h.txt --family 4").unwrap()).family, Family::V4);
        assert_eq!(args("scan h.txt --family both").unwrap().family, Family::Both);
        assert!(args("a.dev --family 5").is_err());
        // IPv4 only, or through a proxy: no preflight at all.
        assert_eq!(ipv6_preflight(&args("a.dev --family 4").unwrap(), false), Ok(None));
        assert_eq!(ipv6_preflight(&args("a.dev --family 6 --proxy socks5://127.0.0.1:1").unwrap(), false), Ok(None));
        assert_eq!(ipv6_preflight(&args("a.dev --family 6").unwrap(), true), Ok(None), "a local IPv6 literal needs no route");
        assert!(local_v6_literal("localhost") && local_v6_literal("LOCALHOST.") && local_v6_literal("app.localhost") && local_v6_literal("[::1]"));
        assert!(!local_v6_literal("localhost.example") && !local_v6_literal("[2001:db8::1]") && !local_v6_literal("example.com"));
        assert!(local_v6_literal("[::1]") && local_v6_literal("fe80::1") && !local_v6_literal("2606:4700::1") && !local_v6_literal("127.0.0.1"));
        // Otherwise it follows this machine's route.
        let route = crate::has_ipv6_route();
        assert_eq!(ipv6_preflight(&args("a.dev").unwrap(), false), Ok(Some(route)));
        assert_eq!(ipv6_preflight(&args("a.dev --family 6").unwrap(), false).is_err(), !route);
    }

    #[test]
    fn scan_summary_prints_both_denominators_and_families() {
        let mut s = scan::Summary { total: 10, answered: 8, pq: 4, tls13: 5, ..Default::default() };
        let t = scan_summary_text(&s, 1);
        assert!(t.contains("10 targets, 1 skipped, 8 answered TLS, 4 post-quantum (50.0% of answered); 5 support TLS 1.3 (62.5% of answered), post-quantum 80.0% of those"), "{t}");
        assert!(!t.contains("pairs") && !t.contains("IPv6"), "no address lines without pairs: {t}");
        s.v4 = scan::FamilyCount { pairs: 6, pq: 3 };
        s.ipv6_route = Some(false);
        s.v6_not_checked = 2;
        let t = scan_summary_text(&s, 1);
        assert!(t.contains("IPv4 3 of 6 post-quantum (50.0%); IPv6 none; 0 names disagree"), "{t}");
        assert!(t.contains("IPv6: not checked (2 IPv6 pairs)"), "{t}");
        s.v6 = scan::FamilyCount { pairs: 4, pq: 1 };
        s.family_disagree = 1;
        s.ipv6_route = Some(true);
        s.v6_not_checked = 0;
        let t = scan_summary_text(&s, 0);
        assert!(t.contains("IPv6 1 of 4 post-quantum (25.0%); 1 names disagree") && !t.contains("not checked"), "{t}");
    }
}

