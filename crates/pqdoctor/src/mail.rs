//! `pqdoctor mail <domain>`: the domain's mail servers (MX) and whether each is post-quantum on
//! port 25 (SMTP STARTTLS), folded into one answer for the domain.
//!
//! The lookup and the checks need sockets (`check_mail`, not in WebAssembly); the verdict rules
//! (`domain_verdict`) are pure, so the grade gives the same answer everywhere.

use crate::{Report, Verdict};
use serde::{Deserialize, Serialize};

/// At most this many MX hosts are checked (the rest are listed, not checked).
pub const MAX_MX: usize = 10;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MailVerdict {
    /// Every mail server that answered negotiates ML-KEM.
    Pq,
    /// Some do, some don't (or one is partly upgraded).
    Mixed,
    NotPq,
    /// None could be reached on port 25 from here.
    Unreachable,
}

impl MailVerdict {
    pub fn code(self) -> &'static str {
        match self {
            MailVerdict::Pq => "pq",
            MailVerdict::Mixed => "mixed",
            MailVerdict::NotPq => "notPq",
            MailVerdict::Unreachable => "unreachable",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MxResult {
    pub host: String,
    pub preference: u16,
    /// The port-25 check, when it ran and gave a report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<Report>,
    /// Why there's no report (e.g. "doesn't offer STARTTLS", "not checked: over the limit").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailReport {
    pub domain: String,
    /// The resolver asked, and where it came from.
    pub resolver: String,
    /// No MX records: the domain itself was checked (RFC 5321 §5.1).
    pub implicit: bool,
    pub mx: Vec<MxResult>,
    pub verdict: MailVerdict,
    pub summary: String,
    /// `--submission`: 465 (TLS) and 587 (STARTTLS) on the first MX.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub submission: Vec<Report>,
    pub checked_at: u64,
}

/// One MX's answer, as the domain verdict sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MxState {
    Pq,
    /// `mixed`: post-quantum on some connections.
    Partial,
    NotPq,
    Unreachable,
}

pub fn mx_state(v: Option<Verdict>) -> MxState {
    match v {
        Some(Verdict::Pq | Verdict::PqWithWarning) => MxState::Pq,
        Some(Verdict::Mixed) => MxState::Partial,
        Some(Verdict::NotPq | Verdict::NoTls13 | Verdict::Broken) => MxState::NotPq,
        Some(Verdict::Unreachable) | None => MxState::Unreachable,
    }
}

/// Every reachable MX post-quantum → pq; some → mixed (naming which); none → notPq; none
/// reachable → unreachable (with the port-25 hint). `hosts` pairs each MX name with its state.
pub fn domain_verdict(domain: &str, hosts: &[(String, MxState)]) -> (MailVerdict, String) {
    let of = |s: MxState| hosts.iter().filter(|(_, x)| *x == s).map(|(h, _)| h.as_str()).collect::<Vec<_>>();
    let (pq, partial, not, away) = (of(MxState::Pq), of(MxState::Partial), of(MxState::NotPq), of(MxState::Unreachable));
    let reached = pq.len() + partial.len() + not.len();
    let away_note = if away.is_empty() || reached == 0 { String::new() } else { format!(" Couldn't reach {} from here, so not counted.", away.join(", ")) };
    let n = |k: usize| if k == 1 { "1 mail server".to_string() } else { format!("{k} mail servers") };
    if reached == 0 {
        return (
            MailVerdict::Unreachable,
            format!("Couldn't reach {} for {domain} on port 25 from here. Home and office networks often block outbound port 25; run it from a server (e.g. a VPS): pqdoctor mail {domain}", if hosts.len() == 1 { "the mail server".to_string() } else { format!("any of the {} mail servers", hosts.len()) }),
        );
    }
    if partial.is_empty() && not.is_empty() {
        return (MailVerdict::Pq, format!("Post-quantum: {} for {domain}, every one that answered negotiates ML-KEM.{away_note}", n(pq.len())));
    }
    if pq.is_empty() && partial.is_empty() {
        return (MailVerdict::NotPq, format!("Not post-quantum: none of the {} for {domain} negotiates ML-KEM.{away_note}", n(not.len())));
    }
    let mut parts = Vec::new();
    if !pq.is_empty() {
        parts.push(format!("post-quantum: {}", pq.join(", ")));
    }
    if !partial.is_empty() {
        parts.push(format!("on some connections only: {}", partial.join(", ")));
    }
    if !not.is_empty() {
        parts.push(format!("not: {}", not.join(", ")));
    }
    (MailVerdict::Mixed, format!("Mixed: some of {domain}'s mail servers are post-quantum, some aren't ({}).{away_note}", parts.join("; ")))
}

/// Recomputes `verdict` and `summary` from the MX results.
pub fn finish(r: &mut MailReport) {
    let hosts: Vec<(String, MxState)> = r.mx.iter().filter(|m| !m.error.as_deref().is_some_and(|e| e.starts_with(NOT_CHECKED))).map(|m| (m.host.clone(), state_of(m))).collect();
    let (v, mut s) = domain_verdict(&r.domain, &hosts);
    // PQD-1379: no STARTTLS in the EHLO reply counts as not post-quantum, but a middlebox that
    // strips it (a downgrade) looks the same from here; say so rather than blame the server alone.
    let stripped: Vec<&str> = r.mx.iter().filter(|m| m.report.is_none() && m.error.as_deref().is_some_and(|e| e.contains(NO_STARTTLS))).map(|m| m.host.as_str()).collect();
    if !stripped.is_empty() {
        s += &format!(
            " {} didn't offer STARTTLS here: either the server doesn't have it or something on the network path between here and it removed it (a STARTTLS-stripping firewall or middlebox). Check from another network before concluding the server lacks it.",
            stripped.join(", ")
        );
    }
    r.verdict = v;
    r.summary = s;
}

/// The start of the error `starttls_upgrade_for` returns when EHLO lists no STARTTLS.
const NO_STARTTLS: &str = "doesn't offer STARTTLS";

const NOT_CHECKED: &str = "not checked";

/// No report but an answer: a server without STARTTLS answered, and has no TLS at all. Other
/// errors (a 554 greeting to a residential address, a timeout) say nothing about it.
fn state_of(m: &MxResult) -> MxState {
    match (&m.report, &m.error) {
        (Some(r), _) => mx_state(Some(r.verdict)),
        (None, Some(e)) if e.contains(NO_STARTTLS) => MxState::NotPq,
        _ => MxState::Unreachable,
    }
}

/// The error on an MX that wasn't checked because port 25 looks blocked from here.
pub const BLOCKED: &str = "not tried: port 25 looks blocked from here";

/// A network that blocks outbound port 25 makes every MX wait out its connect timeout (and the
/// retry), ~16 s each. So: after the first MX can't be connected to at all, the next one gets one
/// short connect; if that fails too, port 25 is taken to be blocked and the rest aren't tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port25 {
    /// Nothing known yet (or the last MX couldn't be connected to, but port 25 has worked).
    Unknown,
    /// The first MX checked couldn't be connected to.
    FirstFailed,
    /// Some MX accepted a connection: port 25 isn't blocked, check every one.
    Open,
    /// Two in a row couldn't be connected to.
    Blocked,
}

/// What to do with the next MX.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The full port-25 check.
    Check,
    /// One short connect first; the full check only if it connects.
    Probe,
    /// Not tried (`BLOCKED`).
    Skip,
}

impl Port25 {
    pub fn next(self) -> Step {
        match self {
            Port25::Unknown | Port25::Open => Step::Check,
            Port25::FirstFailed => Step::Probe,
            Port25::Blocked => Step::Skip,
        }
    }

    /// After a full check: `failed` is "couldn't connect at all" (timeout or refusal).
    pub fn after_check(self, failed: bool) -> Port25 {
        match (self, failed) {
            (_, false) => Port25::Open,
            (Port25::Unknown, true) => Port25::FirstFailed,
            (s, true) => s,
        }
    }

    /// After the short connect: it connected, or it didn't.
    pub fn after_probe(self, connected: bool) -> Port25 {
        if connected {
            Port25::Open
        } else {
            Port25::Blocked
        }
    }

    /// After the short connect, where `None` is "the name didn't resolve": a dangling MX says
    /// nothing about port 25, so the state stays as it was.
    pub fn after_quick(self, connected: Option<bool>) -> Port25 {
        match connected {
            Some(c) => self.after_probe(c),
            None => self,
        }
    }
}

/// A check that never got a TCP connection (timeout or refusal on every address).
pub fn connect_failed(r: &Result<Report, String>) -> bool {
    matches!(r, Ok(rep) if rep.cause_code == crate::Cause::ConnectFailed)
}

/// One TCP connect to `host`:25 (its first address, through the proxy if there is one), 2 s at most.
/// `None` when the name doesn't resolve: that says nothing about port 25.
#[cfg(not(target_arch = "wasm32"))]
fn quick_connect(host: &str, opts: &crate::Options) -> Option<bool> {
    let addrs = crate::resolve_all(host, 25).ok().filter(|a| !a.is_empty())?;
    let ep = crate::Endpoint::new(host, addrs[0], opts.proxy.clone());
    Some(crate::net::connect(&ep, std::time::Duration::from_secs(2)).is_ok())
}

/// Looks up `domain`'s MX at `resolver` (None: the system's) and checks each (at most
/// `MAX_MX`) on port 25, one at a time, with `opts` (STARTTLS is forced to SMTP).
#[cfg(not(target_arch = "wasm32"))]
pub fn check_mail(domain: &str, resolver: Option<std::net::SocketAddr>, submission: bool, opts: &crate::Options) -> Result<MailReport, String> {
    let domain = crate::host_input(domain).map(|n| n.ascii).unwrap_or_else(|_| domain.to_string());
    if !crate::valid_host(&domain) || domain.parse::<std::net::IpAddr>().is_ok() || domain.contains(':') {
        return Err(format!("{domain:?} isn't a domain name"));
    }
    let (server, source) = crate::dns::resolver_for(resolver);
    let found = crate::dns::lookup_mx(&domain, server, &source)?;
    let smtp = crate::Options { starttls: crate::StarttlsMode::On(crate::Starttls::Smtp), ..opts.clone() };
    let mut mx = Vec::new();
    let mut port25 = Port25::Unknown;
    for (i, m) in found.mx.iter().enumerate() {
        if i >= MAX_MX {
            mx.push(MxResult { host: m.host.clone(), preference: m.preference, report: None, error: Some(format!("{NOT_CHECKED}: only the first {MAX_MX} are")) });
            continue;
        }
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_millis(120));
        }
        match port25.next() {
            Step::Skip => {
                mx.push(MxResult { host: m.host.clone(), preference: m.preference, report: None, error: Some(BLOCKED.into()) });
                continue;
            }
            Step::Probe => {
                let q = quick_connect(&m.host, &smtp);
                port25 = port25.after_quick(q);
                if q.is_none() {
                    mx.push(MxResult { host: m.host.clone(), preference: m.preference, report: None, error: Some(format!("{} doesn't resolve", m.host)) });
                    continue;
                }
                if port25 == Port25::Blocked {
                    mx.push(MxResult { host: m.host.clone(), preference: m.preference, report: None, error: Some(BLOCKED.into()) });
                    continue;
                }
            }
            Step::Check => {}
        }
        let r = crate::check_with(&m.host, 25, &smtp);
        port25 = port25.after_check(connect_failed(&r));
        match r {
            Ok(r) => mx.push(MxResult { host: m.host.clone(), preference: m.preference, report: Some(r), error: None }),
            Err(e) => mx.push(MxResult { host: m.host.clone(), preference: m.preference, report: None, error: Some(e) }),
        }
    }
    let mut sub = Vec::new();
    if submission {
        if let Some(first) = found.mx.first() {
            for port in [465, 587] {
                // 465 is TLS from the first byte; 587 upgrades with STARTTLS.
                let o = crate::Options { starttls: if port == 587 { crate::StarttlsMode::On(crate::Starttls::Smtp) } else { crate::StarttlsMode::Off }, ..opts.clone() };
                if let Ok(r) = crate::check_with(&first.host, port, &o) {
                    sub.push(r);
                }
            }
        }
    }
    let mut r = MailReport { domain, resolver: found.resolver, implicit: found.implicit, mx, verdict: MailVerdict::Unreachable, summary: String::new(), submission: sub, checked_at: crate::now_ms() };
    finish(&mut r);
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(name: &str, s: MxState) -> (String, MxState) {
        (name.into(), s)
    }

    #[test]
    fn domain_verdict_rules() {
        use MxState::*;
        let (v, s) = domain_verdict("example.com", &[h("mx1", Pq), h("mx2", Pq)]);
        assert_eq!(v, MailVerdict::Pq);
        assert!(s.contains("2 mail servers"), "{s}");
        let (v, s) = domain_verdict("example.com", &[h("mx1", Pq), h("mx2", NotPq)]);
        assert_eq!(v, MailVerdict::Mixed);
        assert!(s.contains("post-quantum: mx1") && s.contains("not: mx2"), "names which: {s}");
        assert_eq!(domain_verdict("example.com", &[h("mx1", Partial)]).0, MailVerdict::Mixed, "a pool mid-rollout is mixed");
        assert_eq!(domain_verdict("example.com", &[h("mx1", NotPq), h("mx2", NotPq)]).0, MailVerdict::NotPq);
        let (v, s) = domain_verdict("example.com", &[h("mx1", Unreachable), h("mx2", Unreachable)]);
        assert_eq!(v, MailVerdict::Unreachable);
        assert!(s.contains("port 25") && s.contains("from a server"), "the blocked-port hint: {s}");
        // Unreachable ones don't count against the rest, but are named.
        let (v, s) = domain_verdict("example.com", &[h("mx1", Pq), h("mx2", Unreachable)]);
        assert_eq!(v, MailVerdict::Pq);
        assert!(s.contains("Couldn't reach mx2"), "{s}");
        assert_eq!(mx_state(Some(Verdict::PqWithWarning)), Pq);
        assert_eq!(mx_state(Some(Verdict::Broken)), NotPq);
        assert_eq!(mx_state(None), Unreachable);
    }

    #[test]
    fn finish_counts_starttls_refusals_and_skips_unchecked() {
        let rep = |v: Verdict| {
            let mut r = crate::build_report("mx.test", 25, None, vec![], None, 0, 0);
            r.verdict = v;
            r
        };
        let mut r = MailReport {
            domain: "example.test".into(),
            resolver: "x".into(),
            implicit: false,
            mx: vec![
                MxResult { host: "mx1".into(), preference: 10, report: Some(rep(Verdict::Pq)), error: None },
                MxResult { host: "mx2".into(), preference: 20, report: None, error: Some("mx2:25 — SMTP STARTTLS: the server doesn't offer STARTTLS on this port".into()) },
                MxResult { host: "mx3".into(), preference: 30, report: None, error: Some("not checked: only the first 10 are".into()) },
            ],
            verdict: MailVerdict::Unreachable,
            summary: String::new(),
            submission: vec![],
            checked_at: 0,
        };
        finish(&mut r);
        assert_eq!(r.verdict, MailVerdict::Mixed, "{}", r.summary);
        assert!(r.summary.contains("not: mx2") && !r.summary.contains("mx3"), "{}", r.summary);
        // PQD-1379: the MX without STARTTLS still counts as not post-quantum, but the summary says
        // a stripping middlebox looks the same.
        assert!(r.summary.contains("mx2 didn't offer STARTTLS") && r.summary.contains("network path"), "{}", r.summary);
        let j = serde_json::to_value(&r).unwrap();
        assert_eq!(j["verdict"], "mixed");
        assert!(j.get("submission").is_none());
        assert_eq!(j["mx"][0]["report"]["verdict"], "pq");
        assert!(j["mx"][0].get("error").is_none());
        // With the error lib.rs gives now (the stripping hint in it), the state is the same.
        r.mx[1].error = Some("mx2:25 — SMTP STARTTLS: the server doesn't offer STARTTLS on this port (or something on the network path removed it)".into());
        finish(&mut r);
        assert_eq!(r.verdict, MailVerdict::Mixed, "{}", r.summary);
        // Without such an MX, no note.
        r.mx.remove(1);
        finish(&mut r);
        assert_eq!(r.verdict, MailVerdict::Pq);
        assert!(!r.summary.contains("STARTTLS"), "{}", r.summary);
    }

    #[test]
    fn port25_blocked_after_two_failed_connects() {
        use Port25::*;
        // Blocked: the first fails, the short connect to the second fails, the rest are skipped.
        let s = Unknown;
        assert_eq!(s.next(), Step::Check);
        let s = s.after_check(true);
        assert_eq!((s, s.next()), (FirstFailed, Step::Probe));
        let s = s.after_probe(false);
        assert_eq!((s, s.next()), (Blocked, Step::Skip));
        // The second one connects: it gets the full check, and so does every one after.
        let s = FirstFailed.after_probe(true);
        assert_eq!((s, s.next()), (Open, Step::Check));
        assert_eq!(s.after_check(true).next(), Step::Check, "port 25 works here; one bad MX doesn't stop the rest");
        // A dangling MX (doesn't resolve) is no information: the next MX is still probed.
        assert_eq!(FirstFailed.after_quick(None), FirstFailed);
        assert_eq!(FirstFailed.after_quick(Some(false)), Blocked);
        assert_eq!(quick_connect("no-such-mx.invalid", &crate::Options::default()), None);
        // The first answers: everything is checked, even if a later one can't be reached.
        assert_eq!(Unknown.after_check(false), Open);
        assert_eq!(Open.after_check(true), Open);
        // Only "never connected" counts, not a STARTTLS refusal or a non-PQ answer.
        let mut rep = crate::build_report("mx.test", 25, None, vec![], None, 0, 0);
        rep.cause_code = crate::Cause::ConnectFailed;
        assert!(connect_failed(&Ok(rep.clone())));
        rep.cause_code = crate::Cause::NoMlkem;
        assert!(!connect_failed(&Ok(rep)));
        assert!(!connect_failed(&Err("mx:25 — SMTP STARTTLS: the server doesn't offer STARTTLS on this port".into())));
    }

    /// The whole path on loopback: a fake resolver with no MX (so the domain itself, implicit) and
    /// nothing on port 25 — what a network blocking port 25 looks like.
    #[test]
    fn check_mail_unreachable_says_port_25() {
        let server = crate::dns::tests::fake_resolver(false, |_| (0, vec![]));
        let opts = crate::Options { http_header: false, auth: false, all_addresses: false, ..crate::Options::default() };
        // "localhost" has no MX → implicit; port 25 on loopback is (almost always) closed.
        if std::net::TcpStream::connect("127.0.0.1:25").is_ok() {
            return;
        }
        let r = check_mail("localhost", Some(server), false, &opts).unwrap();
        assert!(r.implicit);
        assert_eq!(r.mx[0].host, "localhost");
        assert_eq!(r.verdict, MailVerdict::Unreachable, "{}", r.summary);
        assert!(r.summary.contains("port 25"));
        assert!(check_mail("1.2.3.4", Some(server), false, &opts).is_err());
    }
}
