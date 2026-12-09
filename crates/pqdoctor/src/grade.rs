//! The post-quantum grade for a domain: one letter from the evidence — the web on port 443 for
//! the apex and www (each with its certificate result when there is one) and the mail check — with
//! the reasons and what wasn't checked.
//!
//! Pure (no I/O, no clock), so the CLI, Flarebox and the Worker (`grade` in pqdoctor-wasm) give the
//! same letter for the same evidence. The reports come in as their JSON, so the Worker can pass
//! what it already has. A part that wasn't checked is listed with the command that would check it,
//! never guessed.
//!
//! First rule that matches wins:
//!   no web endpoint reachable                         → no grade
//!   F   no web endpoint answers TLS 1.3 (noTls13 / broken)
//!   D   TLS 1.3, but no endpoint post-quantum
//!   C   some endpoints or addresses post-quantum, some not (mixed, or apex and www differ)
//!   B   post-quantum, but a warning (pqWithWarning), or mail checked and not post-quantum
//!   A   post-quantum everywhere, no warnings; mail post-quantum or not checked
//!   A+  A, mail checked and post-quantum, and the certificate side ready (serves ML-DSA, or a
//!       whole ML-DSA-44 chain would still fit TCP's first flight)

use crate::auth::MlDsa;
use crate::chainsize::{ChainSize, Fit};
use crate::mail::MailVerdict;
use crate::Verdict;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub domain: String,
    /// Report JSON for <domain>:443 and www.<domain>:443, whichever were checked.
    #[serde(default)]
    pub web: Vec<Value>,
    /// MailReport JSON, when mail was checked.
    #[serde(default)]
    pub mail: Option<Value>,
    /// Where it was checked from (e.g. "Cloudflare's EWR data centre"); none: this computer.
    #[serde(default)]
    pub vantage: Option<String>,
    #[serde(default)]
    pub checked_at: u64,
    /// Names that don't resolve (so there's nothing to check), e.g. www.<domain>.
    #[serde(default)]
    pub absent: Vec<String>,
    /// Anything else to say, added to the reasons (e.g. "a null MX: it takes no mail").
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GradeReport {
    pub domain: String,
    /// "A+", "A", "B", "C", "D", "F", or null (nothing reachable: no grade, not F).
    pub grade: Option<String>,
    pub summary: String,
    pub reasons: Vec<String>,
    pub coverage: Coverage,
    pub parts: Parts,
    pub checked_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vantage: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    /// Of "web", "www", "mail", "certificate".
    pub checked: Vec<String>,
    pub missing: Vec<Missing>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Missing {
    pub part: String,
    /// The command that would check it.
    pub how: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Parts {
    pub web: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail: Option<Value>,
}

// What the grade reads from each report (everything else is passed through untouched).

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebView {
    host: String,
    #[serde(default)]
    port: u16,
    verdict: Verdict,
    #[serde(default)]
    headline: String,
    #[serde(default)]
    addresses: Vec<AddrView>,
    #[serde(default)]
    auth: Option<AuthView>,
    /// The QUIC result merged into it (`--quic`), when HTTP/3 was checked.
    #[serde(default)]
    quic: Option<Value>,
}

#[derive(Deserialize)]
struct AddrView {
    ip: String,
    verdict: Verdict,
    #[serde(default)]
    unreachable: bool,
}

#[derive(Deserialize)]
struct AuthView {
    mldsa: MlDsa,
    #[serde(default)]
    size: Option<ChainSize>,
}

#[derive(Deserialize)]
struct MailView {
    verdict: MailVerdict,
    #[serde(default)]
    summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Web {
    Pq,
    PqWarning,
    /// Post-quantum on some addresses or connections, not others.
    Partial,
    NotPq,
    NoTls13,
    Unreachable,
}

fn is_pq(v: Verdict) -> bool {
    matches!(v, Verdict::Pq | Verdict::PqWithWarning)
}

fn web_state(w: &WebView) -> Web {
    match w.verdict {
        Verdict::Unreachable => Web::Unreachable,
        Verdict::NoTls13 | Verdict::Broken => Web::NoTls13,
        Verdict::NotPq => Web::NotPq,
        Verdict::Mixed => Web::Partial,
        Verdict::Pq | Verdict::PqWithWarning => {
            let reach: Vec<&AddrView> = w.addresses.iter().filter(|a| !a.unreachable).collect();
            if reach.iter().any(|a| !is_pq(a.verdict)) {
                Web::Partial
            } else if w.verdict == Verdict::PqWithWarning {
                Web::PqWarning
            } else {
                Web::Pq
            }
        }
    }
}

/// Serves ML-DSA, or a whole ML-DSA-44 chain would still fit TCP's first flight; and why.
fn cert_ready(a: &AuthView) -> (bool, String) {
    if a.mldsa == MlDsa::Serves {
        return (true, "serves an ML-DSA certificate".into());
    }
    match a.size.as_ref().and_then(|s| s.scenarios.iter().find(|x| x.name.contains("whole chain on ML-DSA-44"))) {
        Some(s) if s.fit != Fit::TcpExtraRtt => (true, format!("no ML-DSA certificate yet, but a whole ML-DSA-44 chain would still fit the first flight ({} bytes)", s.flight_bytes)),
        Some(s) => (false, format!("a whole ML-DSA-44 chain wouldn't fit TCP's first flight ({} bytes, over {}): an extra round trip until the chain is trimmed", s.flight_bytes, crate::chainsize::TCP_INITIAL_WINDOW)),
        None => (false, "ML-DSA readiness unknown (the chain couldn't be read)".into()),
    }
}

fn from_cloudflare(vantage: &Option<String>) -> bool {
    vantage.as_deref().is_some_and(|v| v.to_ascii_lowercase().contains("cloudflare"))
}

pub fn grade(ev: &Evidence) -> GradeReport {
    let domain = ev.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let www = format!("www.{domain}");
    let mut reasons = Vec::new();
    let mut coverage = Coverage::default();

    let mut web: Vec<(WebView, Web)> = Vec::new();
    for v in &ev.web {
        match serde_json::from_value::<WebView>(v.clone()) {
            Ok(w) => {
                let s = web_state(&w);
                web.push((w, s));
            }
            Err(e) => reasons.push(format!("A web result couldn't be read ({e}); it isn't counted.")),
        }
    }
    let name = |w: &WebView| format!("{}:{}", w.host, if w.port == 0 { 443 } else { w.port });
    for (w, s) in &web {
        let mut line = format!("{} — {}", name(w), w.headline);
        if *s == Web::Partial && w.verdict != Verdict::Mixed {
            let not: Vec<&str> = w.addresses.iter().filter(|a| !a.unreachable && !is_pq(a.verdict)).map(|a| a.ip.as_str()).collect();
            line += &format!(" (not post-quantum on {})", not.join(", "));
        }
        reasons.push(line);
    }
    let reachable: Vec<&(WebView, Web)> = web.iter().filter(|(_, s)| *s != Web::Unreachable).collect();

    // Coverage: web (the apex) and www.
    let cf = from_cloudflare(&ev.vantage);
    for (part, host) in [("web", domain.as_str()), ("www", www.as_str())] {
        if domain.starts_with("www.") && part == "www" {
            continue;
        }
        let got = web.iter().find(|(w, _)| w.host == host);
        match got {
            Some((_, s)) if *s != Web::Unreachable => coverage.checked.push(part.into()),
            Some(_) => coverage.missing.push(Missing { part: part.into(), how: format!("unreachable from here; from another network: pqdoctor {host}") }),
            None if ev.absent.iter().any(|a| a == host) => reasons.push(format!("{host} doesn't resolve, so there's nothing to check there.")),
            None => coverage.missing.push(Missing { part: part.into(), how: format!("pqdoctor {host}") }),
        }
    }

    // Mail.
    let mail = ev.mail.as_ref().and_then(|m| match serde_json::from_value::<MailView>(m.clone()) {
        Ok(v) => Some(v),
        Err(e) => {
            reasons.push(format!("The mail result couldn't be read ({e}); it isn't counted."));
            None
        }
    });
    let mail_how = if cf { format!("pqdoctor grade {domain} (Cloudflare's network can't reach port 25)") } else { format!("pqdoctor mail {domain}") };
    let (mail_pq, mail_not) = match &mail {
        Some(m) if m.verdict == MailVerdict::Unreachable => {
            coverage.missing.push(Missing { part: "mail".into(), how: format!("pqdoctor mail {domain}, from a server where outbound port 25 isn't blocked") });
            reasons.push(format!("Mail: {}", m.summary));
            (false, false)
        }
        Some(m) => {
            coverage.checked.push("mail".into());
            reasons.push(format!("Mail: {}", m.summary));
            (m.verdict == MailVerdict::Pq, m.verdict != MailVerdict::Pq)
        }
        None => {
            coverage.missing.push(Missing { part: "mail".into(), how: mail_how });
            (false, false)
        }
    };

    // The certificate side, from every reachable endpoint that was checked.
    let certs: Vec<(String, bool, String)> = reachable
        .iter()
        .filter_map(|(w, _)| {
            let (ok, why) = cert_ready(w.auth.as_ref()?);
            Some((name(w), ok, why))
        })
        .collect();
    if certs.is_empty() {
        coverage.missing.push(Missing { part: "certificate".into(), how: if cf { format!("pqdoctor grade {domain}") } else { format!("pqdoctor {domain} (the certificate check is on by default)") } });
    } else {
        coverage.checked.push("certificate".into());
        for (n, _, why) in &certs {
            reasons.push(format!("Certificate ({n}): {why}."));
        }
    }
    let cert_ok = !certs.is_empty() && certs.iter().all(|(_, ok, _)| *ok);
    // HTTP/3: browsers move to it once it's advertised, so a classical QUIC endpoint is most of
    // their traffic. Checked, a classical one already made the report pqWithWarning (merge_quic);
    // not checked, it's said, never silently left out of the grade (PQD-0703).
    let quic_checked = reachable.iter().any(|(w, _)| w.quic.as_ref().is_some_and(|q| q["causeCode"] != "quic-skipped"));
    if quic_checked {
        coverage.checked.push("quic".into());
    } else if !reachable.is_empty() {
        coverage.missing.push(Missing { part: "quic".into(), how: if cf { format!("pqdoctor grade {domain} --quic (QUIC is UDP, which this check can't send)") } else { format!("pqdoctor grade {domain} --quic") } });
    }
    reasons.extend(ev.notes.iter().cloned());

    let states: Vec<Web> = reachable.iter().map(|(_, s)| *s).collect();
    let any = |f: &dyn Fn(Web) -> bool| states.iter().any(|s| f(*s));
    let pq_like = |s: Web| matches!(s, Web::Pq | Web::PqWarning | Web::Partial);
    let (grade, summary): (Option<&str>, String) = if states.is_empty() {
        (None, format!("No grade: {domain} couldn't be reached on port 443 from here, so nothing could be checked (that's not an F)."))
    } else if states.iter().all(|s| *s == Web::NoTls13) {
        (Some("F"), "No TLS 1.3, so no post-quantum key exchange: hybrid ML-KEM only exists in TLS 1.3.".into())
    } else if !any(&pq_like) {
        (Some("D"), "TLS 1.3, but not post-quantum: no endpoint negotiates ML-KEM.".into())
    } else if any(&|s| !matches!(s, Web::Pq | Web::PqWarning)) {
        let pq: Vec<String> = reachable.iter().filter(|(_, s)| matches!(s, Web::Pq | Web::PqWarning)).map(|(w, _)| name(w)).collect();
        let not: Vec<String> = reachable.iter().filter(|(_, s)| !matches!(s, Web::Pq | Web::PqWarning)).map(|(w, _)| name(w)).collect();
        let detail = if pq.is_empty() { format!("{} answer post-quantum on some addresses or connections only", not.join(" and ")) } else { format!("{} post-quantum, {} not (or not everywhere)", pq.join(" and "), not.join(" and ")) };
        (Some("C"), format!("Partly post-quantum: {detail}. Clients reach any of them, so fix every one."))
    } else if any(&|s| s == Web::PqWarning) || mail_not {
        let mut why = Vec::new();
        if any(&|s| s == Web::PqWarning) {
            why.push("a warning on the web side (e.g. split post-quantum hellos dropped, or only a less common PQ group)");
        }
        if mail_not {
            why.push("mail isn't post-quantum");
        }
        (Some("B"), format!("Post-quantum on the web, but {}.", why.join(", and ")))
    } else if mail_pq && cert_ok {
        (Some("A+"), "Post-quantum on the web and for mail, with no warnings, and the certificate side is ready for ML-DSA.".into())
    } else {
        if !mail_pq {
            reasons.push(format!("A+ needs the mail check: `{}`.", if cf { format!("pqdoctor grade {domain}") } else { format!("pqdoctor mail {domain}") }));
        }
        if !cert_ok {
            reasons.push("A+ needs the certificate side ready: an ML-DSA certificate, or a chain small enough that ML-DSA-44 would still fit the first flight.".into());
        }
        (Some("A"), format!("Post-quantum on the web everywhere, with no warnings{}.", if mail_pq { ", and for mail" } else { "" }))
    };

    GradeReport {
        domain,
        grade: grade.map(str::to_string),
        summary,
        reasons,
        coverage,
        parts: Parts { web: ev.web.clone(), mail: ev.mail.clone() },
        checked_at: ev.checked_at,
        vantage: ev.vantage.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn web(host: &str, verdict: &str) -> Value {
        json!({ "host": host, "port": 443, "verdict": verdict, "headline": format!("{verdict} headline") })
    }
    fn with(mut v: Value, k: &str, x: Value) -> Value {
        v[k] = x;
        v
    }
    /// A certificate result: serves ML-DSA, or not with a whole ML-DSA-44 chain of `flight` bytes.
    fn auth(serves: bool, flight: usize) -> Value {
        let fit = serde_json::to_value(crate::chainsize::fit(flight)).unwrap();
        let sc = |name: &str| json!({ "name": name, "chainBytes": flight - 500, "flightBytes": flight, "fit": fit });
        json!({ "mldsa": if serves { "serves" } else { "no-cert" }, "size": { "certs": 3, "today": sc("today"), "scenarios": [sc("ML-DSA-44 leaf key, classical CA"), sc("whole chain on ML-DSA-44"), sc("whole chain on ML-DSA-65")], "advice": [] } })
    }
    fn mail(verdict: &str) -> Value {
        json!({ "domain": "example.com", "verdict": verdict, "summary": format!("mail {verdict}"), "mx": [] })
    }
    fn ev(web: Vec<Value>, mail: Option<Value>) -> Evidence {
        Evidence { domain: "example.com".into(), web, mail, checked_at: 9, ..Default::default() }
    }
    fn letter(e: &Evidence) -> Option<String> {
        grade(e).grade
    }
    fn quic_pq() -> Value {
        json!({ "host": "example.com", "port": 443, "verdict": "pq", "causeCode": "quic-pq" })
    }
    fn pq_web(cert: Value) -> Vec<Value> {
        vec![with(with(web("example.com", "pq"), "auth", cert.clone()), "quic", quic_pq()), with(web("www.example.com", "pq"), "auth", cert)]
    }

    #[test]
    fn every_rule_in_order() {
        // Nothing reachable: no grade, not F.
        let g = grade(&ev(vec![web("example.com", "unreachable"), web("www.example.com", "unreachable")], None));
        assert_eq!(g.grade, None);
        assert!(g.summary.contains("No grade") && g.summary.contains("not an F"), "{}", g.summary);
        // F: no TLS 1.3 anywhere (broken counts too).
        assert_eq!(letter(&ev(vec![web("example.com", "noTls13"), web("www.example.com", "broken")], None)).as_deref(), Some("F"));
        // An unreachable www doesn't rescue or sink it.
        assert_eq!(letter(&ev(vec![web("example.com", "noTls13"), web("www.example.com", "unreachable")], None)).as_deref(), Some("F"));
        // D: TLS 1.3, nothing post-quantum (one no-TLS-1.3 endpoint among them is still D).
        assert_eq!(letter(&ev(vec![web("example.com", "notPq"), web("www.example.com", "noTls13")], None)).as_deref(), Some("D"));
        // C: apex and www differ …
        let g = grade(&ev(vec![web("example.com", "pq"), web("www.example.com", "notPq")], None));
        assert_eq!(g.grade.as_deref(), Some("C"));
        assert!(g.summary.contains("example.com:443 post-quantum, www.example.com:443 not"), "{}", g.summary);
        // … or a pool mid-rollout (mixed) …
        assert_eq!(letter(&ev(vec![web("example.com", "mixed")], None)).as_deref(), Some("C"));
        // … or one address isn't (merge_addresses made it pqWithWarning; it's C, not B).
        let addrs = json!([{ "ip": "192.0.2.1", "verdict": "pq" }, { "ip": "2001:db8::1", "verdict": "notPq" }, { "ip": "2001:db8::2", "verdict": "unreachable", "unreachable": true }]);
        let g = grade(&ev(vec![with(web("example.com", "pqWithWarning"), "addresses", addrs)], None));
        assert_eq!(g.grade.as_deref(), Some("C"));
        assert!(g.reasons[0].contains("not post-quantum on 2001:db8::1") && !g.reasons[0].contains("2001:db8::2"), "{:?}", g.reasons);
        // An unreachable address alone is no disagreement.
        let addrs = json!([{ "ip": "192.0.2.1", "verdict": "pq" }, { "ip": "2001:db8::2", "verdict": "unreachable", "unreachable": true }]);
        assert_eq!(letter(&ev(vec![with(web("example.com", "pq"), "addresses", addrs), web("www.example.com", "pq")], None)).as_deref(), Some("A"));
        // B: a warning …
        assert_eq!(letter(&ev(vec![web("example.com", "pqWithWarning"), web("www.example.com", "pq")], None)).as_deref(), Some("B"));
        // … or mail checked and not post-quantum (mixed mail too).
        for m in ["notPq", "mixed"] {
            let g = grade(&ev(pq_web(auth(true, 9000)), Some(mail(m))));
            assert_eq!(g.grade.as_deref(), Some("B"), "{m}");
            assert!(g.summary.contains("mail isn't post-quantum"));
        }
        // A: post-quantum, mail not checked …
        let g = grade(&ev(pq_web(auth(true, 9000)), None));
        assert_eq!(g.grade.as_deref(), Some("A"));
        assert!(g.reasons.iter().any(|r| r == "A+ needs the mail check: `pqdoctor mail example.com`."), "{:?}", g.reasons);
        // … or mail unreachable (port 25 blocked): not checked, not held against it.
        assert_eq!(letter(&ev(pq_web(auth(true, 9000)), Some(mail("unreachable")))).as_deref(), Some("A"));
        // … or mail post-quantum but the certificate side isn't ready (too big for the first flight).
        let g = grade(&ev(pq_web(auth(false, 20_000)), Some(mail("pq"))));
        assert_eq!(g.grade.as_deref(), Some("A"));
        assert!(g.reasons.iter().any(|r| r.starts_with("A+ needs the certificate side")));
        // A+: mail post-quantum and ML-DSA served …
        assert_eq!(letter(&ev(pq_web(auth(true, 20_000)), Some(mail("pq")))).as_deref(), Some("A+"));
        // … or an ML-DSA-44 chain that would still fit (TCP's window; over QUIC's limit is fine).
        assert_eq!(letter(&ev(pq_web(auth(false, 9000)), Some(mail("pq")))).as_deref(), Some("A+"));
        // No certificate result at all: A, never A+.
        assert_eq!(letter(&ev(vec![web("example.com", "pq"), web("www.example.com", "pq")], Some(mail("pq")))).as_deref(), Some("A"));
    }

    #[test]
    fn coverage_lists_what_was_and_wasnt_checked() {
        let g = grade(&ev(pq_web(auth(true, 9000)), Some(mail("pq"))));
        assert_eq!(g.coverage.checked, vec!["web", "www", "mail", "certificate", "quic"]);
        assert!(g.coverage.missing.is_empty());
        // Only the apex, no certificate, no mail, no QUIC.
        let g = grade(&ev(vec![web("example.com", "pq")], None));
        let missing: Vec<(&str, &str)> = g.coverage.missing.iter().map(|m| (m.part.as_str(), m.how.as_str())).collect();
        assert_eq!(missing, vec![("www", "pqdoctor www.example.com"), ("mail", "pqdoctor mail example.com"), ("certificate", "pqdoctor example.com (the certificate check is on by default)"), ("quic", "pqdoctor grade example.com --quic")]);
        // PQD-0703: QUIC skipped (through a proxy) is missing too; checked and classical is B
        // (merge_quic made the report pqWithWarning).
        let skipped = with(web("example.com", "pq"), "quic", json!({ "causeCode": "quic-skipped" }));
        assert!(grade(&ev(vec![skipped], None)).coverage.missing.iter().any(|m| m.part == "quic"));
        let classical_h3 = with(web("example.com", "pqWithWarning"), "quic", json!({ "causeCode": "quic-no-mlkem", "verdict": "notPq" }));
        let g = grade(&ev(vec![classical_h3, web("www.example.com", "pq")], None));
        assert_eq!(g.grade.as_deref(), Some("B"));
        assert!(g.coverage.checked.contains(&"quic".to_string()));
        // www that doesn't resolve isn't missing: there's nothing there.
        let g = grade(&Evidence { absent: vec!["www.example.com".into()], ..ev(vec![web("example.com", "pq")], None) });
        assert!(!g.coverage.missing.iter().any(|m| m.part == "www"));
        assert!(g.reasons.iter().any(|r| r.contains("www.example.com doesn't resolve")));
        // Unreachable parts are missing, with how.
        let g = grade(&ev(vec![web("example.com", "pq"), web("www.example.com", "unreachable")], Some(mail("unreachable"))));
        assert!(g.coverage.missing.iter().any(|m| m.part == "www" && m.how.contains("another network")));
        assert!(g.coverage.missing.iter().any(|m| m.part == "mail" && m.how.contains("port 25 isn't blocked")));
        // Grading www.example.com itself has no www.www.
        let g = grade(&Evidence { domain: "www.example.com".into(), web: vec![web("www.example.com", "pq")], ..Default::default() });
        assert_eq!(g.coverage.checked, vec!["web"]);
        assert!(!g.coverage.missing.iter().any(|m| m.part == "www"));
    }

    #[test]
    fn from_cloudflare_is_at_most_a() {
        // The Worker can't do SMTP, so there's no mail: even a perfect web side is an A, and the
        // page points at the CLI for A+.
        let e = Evidence { vantage: Some("Cloudflare's EWR data centre".into()), ..ev(pq_web(auth(true, 9000)), None) };
        let g = grade(&e);
        assert_eq!(g.grade.as_deref(), Some("A"));
        assert!(g.reasons.iter().any(|r| r == "A+ needs the mail check: `pqdoctor grade example.com`."), "{:?}", g.reasons);
        let m = g.coverage.missing.iter().find(|m| m.part == "mail").unwrap();
        assert!(m.how.starts_with("pqdoctor grade example.com"), "{}", m.how);
        assert_eq!(g.vantage.as_deref(), Some("Cloudflare's EWR data centre"));
    }

    #[test]
    fn json_shape_and_passthrough() {
        let w = pq_web(auth(true, 9000));
        let g = grade(&ev(w.clone(), Some(mail("pq"))));
        let j = serde_json::to_value(&g).unwrap();
        let mut keys: Vec<&str> = j.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        keys.sort();
        assert_eq!(keys, vec!["checkedAt", "coverage", "domain", "grade", "parts", "reasons", "summary"], "no vantage when checked here");
        assert_eq!(j["grade"], "A+");
        assert_eq!(j["checkedAt"], 9);
        assert_eq!(j["parts"]["web"], json!(w), "the reports are passed through untouched");
        assert_eq!(j["parts"]["mail"]["verdict"], "pq");
        assert!(j["coverage"]["missing"].as_array().unwrap().is_empty());
        let none = serde_json::to_value(grade(&ev(vec![web("example.com", "unreachable")], None))).unwrap();
        assert!(none["grade"].is_null());
        assert!(none["parts"].get("mail").is_none());
        // Round trip, and the evidence itself reads from the Worker's camelCase JSON.
        assert_eq!(serde_json::from_value::<GradeReport>(j).unwrap(), g);
        let e: Evidence = serde_json::from_value(json!({ "domain": "Example.COM.", "web": [web("example.com", "notPq")], "mail": null })).unwrap();
        let g = grade(&e);
        assert_eq!((g.domain.as_str(), g.grade.as_deref()), ("example.com", Some("D")));
        // A result that can't be read is said, not silently dropped.
        let g = grade(&ev(vec![json!({ "host": "example.com" }), web("www.example.com", "pq")], None));
        assert!(g.reasons[0].contains("couldn't be read"));
        assert_eq!(g.grade.as_deref(), Some("A"));
    }

    /// The real report types feed the grade without a hand-written conversion.
    #[test]
    fn real_reports_feed_it() {
        let mut r = crate::build_report("example.com", 443, Some("192.0.2.1".into()), vec![], None, 0, 0);
        r.verdict = Verdict::Pq;
        r.headline = "Post-quantum: negotiates X25519MLKEM768".into();
        let m = crate::mail::MailReport { domain: "example.com".into(), resolver: "x".into(), implicit: false, mx: vec![], verdict: MailVerdict::Pq, summary: "ok".into(), submission: vec![], checked_at: 0 };
        let e = Evidence { domain: "example.com".into(), web: vec![serde_json::to_value(&r).unwrap()], mail: Some(serde_json::to_value(&m).unwrap()), ..Default::default() };
        let g = grade(&e);
        assert_eq!(g.grade.as_deref(), Some("A"), "{:?}", g.reasons);
        assert!(g.reasons[0].starts_with("example.com:443 — Post-quantum"));
    }
}
