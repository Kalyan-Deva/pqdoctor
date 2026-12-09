//! The post-quantum group survey: one hello per group, offering only that group (in
//! supported_groups and key_share), so a ServerHello that picks it means the server accepts it.
//!
//! Groups (IANA TLS Supported Groups, fetched 2026-10-15): X25519MLKEM768 0x11EC,
//! SecP256r1MLKEM768 0x11EB, SecP384r1MLKEM1024 0x11ED (RFC 10024), MLKEM512/768/1024
//! 0x0200–0x0202 (draft-ietf-tls-mlkem). The shares are valid encodings (zero-coefficient ML-KEM
//! keys + seed, generator points), never used for a real key exchange.

use crate::{group_name, hello_for, probe_at, summarize, Cause, Endpoint, Reply, Report, Send, Starttls, Verdict};
use crate::{MLKEM1024, MLKEM512, MLKEM768, SECP256R1_MLKEM768, SECP384R1_MLKEM1024, X25519_MLKEM768};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// Surveyed, in order. X25519MLKEM768 comes from the main probes' "PQ only" hello when given.
pub const SURVEY: [u16; 6] = [X25519_MLKEM768, SECP256R1_MLKEM768, SECP384R1_MLKEM1024, MLKEM512, MLKEM768, MLKEM1024];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GroupResult {
    pub group: String,
    pub codepoint: u16,
    /// The server picked this group when it was the only one offered.
    pub accepted: bool,
    /// No TLS answer at all (timeout/reset): unknown, not "refused".
    pub silent: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GroupSurvey {
    pub results: Vec<GroupResult>,
    /// Every post-quantum group the server accepts.
    pub accepted: Vec<String>,
    /// Accepts ML-KEM-1024 (pure, or SecP384r1MLKEM1024), what CNSA 2.0 specifies.
    pub cnsa: bool,
    pub cnsa_note: String,
}

/// Classifies one survey reply.
pub fn result_of(g: u16, r: &Reply) -> GroupResult {
    let accepted = matches!(r, Reply::Hello { hrr: false, group: Some(x), .. } if *x == g);
    GroupResult { group: group_name(g), codepoint: g, accepted, silent: r.silent(), summary: summarize(r) }
}

pub fn summarize_survey(results: Vec<GroupResult>) -> GroupSurvey {
    let accepted: Vec<String> = results.iter().filter(|r| r.accepted).map(|r| r.group.clone()).collect();
    let cnsa = results.iter().any(|r| r.accepted && matches!(r.codepoint, MLKEM1024 | SECP384R1_MLKEM1024));
    let cnsa_note = if results.iter().any(|r| r.accepted && r.codepoint == MLKEM1024) {
        "CNSA 2.0: accepts ML-KEM-1024, the key establishment algorithm CNSA 2.0 specifies.".into()
    } else if cnsa {
        "CNSA 2.0: accepts ML-KEM-1024 in the SecP384r1MLKEM1024 hybrid; CNSA 2.0 specifies ML-KEM-1024 (check whether your programme accepts the hybrid).".into()
    } else {
        "CNSA 2.0 (US national security systems) specifies ML-KEM-1024, which this server doesn't accept. Other users don't need it.".into()
    };
    GroupSurvey { results, accepted, cnsa, cnsa_note }
}

/// Offers each group alone, one connection at a time. `pq_only` is the main "PQ only" probe's
/// reply (it already answers for X25519MLKEM768).
pub fn survey(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>, pq_only: Option<&Reply>) -> GroupSurvey {
    let mut results = Vec::new();
    for (i, g) in SURVEY.into_iter().enumerate() {
        if g == X25519_MLKEM768 {
            if let Some(r) = pq_only {
                // The main probe also offered X25519 and P-256, so only a pick of 0x11EC counts.
                results.push(result_of(g, r));
                continue;
            }
        }
        if i > 0 {
            std::thread::sleep(Duration::from_millis(120));
        }
        let t = Instant::now();
        let h = hello_for(sni, &[g], &[g]);
        let mut r = probe_at(ep, starttls, &h, Send::Whole);
        if r.silent() && !matches!(r, Reply::ConnectFailed { .. }) {
            std::thread::sleep(Duration::from_millis(700));
            let again = probe_at(ep, starttls, &h, Send::Whole);
            if !again.silent() {
                r = again;
            }
        }
        let _ = t;
        results.push(result_of(g, &r));
    }
    summarize_survey(results)
}

/// Folds the survey into the verdict: a server that only does a non-X25519 post-quantum group is
/// post-quantum for clients that offer that group, so it isn't "not post-quantum".
pub fn apply(report: &mut Report, s: &GroupSurvey) {
    let other: Vec<&GroupResult> = s.results.iter().filter(|r| r.accepted && r.codepoint != X25519_MLKEM768).collect();
    if other.is_empty() || matches!(report.verdict, Verdict::Pq | Verdict::PqWithWarning | Verdict::Unreachable) {
        return;
    }
    if !matches!(report.cause_code, Cause::NoMlkem | Cause::PinnedNist | Cause::KyberDraftOnly) {
        // Broken / TLS 1.2-only stay as they are; the survey result is in `groups`.
        return;
    }
    let names: Vec<&str> = other.iter().map(|r| r.group.as_str()).collect();
    report.verdict = Verdict::PqWithWarning;
    report.cause_code = Cause::PqOtherGroup;
    report.group = Some(names[0].to_string());
    report.headline = format!("Post-quantum only with {}", names.join(", "));
    report.cause = format!(
        "Offered only {}, the server negotiates it, but it doesn't take X25519MLKEM768 — the group browsers, Go, OpenSSL and rustls send. Most clients therefore get a classical key exchange.",
        names.join(" or ")
    );
    report.warnings.push("Add X25519MLKEM768 to the server's group list (first) so that today's clients negotiate post-quantum too.".into());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(g: u16) -> Reply {
        Reply::Hello { hrr: false, version: crate::TLS13, cipher: 0x1301, group: Some(g), extensions: vec![] }
    }

    #[test]
    fn shares_have_rfc_sizes_and_order() {
        // RFC 10024 §3: 1216 / 1249 / 1665 bytes; draft-ietf-tls-mlkem: 800 / 1184 / 1568.
        for (g, n) in [(X25519_MLKEM768, 1216), (SECP256R1_MLKEM768, 1249), (SECP384R1_MLKEM1024, 1665), (MLKEM512, 800), (MLKEM768, 1184), (MLKEM1024, 1568)] {
            assert_eq!(crate::key_share(g).len(), n, "{}", group_name(g));
        }
        // ECDH first in the NIST-curve hybrids: an uncompressed point (0x04) at the start.
        assert_eq!(crate::key_share(SECP256R1_MLKEM768)[0], 4);
        assert_eq!(crate::key_share(SECP384R1_MLKEM1024)[0], 4);
        assert!(crate::key_share(SECP384R1_MLKEM1024)[97..97 + 1536].iter().all(|b| *b == 0), "zero coefficients after the P-384 point");
        assert!(crate::is_pq(MLKEM1024) && crate::is_pq(SECP384R1_MLKEM1024));
    }

    #[test]
    fn classifies_and_notes_cnsa() {
        let s = summarize_survey(vec![result_of(X25519_MLKEM768, &sh(X25519_MLKEM768)), result_of(SECP256R1_MLKEM768, &Reply::Alert { level: 2, description: 40 }), result_of(MLKEM1024, &sh(MLKEM1024)), result_of(MLKEM512, &Reply::Timeout)]);
        assert_eq!(s.accepted, vec!["X25519MLKEM768", "MLKEM1024"]);
        assert!(s.cnsa && s.cnsa_note.contains("ML-KEM-1024"));
        assert!(s.results[3].silent && !s.results[3].accepted);
        // An HRR naming the group isn't acceptance (it can't be, the share was already that group).
        assert!(!result_of(MLKEM768, &Reply::Hello { hrr: true, version: crate::TLS13, cipher: 0x1301, group: Some(MLKEM768), extensions: vec![] }).accepted);
        let none = summarize_survey(vec![result_of(X25519_MLKEM768, &sh(X25519_MLKEM768))]);
        assert!(!none.cnsa && none.cnsa_note.contains("doesn't accept"));
    }

    #[test]
    fn a_secp256r1_mlkem768_only_server_is_not_not_pq() {
        let mut r = crate::build_report("a.test", 443, None, vec![], None, 0, 0);
        r.verdict = Verdict::NotPq;
        r.cause_code = Cause::NoMlkem;
        let s = summarize_survey(vec![result_of(X25519_MLKEM768, &sh(crate::X25519)), result_of(SECP256R1_MLKEM768, &sh(SECP256R1_MLKEM768))]);
        apply(&mut r, &s);
        assert_eq!((r.verdict, r.cause_code, r.group.as_deref()), (Verdict::PqWithWarning, Cause::PqOtherGroup, Some("SecP256r1MLKEM768")));
        assert_eq!(serde_json::to_value(r.cause_code).unwrap(), "pq-other-group");
        // A PQ server stays as it is.
        let mut p = crate::build_report("a.test", 443, None, vec![], None, 0, 0);
        p.verdict = Verdict::Pq;
        p.cause_code = Cause::PqPreferred;
        apply(&mut p, &s);
        assert_eq!(p.cause_code, Cause::PqPreferred);
    }
}
