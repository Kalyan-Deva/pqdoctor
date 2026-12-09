//! `--adaptive` (with `--history FILE`): the check chooses extra probes from what the last check of
//! the same host and port saw. It only ever adds: every probe of a normal check still runs, so the
//! verdict is computed exactly as without it, from more evidence where the last check pointed.
//!
//! Before the check, from the newest record in the history:
//! - **mixed** last time (post-quantum on some connections only): three re-probes, to see whether
//!   the pool is still mid-rollout;
//! - **a middlebox sign** (broken, a dropped split hello, a failed `--middlebox` variant, or a size
//!   limit): `--middlebox` and `--size-limit`, the size search started from the limit found last
//!   time (two connections confirm it; a limit that moved gets the full search);
//! - **post-quantum with a size limit under the post-quantum hello**: the same, since a limit near
//!   the hello size is what turns a working path into a broken one.
//!
//! After the check, when the verdict changed from the last one (post-quantum ↔ not) and no re-probe
//! ran: the check runs again with three re-probes, so a pool mid-rollout is reported as mixed instead
//! of a regression or a fix. The report says what was added and why (`adaptive`).

use crate::scan::Record;
use crate::Options;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Adaptive {
    /// When the record it adapted from was written (ms since the epoch); None: no earlier record.
    pub from: Option<u64>,
    pub earlier_verdict: Option<String>,
    /// What was added, each with its reason.
    pub added: Vec<(String, String)>,
    /// The size search started from the earlier limit (largest answered, smallest not).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_seed: Option<(usize, usize)>,
    /// The verdict differed from the earlier one, so the check ran again with re-probes.
    pub rechecked: bool,
}

/// The newest record for `host:port` (TLS over TCP) in history text.
pub fn earlier(history: &str, host: &str, port: u16) -> Option<Record> {
    let (records, _) = crate::history::parse(history);
    records.into_iter().filter(|r| r.protocol.is_none() && r.host.eq_ignore_ascii_case(host) && r.port == port).max_by_key(|r| r.checked_at)
}

fn middlebox_sign(r: &Record) -> bool {
    r.verdict == "broken" || r.cause.contains("split") || !r.middlebox_failed.is_empty() || r.size_failed.is_some()
}

/// The options for this check, from the earlier record.
pub fn plan(opts: &Options, prev: Option<&Record>) -> (Options, Adaptive) {
    let mut o = opts.clone();
    let mut a = Adaptive { from: prev.map(|r| r.checked_at), earlier_verdict: prev.map(|r| r.verdict.clone()), ..Default::default() };
    let Some(r) = prev else {
        return (o, a);
    };
    if r.verdict == "mixed" && o.reprobe < 3 {
        o.reprobe = 3;
        a.added.push(("3 re-probes".into(), "the last check found it mixed (post-quantum on some connections only): is the pool still mid-rollout?".into()));
    }
    if middlebox_sign(r) {
        let why = if r.verdict == "broken" {
            "the last check found it broken".to_string()
        } else if !r.middlebox_failed.is_empty() {
            format!("the last check's --middlebox variants failed: {}", r.middlebox_failed.join(", "))
        } else if let Some(f) = r.size_failed {
            format!("the last check found hellos from {f} bytes unanswered")
        } else {
            format!("the last check's cause was {}", r.cause)
        };
        if !o.middlebox {
            o.middlebox = true;
            a.added.push(("--middlebox".into(), why.clone()));
        }
        if !o.size_limit {
            o.size_limit = true;
            a.added.push(("--size-limit".into(), why));
        }
        if let (Some(ok), Some(fail)) = (r.size_ok, r.size_failed) {
            if ok < fail {
                o.size_seed = Some((ok, fail));
                a.size_seed = Some((ok, fail));
            }
        }
    }
    (o, a)
}

/// Post-quantum or not, for "did it change?" (unreachable and errors say nothing).
fn class(verdict: &str) -> Option<bool> {
    match verdict {
        "pq" | "pqWithWarning" => Some(true),
        "notPq" | "broken" | "noTls13" => Some(false),
        _ => None,
    }
}

/// After the check: run it again with re-probes? (The verdict changed class and none ran.)
pub fn recheck(prev: Option<&Record>, verdict_now: &str, opts: &Options) -> bool {
    let Some(r) = prev else { return false };
    opts.reprobe == 0 && matches!((class(&r.verdict), class(verdict_now)), (Some(a), Some(b)) if a != b)
}

pub fn text(a: &Adaptive) -> String {
    let mut o = String::new();
    match &a.earlier_verdict {
        None => o += "  no earlier check of this host in the history: a normal check\n",
        Some(v) => {
            o += &format!("  from the check at {} ({v})\n", a.from.map(crate::cbom::rfc3339).unwrap_or_default());
            if a.added.is_empty() && !a.rechecked {
                o += "  nothing to add: a normal check\n";
            }
            for (what, why) in &a.added {
                o += &format!("  + {what}: {why}\n");
            }
            if let Some((ok, fail)) = a.size_seed {
                o += &format!("  the size search started from the earlier limit ({ok} B answered, {fail} B not)\n");
            }
            if a.rechecked {
                o += "  + checked again with 3 re-probes: the verdict differed from the last check's\n";
            }
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(verdict: &str, cause: &str) -> Record {
        Record { host: "a.test".into(), port: 443, verdict: verdict.into(), cause: cause.into(), checked_at: 1_000, ..Default::default() }
    }

    #[test]
    fn extras_follow_what_was_seen() {
        let base = Options::default();
        // Nothing earlier: a normal check.
        let (o, a) = plan(&base, None);
        assert_eq!((o.reprobe, o.middlebox, a.added.len()), (0, false, 0));
        // Mixed: re-probes.
        let (o, a) = plan(&base, Some(&rec("mixed", "pq")));
        assert_eq!(o.reprobe, 3);
        assert_eq!(a.added[0].0, "3 re-probes");
        // A size limit: the middlebox checks, the search seeded.
        let mut r = rec("pqWithWarning", "pq-split-dropped");
        (r.size_ok, r.size_failed) = (Some(1400), Some(1416));
        let (o, a) = plan(&base, Some(&r));
        assert!(o.middlebox && o.size_limit);
        assert_eq!((o.size_seed, a.size_seed), (Some((1400, 1416)), Some((1400, 1416))));
        assert!(text(&a).contains("started from the earlier limit"));
        // A plain post-quantum host: nothing added.
        let (o, a) = plan(&base, Some(&rec("pq", "pq-preferred")));
        assert_eq!((o.reprobe, o.middlebox, a.added.len()), (0, false, 0));
        assert!(text(&a).contains("nothing to add"));
        // Never fewer: what the user asked for stays.
        let asked = Options { reprobe: 5, middlebox: true, ..Default::default() };
        let (o, _) = plan(&asked, Some(&rec("mixed", "pq")));
        assert_eq!((o.reprobe, o.middlebox), (5, true));
    }

    #[test]
    fn a_changed_verdict_is_checked_again() {
        let o = Options::default();
        assert!(recheck(Some(&rec("pq", "pq")), "notPq", &o));
        assert!(recheck(Some(&rec("notPq", "no-mlkem")), "pqWithWarning", &o));
        assert!(!recheck(Some(&rec("pq", "pq")), "pqWithWarning", &o), "same class");
        assert!(!recheck(Some(&rec("unreachable", "no-reply")), "pq", &o), "unreachable says nothing");
        assert!(!recheck(None, "pq", &o));
        assert!(!recheck(Some(&rec("pq", "pq")), "notPq", &Options { reprobe: 3, ..Default::default() }), "already re-probed");
    }

    #[test]
    fn the_newest_record_for_the_host_and_port() {
        let line = |v: &str, at: u64, port: u16| serde_json::to_string(&Record { host: "A.test".into(), port, verdict: v.into(), checked_at: at, ..Default::default() }).unwrap();
        let h = [line("pq", 10, 443), line("notPq", 30, 443), line("mixed", 20, 443), line("broken", 40, 8443)].join("\n");
        assert_eq!(earlier(&h, "a.test", 443).map(|r| r.verdict), Some("notPq".into()));
        assert_eq!(earlier(&h, "b.test", 443), None);
    }
}
