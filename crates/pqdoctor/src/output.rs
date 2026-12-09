//! `--format text|json|csv|html|sarif|junit`, for one host and for scans.
//!
//! HTML is one self-contained file (inline CSS, no scripts, no external requests). SARIF is 2.1.0
//! (one rule per cause code; a result per host). JUnit XML has a test case per host: post-quantum
//! passes, not post-quantum fails, unreachable is an error, skipped is skipped.

use crate::scan::{self, Record};
use crate::{Fix, Report};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
    Csv,
    Html,
    Sarif,
    Junit,
}

impl Format {
    pub fn parse(s: &str) -> Option<Format> {
        Some(match s.to_ascii_lowercase().as_str() {
            "text" | "txt" | "tsv" => Format::Text,
            "json" | "jsonl" => Format::Json,
            "csv" => Format::Csv,
            "html" => Format::Html,
            "sarif" => Format::Sarif,
            "junit" | "xml" => Format::Junit,
            _ => return None,
        })
    }
    pub const NAMES: [&'static str; 6] = ["text", "json", "csv", "html", "sarif", "junit"];
}

/// One host, as every format sees it.
#[derive(Debug, Clone)]
pub struct Item {
    pub record: Record,
    pub cause_text: String,
    pub warnings: Vec<String>,
    pub fixes: Vec<Fix>,
}

impl Item {
    pub fn of_report(r: &Report) -> Item {
        Item { record: Record::from_report(r), cause_text: r.cause.clone(), warnings: r.warnings.clone(), fixes: r.fixes.clone() }
    }
    pub fn of_record(r: &Record) -> Item {
        Item { record: r.clone(), cause_text: String::new(), warnings: vec![], fixes: vec![] }
    }
}

// ── CSV ────────────────────────────────────────────────────────────────────────

fn csv_field(s: &str) -> String {
    // Leading = + - @ would be formulas in a spreadsheet: prefix a quote (OWASP CSV injection).
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_string() };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub const CSV_HEADER: &str = "host,port,protocol,ip,verdict,cause,group,prefers_pq,stack,server,headline,checked_at,ms";

pub fn csv_row(r: &Record) -> String {
    let o = |s: &Option<String>| s.clone().unwrap_or_default();
    [
        r.host.clone(),
        r.port.to_string(),
        r.protocol.clone().unwrap_or_else(|| "tls".into()),
        o(&r.ip),
        r.verdict.clone(),
        r.cause.clone(),
        o(&r.group),
        r.prefers_pq.to_string(),
        o(&r.stack),
        o(&r.server),
        r.headline.clone(),
        crate::cbom::rfc3339(r.checked_at),
        r.ms.to_string(),
    ]
    .iter()
    .map(|f| csv_field(f))
    .collect::<Vec<_>>()
    .join(",")
}

pub fn csv(records: &[Record]) -> String {
    let mut o = String::from(CSV_HEADER);
    o.push('\n');
    for r in records {
        o += &csv_row(r);
        o.push('\n');
    }
    o
}

// ── HTML ───────────────────────────────────────────────────────────────────────

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

const CSS: &str = r#":root{--bg:#fff;--fg:#1b1b1b;--muted:#5f6368;--line:#e3e3e3;--ok:#15803d;--warn:#b45309;--bad:#b91c1c;--code:#f5f5f5;--accent:#e8551f}
@media (prefers-color-scheme:dark){:root{--bg:#141414;--fg:#ededed;--muted:#a3a3a3;--line:#2e2e2e;--ok:#4ade80;--warn:#fbbf24;--bad:#f87171;--code:#1f1f1f}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:980px;margin:0 auto;padding:28px 16px 64px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px;border-bottom:1px solid var(--line);padding-bottom:4px}
.muted{color:var(--muted)}.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12.5px;font-weight:600;border:1px solid currentColor}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}code,pre{font:13px/1.5 ui-monospace,"JetBrains Mono",Consolas,monospace;background:var(--code);border-radius:6px}
code{padding:1px 5px}pre{padding:10px 12px;overflow-x:auto;white-space:pre-wrap;word-break:break-word}
table{border-collapse:collapse;width:100%;font-size:13.5px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:600}
.wrap{overflow-x:auto}ul{padding-left:20px}footer{margin-top:40px;font-size:12.5px;color:var(--muted)}"#;

fn class_of(verdict: &str) -> &'static str {
    match verdict {
        "pq" => "ok",
        "pqWithWarning" | "mixed" | "unreachable" | "skipped" | "resolved" | "draftOnly" => "warn",
        _ => "bad",
    }
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>{}</title><style>{CSS}</style></head><body><main>{body}<footer>pqdoctor {} · handshake-only probes · {}</footer></main></body></html>\n",
        esc(title),
        env!("CARGO_PKG_VERSION"),
        esc(&crate::cbom::rfc3339(crate::now_ms()))
    )
}

fn fixes_html(fixes: &[Fix]) -> String {
    let mut o = String::new();
    for f in fixes {
        o += &format!("<h3 style=\"font-size:15px;margin:14px 0 4px\">{}</h3><p>{}</p>", esc(&f.title), esc(&f.detail));
        if let Some(s) = &f.snippet {
            o += &format!("<pre>{}</pre>", esc(s));
        }
    }
    o
}

/// One host's full report.
pub fn html_report(r: &Report) -> String {
    let v = scan::verdict_code(r.verdict);
    let mut b = format!(
        "<h1>{}:{}</h1><p><span class=\"pill {}\">{}</span> <strong>{}</strong></p><p>{}</p><p class=\"muted\">cause <code>{}</code>{}{}</p>",
        esc(&r.host),
        r.port,
        class_of(v),
        esc(v),
        esc(&r.headline),
        esc(&r.cause),
        esc(r.cause_code.code()),
        r.ip.as_deref().map(|i| format!(" · address {}", esc(i))).unwrap_or_default(),
        r.fingerprint.server_header.as_deref().map(|s| format!(" · server {}", esc(s))).unwrap_or_default()
    );
    if !r.warnings.is_empty() {
        b += "<h2>Warnings</h2><ul>";
        for w in &r.warnings {
            b += &format!("<li>{}</li>", esc(w));
        }
        b += "</ul>";
    }
    if !r.fixes.is_empty() {
        b += "<h2>Fixes</h2>";
        b += &fixes_html(&r.fixes);
    }
    if let Some(g) = &r.groups {
        b += "<h2>Post-quantum groups</h2><div class=\"wrap\"><table><tr><th>Group</th><th>Accepted</th><th>Reply</th></tr>";
        for x in &g.results {
            b += &format!("<tr><td>{}</td><td class=\"{}\">{}</td><td>{}</td></tr>", esc(&x.group), if x.accepted { "ok" } else { "muted" }, if x.accepted { "yes" } else if x.silent { "no answer" } else { "no" }, esc(&x.summary));
        }
        b += &format!("</table></div><p class=\"muted\">{}</p>", esc(&g.cnsa_note));
    }
    if let Some(a) = &r.auth {
        b += &format!("<h2>Authentication</h2><p><strong>{}</strong> — {}</p><div class=\"wrap\"><table><tr><th></th><th>Subject</th><th>Key</th><th>Signed with</th><th>Bytes</th></tr>", esc(&a.headline), esc(&a.detail));
        for (i, c) in a.chain.iter().enumerate() {
            b += &format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", if i == 0 { "leaf" } else { "↑" }, esc(c.subject.as_deref().unwrap_or("(no CN)")), esc(&c.key), esc(&c.signature), c.bytes);
        }
        b += "</table></div>";
        b += &fixes_html(&a.fixes);
    }
    #[cfg(feature = "trust")]
    if let Some(t) = &r.trust {
        b += &format!("<h2>Certificate trust</h2><p><span class=\"pill {}\">{}</span> <strong>{}</strong></p><p>{}</p><p class=\"muted\">{}</p>", if t.verdict == "trusted" { "ok" } else { "bad" }, esc(&t.verdict), esc(&t.headline), esc(&t.detail), esc(&t.roots));
    }
    if let Some(s) = &r.signatures {
        b += &format!("<h2>Signatures</h2><ul><li>SLH-DSA: <code>{}</code> — {}</li><li>Composite: {}</li><li>Merkle Tree Certificates: {}</li></ul>", esc(&s.slhdsa), esc(&s.slhdsa_probe), esc(&s.composite), esc(&s.merkle_tree_certificates));
    }
    if let Some(a) = &r.audit {
        b += "<h2>Audit</h2><div class=\"wrap\"><table><tr><th>Version</th><th>Supported</th><th>Reply</th></tr>";
        for v in &a.versions {
            b += &format!("<tr><td>{}</td><td class=\"{}\">{}</td><td>{}</td></tr>", esc(&v.version), if v.supported { "ok" } else { "muted" }, if v.supported { "yes" } else { "no" }, esc(&v.summary));
        }
        b += "</table></div>";
        if !a.suites.is_empty() {
            b += &format!("<p>Accepted under {} ({} of {} tested):</p><ul>", esc(a.suites_under.as_deref().unwrap_or("")), a.suites.len(), a.tested);
            for s in &a.suites {
                b += &format!("<li><code>{}</code>{}</li>", esc(&s.name), s.key_exchange.as_deref().map(|k| format!(" ({})", esc(k))).unwrap_or_default());
            }
            b += "</ul>";
        }
        if !a.findings.is_empty() {
            b += "<div class=\"wrap\"><table><tr><th>Severity</th><th>Finding</th><th>Known issue (by configuration)</th></tr>";
            for f in &a.findings {
                b += &format!("<tr><td class=\"{}\">{}</td><td><strong>{}</strong><br>{}</td><td>{}</td></tr>", if f.severity == "high" { "bad" } else { "warn" }, esc(&f.severity), esc(&f.title), esc(&f.detail), esc(f.known_issue.as_deref().unwrap_or("—")));
            }
            b += "</table></div>";
        }
        b += &format!("<p class=\"muted\">{}</p>", esc(&a.note));
    }
    if let Some(m) = &r.middlebox {
        b += &format!("<h2>Middlebox</h2><p>{}</p><div class=\"wrap\"><table><tr><th>Variant</th><th>Bytes</th><th>Result</th></tr>", esc(&m.headline));
        for v in &m.variants {
            b += &format!("<tr><td>{}</td><td>{}</td><td class=\"{}\">{}</td></tr>", esc(&v.label), v.bytes, if v.ok { "ok" } else { "bad" }, esc(&v.summary));
        }
        b += "</table></div>";
    }
    if let Some(q) = &r.quic {
        b += &format!("<h2>QUIC</h2><p><strong>{}</strong> <code>{}</code></p><ul>", esc(&q.headline), esc(&q.cause_code));
        for p in &q.probes {
            b += &format!("<li>{} — {}</li>", esc(&p.label), esc(&p.summary));
        }
        b += "</ul>";
    }
    if let Some(d) = &r.dtls {
        b += &format!("<h2>DTLS</h2><p><strong>{}</strong></p><ul>", esc(&d.headline));
        for p in &d.probes {
            b += &format!("<li>{} — {}</li>", esc(&p.label), esc(&p.summary));
        }
        b += &format!("</ul><p class=\"muted\">{}</p>", esc(&d.note));
    }
    b += "<h2>Probes</h2><div class=\"wrap\"><table><tr><th>Probe</th><th>Reply</th><th>ms</th></tr>";
    for p in &r.probes {
        b += &format!("<tr><td>{}</td><td>{}</td><td>{}</td></tr>", esc(&p.label), esc(&p.summary), p.ms);
    }
    b += &format!("</table></div><h2>Verify by hand</h2><pre>{}</pre>", esc(&r.verify));
    page(&format!("pqdoctor: {}:{}", r.host, r.port), &b)
}

/// A scan: a summary and one row per host.
pub fn html_scan(items: &[Item]) -> String {
    let records: Vec<Record> = items.iter().map(|i| i.record.clone()).collect();
    let s = scan::summarize(&records);
    let pct = scan::share(s.pq, s.answered);
    // Both denominators: X25519MLKEM768 needs TLS 1.3, so the second is the one to compare with
    // counts of TLS 1.3-capable origins only.
    let mut b = format!(
        "<h1>pqdoctor scan</h1><p>{} targets · {} answered · <strong>{} post-quantum</strong> ({pct:.1}% of answered) · {} support TLS 1.3 (post-quantum {:.1}% of those)</p>",
        s.total,
        s.answered,
        s.pq,
        s.tls13,
        scan::share(s.pq, s.tls13)
    );
    if s.v4.pairs + s.v6.pairs > 0 {
        let fam = |c: scan::FamilyCount| if c.pairs == 0 { "none".to_string() } else { format!("{} of {} post-quantum ({:.1}%)", c.pq, c.pairs, scan::share(c.pq, c.pairs)) };
        b += &format!("<p>(host, address) pairs: IPv4 {} · IPv6 {} · {} names disagree between IPv4 and IPv6</p>", fam(s.v4), fam(s.v6), s.family_disagree);
    }
    if s.ipv6_route == Some(false) || s.v6_not_checked > 0 {
        b += &format!("<p>IPv6 not checked ({} pairs): the scanning machine had no IPv6 route, so these are IPv4 measurements.</p>", s.v6_not_checked);
    }
    b += "<h2>By cause</h2><ul>";
    for (c, k) in &s.by_cause {
        b += &format!("<li><code>{}</code> {k}</li>", esc(c));
    }
    b += "</ul><h2>Hosts</h2><div class=\"wrap\"><table><tr><th>Host</th><th>Verdict</th><th>Cause</th><th>Group</th><th>Headline</th></tr>";
    for i in items {
        let r = &i.record;
        b += &format!("<tr><td>{}</td><td class=\"{}\">{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>", esc(&r.key()), class_of(&r.verdict), esc(&r.verdict), esc(&r.cause), esc(r.group.as_deref().unwrap_or("—")), esc(&r.headline));
    }
    b += "</table></div>";
    page("pqdoctor scan", &b)
}

// ── SARIF 2.1.0 ────────────────────────────────────────────────────────────────

fn rule_text(cause: &str) -> &'static str {
    match cause {
        "pq-preferred" => "Post-quantum, and preferred",
        "pq" => "Post-quantum",
        "pq-split-dropped" => "Post-quantum, but split ClientHellos are dropped",
        "pq-other-group" => "Post-quantum only with a non-X25519MLKEM768 group",
        "no-mlkem" => "TLS 1.3 without ML-KEM",
        "pinned-nist" => "NIST curves pinned by hand, no ML-KEM",
        "kyber-draft-only" => "Only the pre-standard Kyber draft",
        "tls12-only" => "TLS 1.2 only",
        "large-hello-dropped" => "Large ClientHellos are dropped",
        "pq-group-rejected" => "The X25519MLKEM768 codepoint breaks the handshake",
        "no-tls" => "No TLS handshake",
        "handshake-refused" => "TLS, but every hello was refused",
        "no-reply" => "No reliable reply",
        "connect-failed" => "Couldn't connect",
        c if c.starts_with("ssh-") => "SSH key exchange",
        c if c.starts_with("quic-") => "QUIC key exchange",
        _ => "pqdoctor result",
    }
}

/// `artifact`: what results point at (the scan's host list, or "pqdoctor" for one host).
pub fn sarif(items: &[Item], artifact: &str) -> Value {
    let mut causes: Vec<String> = items.iter().map(|i| i.record.cause.clone()).collect();
    causes.sort();
    causes.dedup();
    let rules: Vec<Value> = causes
        .iter()
        .map(|c| json!({ "id": c, "name": c.replace('-', "_"), "shortDescription": { "text": rule_text(c) }, "helpUri": format!("https://pqdoctor.com/pqdoctor/causes/#{c}") }))
        .collect();
    let results: Vec<Value> = items
        .iter()
        .map(|i| {
            let r = &i.record;
            // PQD-1843: a post-quantum host with warnings (classical clients refused, X25519 taken
            // from X25519-only clients, ...) is a note, not a silent pass. SARIF 2.1.0 (3.27.9)
            // allows a level other than "none" only with kind "fail". A check that couldn't run
            // (verdict "error": no STARTTLS, a name that doesn't resolve) is an error-level result,
            // as JUnit reports it; verdicts this version doesn't know stay "review" (PQD-0677).
            let (kind, level) = match r.verdict.as_str() {
                "pq" if !i.warnings.is_empty() => ("fail", "note"),
                "pq" => ("pass", "none"),
                "pqWithWarning" | "mixed" | "draftOnly" => ("fail", "warning"),
                "notPq" | "noTls13" | "broken" => ("fail", "error"),
                "error" => ("fail", "error"),
                "skipped" | "resolved" => ("notApplicable", "none"),
                _ => ("review", "warning"),
            };
            let mut text = format!("{}: {}", r.key(), r.headline);
            if !i.cause_text.is_empty() {
                text += &format!(" — {}", i.cause_text);
            }
            if let Some(f) = i.fixes.first() {
                text += &format!(" Fix: {}.", f.title);
            }
            match i.warnings.as_slice() {
                [] => {}
                [w] => text += &format!(" Warning: {w}"),
                ws => text += &format!(" Warnings: {}", ws.iter().enumerate().map(|(n, w)| format!("({}) {w}", n + 1)).collect::<Vec<_>>().join(" ")),
            }
            json!({
                "ruleId": r.cause,
                "kind": kind,
                "level": level,
                "message": { "text": text },
                "locations": [{
                    "physicalLocation": { "artifactLocation": { "uri": artifact } },
                    "logicalLocations": [{ "name": r.key(), "kind": "resource" }]
                }],
                "partialFingerprints": { "pqdoctorTarget/v1": r.key() },
                "properties": { "verdict": r.verdict, "group": r.group, "ip": r.ip, "warnings": i.warnings }
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "pqdoctor", "version": env!("CARGO_PKG_VERSION"), "semanticVersion": env!("CARGO_PKG_VERSION"), "informationUri": "https://pqdoctor.com", "rules": rules } },
            "results": results
        }]
    })
}

// ── JUnit XML ──────────────────────────────────────────────────────────────────

pub fn junit(items: &[Item]) -> String {
    let fail = |v: &str| matches!(v, "notPq" | "noTls13" | "broken" | "draftOnly" | "mixed");
    let skip = |v: &str| matches!(v, "skipped" | "resolved");
    // Only a post-quantum verdict passes. Anything else that isn't a failure or a skip is an error,
    // a verdict this version doesn't know or an empty one included: never a silent pass (PQD-0677).
    let err = |v: &str| !matches!(v, "pq" | "pqWithWarning") && !fail(v) && !skip(v);
    let failures = items.iter().filter(|i| fail(&i.record.verdict)).count();
    let errors = items.iter().filter(|i| err(&i.record.verdict)).count();
    let skipped = items.iter().filter(|i| skip(&i.record.verdict)).count();
    let total_ms: u64 = items.iter().map(|i| i.record.ms).sum();
    let mut o = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites name=\"pqdoctor\" tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\" time=\"{:.3}\">\n  <testsuite name=\"post-quantum key exchange\" tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\" time=\"{:.3}\" timestamp=\"{}\">\n",
        items.len(),
        total_ms as f64 / 1000.0,
        items.len(),
        total_ms as f64 / 1000.0,
        esc(crate::cbom::rfc3339(crate::now_ms()).trim_end_matches('Z'))
    );
    for i in items {
        let r = &i.record;
        let class = format!("pqdoctor.{}", r.protocol.as_deref().unwrap_or("tls"));
        o += &format!("    <testcase classname=\"{}\" name=\"{}\" time=\"{:.3}\"", esc(&class), esc(&r.key()), r.ms as f64 / 1000.0);
        let body = format!("{} ({}){}", r.headline, r.cause, if i.cause_text.is_empty() { String::new() } else { format!("\n{}", i.cause_text) });
        if fail(&r.verdict) {
            o += &format!(">\n      <failure type=\"{}\" message=\"{}\">{}</failure>\n    </testcase>\n", esc(&r.cause), esc(&r.headline), esc(&body));
        } else if err(&r.verdict) {
            o += &format!(">\n      <error type=\"{}\" message=\"{}\">{}</error>\n    </testcase>\n", esc(&r.cause), esc(&r.headline), esc(&body));
        } else if skip(&r.verdict) {
            o += &format!(">\n      <skipped message=\"{}\"/>\n    </testcase>\n", esc(&r.headline));
        } else if r.verdict == "pqWithWarning" {
            o += &format!(">\n      <system-out>{}</system-out>\n    </testcase>\n", esc(&format!("{body}\n{}", i.warnings.join("\n"))));
        } else {
            o += "/>\n";
        }
    }
    o += "  </testsuite>\n</testsuites>\n";
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Target;

    fn rec(host: &str, verdict: &str, cause: &str) -> Record {
        let mut r = Record::error(&Target { host: host.into(), port: 443 }, format!("{host} <headline> & \"quotes\""));
        r.verdict = verdict.into();
        r.cause = cause.into();
        r
    }

    #[test]
    fn csv_quotes_and_defuses_formulas() {
        let mut r = rec("a.dev", "pq", "pq");
        r.headline = "=HYPERLINK(\"x\"), more".into();
        let out = csv(&[r]);
        assert!(out.starts_with(CSV_HEADER));
        assert!(out.contains(",\"'=HYPERLINK(\"\"x\"\"), more\","), "{out}");
        assert_eq!(out.lines().count(), 2);
    }

    #[test]
    fn html_is_escaped_and_scriptless() {
        let items = vec![Item::of_record(&rec("a.dev", "pq", "pq")), Item::of_record(&rec("<script>.dev", "notPq", "no-mlkem"))];
        let h = html_scan(&items);
        assert!(!h.to_lowercase().contains("<script"), "no scripts, and names are escaped");
        assert!(h.contains("&lt;script&gt;.dev") && h.contains("Content-Security-Policy") && h.contains("50.0% of answered"));
        let r = crate::build_report("x.test", 443, None, vec![], None, 0, 0);
        let one = html_report(&r);
        assert!(one.contains("<h1>x.test:443</h1>") && !one.contains("<script") && !one.contains("http://") && !one.contains("src="));
    }

    #[test]
    fn sarif_and_junit_shapes() {
        let items = vec![Item::of_record(&rec("a.dev", "pq", "pq-preferred")), Item::of_record(&rec("b.dev", "notPq", "no-mlkem")), Item::of_record(&rec("c.dev", "unreachable", "no-reply")), Item::of_record(&rec("d.dev", "skipped", "cdn-x"))];
        let s = sarif(&items, "hosts.txt");
        assert_eq!(s["version"], "2.1.0");
        let res = s["runs"][0]["results"].as_array().unwrap();
        assert_eq!(res.len(), 4);
        assert_eq!((res[1]["kind"].as_str(), res[1]["level"].as_str()), (Some("fail"), Some("error")));
        assert_eq!(res[0]["kind"], "pass");
        assert_eq!(s["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap().len(), 4);
        let j = junit(&items);
        assert!(j.contains("tests=\"4\" failures=\"1\" errors=\"1\" skipped=\"1\""), "{j}");
        assert!(j.contains("<failure type=\"no-mlkem\"") && j.contains("&lt;headline&gt; &amp; &quot;quotes&quot;"));
        assert_eq!(Format::parse("SARIF"), Some(Format::Sarif));
        assert_eq!(Format::parse("yaml"), None);
    }

    #[test]
    fn sarif_keeps_warnings_and_errors() {
        // PQD-1843: a pq host with a warning is a note carrying it (message and properties); a
        // check that failed ("error") is an error-level failure; a clean pq host still passes.
        let mut warned = Item::of_record(&rec("a.dev", "pq", "pq"));
        warned.warnings = vec!["It refuses hellos without ML-KEM: classical clients can't connect at all.".into(), "Second one.".into()];
        let mut split = Item::of_record(&rec("e.dev", "pqWithWarning", "pq-split-dropped"));
        split.warnings = vec!["A split hello gets no answer.".into()];
        let items = vec![warned, Item::of_record(&rec("b.dev", "pq", "pq")), Item::of_record(&rec("c.dev", "error", "error")), split, Item::of_record(&rec("d.dev", "unreachable", "no-reply"))];
        let s = sarif(&items, "hosts.txt");
        let res = s["runs"][0]["results"].as_array().unwrap();
        let kl = |n: usize| (res[n]["kind"].as_str().unwrap(), res[n]["level"].as_str().unwrap());
        assert_eq!(kl(0), ("fail", "note"));
        let text = res[0]["message"]["text"].as_str().unwrap();
        assert!(text.contains("Warnings: (1) It refuses hellos without ML-KEM") && text.contains("(2) Second one."), "{text}");
        assert_eq!(res[0]["properties"]["warnings"].as_array().unwrap().len(), 2);
        assert_eq!(kl(1), ("pass", "none"));
        assert_eq!(res[1]["properties"]["warnings"], serde_json::json!([]));
        assert_eq!(kl(2), ("fail", "error"));
        assert_eq!(kl(3), ("fail", "warning"));
        assert!(res[3]["message"]["text"].as_str().unwrap().ends_with(" Warning: A split hello gets no answer."));
        assert_eq!(kl(4), ("review", "warning"));
        // SARIF 2.1.0 3.27.9: a level other than "none" only with kind "fail" (review stays as PQD-0677 set it).
        for r in res.iter().filter(|r| r["kind"] != "review") {
            assert!(r["level"] == "none" || r["kind"] == "fail", "{r}");
        }
    }

    #[test]
    fn an_unknown_or_missing_verdict_never_passes() {
        // PQD-0677/0678: a verdict this version doesn't know (a newer taxonomy, a hand-edited
        // record) or an empty one is an error in JUnit and "review" in SARIF, never a pass.
        let items = vec![Item::of_record(&rec("a.dev", "", "")), Item::of_record(&rec("b.dev", "quantumSafe", "pq")), Item::of_record(&rec("c.dev", "pqWithWarning", "pq-other-group"))];
        let j = junit(&items);
        assert!(j.contains("tests=\"3\" failures=\"0\" errors=\"2\" skipped=\"0\""), "{j}");
        let s = sarif(&items, "x");
        let kinds: Vec<&str> = s["runs"][0]["results"].as_array().unwrap().iter().map(|r| r["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, vec!["review", "review", "fail"]);
        assert_eq!(class_of(""), "bad");
        // A record with no verdict or cause doesn't parse at all (it's never read as post-quantum).
        assert!(serde_json::from_str::<Record>(r#"{"host":"a.dev","port":443,"ip":null,"group":"X25519MLKEM768","prefersPq":true,"stack":null,"server":null}"#).is_err());
        // Every cause code round-trips, pq-other-group included.
        for c in crate::Cause::ALL {
            assert_eq!(crate::Cause::from_code(c.code()), Some(c));
        }
    }
}
