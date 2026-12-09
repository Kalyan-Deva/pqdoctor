//! pqdoctor's engine for WebAssembly hosts (a Cloudflare Worker, Node). The host does the I/O —
//! open a TCP socket, write the hello bytes, read the server's first flight — and this module does
//! everything else: build the hellos, parse the replies, diagnose, write the report.
//!
//! A plain C ABI, no wasm-bindgen: every call takes a UTF-8 JSON (or hex) string and returns a
//! JSON string, as `(ptr << 32) | len` in a u64. The host copies `alloc`ed input in and must `free`
//! the output.
//!
//!   plan({"sni": "example.org" | null})  → [{id, label, split: n|null, hello: hex}]
//!   parse("<hex of bytes so far>")       → Reply | null (null = need more bytes)
//!   report({host, port, ip, probes: ProbeResult[], serverHeader, checkedAt, elapsedMs}) → Report
//!   summarize(Reply)                     → "TLS 1.3: picked X25519"
//!   cert_plan({sni, secrets: [hex32, hex32] or [hex32, hex32, hex32]}) → [{which, label, hello: hex}]  (the ML-DSA check)
//!   cert_parse({secret, hello, data})    → CertProbe | null (null = need more bytes)
//!   report({…, auth: {both, only}})      → Report with the authentication section
//!   grade({domain, web: Report[], mail?: MailReport | null, vantage?, checkedAt?, absent?, notes?})
//!                                        → GradeReport (the same letter as `pqdoctor grade`)
//!   host("münchen.de")                   → {ascii: "xn--mnchen-3ya.de", unicode, mixedScripts}
//!                                          (what the user typed → the name to connect to and send
//!                                          as SNI; the other calls take the ASCII form)

use pqdoctor::auth::CertProbe;
use pqdoctor::{ProbeResult, Reply, Send};
use serde::Deserialize;

pub fn hex_encode(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

#[derive(Deserialize)]
struct PlanIn {
    sni: Option<String>,
    /// The port being checked (absent from older callers): on an implicit-TLS port that isn't
    /// HTTP (993, 465, …) the hellos offer no HTTP ALPN, as the CLI's (`pqdoctor::no_http_alpn`).
    #[serde(default)]
    port: Option<u16>,
}

/// No HTTP ALPN for this port (`pqdoctor::IMPLICIT_TLS_PORTS`).
fn no_alpn_for(port: Option<u16>) -> bool {
    port.is_some_and(|p| pqdoctor::IMPLICIT_TLS_PORTS.contains(&p))
}

pub fn plan_json(input: &str) -> Result<String, String> {
    let p: PlanIn = serde_json::from_str(input).map_err(|e| e.to_string())?;
    if let Some(s) = &p.sni {
        if !pqdoctor::valid_host(s) {
            return Err(format!("{s:?} isn't a hostname"));
        }
    }
    let plan: Vec<serde_json::Value> = pqdoctor::probe_hellos(&p.sni)
        .into_iter()
        .map(|(id, hello, send)| {
            serde_json::json!({
                "id": id,
                "label": id.label(),
                "split": match send { Send::Whole => None, Send::Split(n) => Some(n) },
                "hello": hex_encode(&pqdoctor::client_hello(&pqdoctor::Hello { no_alpn: hello.no_alpn || no_alpn_for(p.port), ..hello })),
            })
        })
        .collect();
    Ok(serde_json::to_string(&plan).unwrap())
}

pub fn parse_json(input: &str) -> Result<String, String> {
    let bytes = hex_decode(input).ok_or("not hex")?;
    Ok(serde_json::to_string(&pqdoctor::parse_reply(&bytes)).unwrap())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReportIn {
    host: String,
    port: u16,
    ip: Option<String>,
    probes: Vec<ProbeResult>,
    server_header: Option<String>,
    checked_at: u64,
    elapsed_ms: u64,
    /// The two certificate probes' results (from `cert_parse`), when they ran.
    #[serde(default)]
    auth: Option<AuthIn>,
}

#[derive(Deserialize)]
struct AuthIn {
    both: CertProbe,
    only: CertProbe,
    /// The classical-only control, run when `both` failed (absent from older callers).
    #[serde(default)]
    control: Option<CertProbe>,
}

pub fn report_json(input: &str) -> Result<String, String> {
    let r: ReportIn = serde_json::from_str(input).map_err(|e| e.to_string())?;
    if !pqdoctor::valid_host(&r.host) {
        return Err(format!("{:?} isn't a hostname", r.host));
    }
    let mut report = pqdoctor::build_report(&r.host, r.port, r.ip, r.probes, r.server_header, r.checked_at, r.elapsed_ms);
    report.auth = r.auth.map(|a| pqdoctor::auth::assess(&a.both, &a.only, a.control.as_ref()));
    if let Some(a) = report.auth.as_mut() {
        pqdoctor::auth::reconcile(a, report.cause_code);
    }
    Ok(serde_json::to_string(&report).unwrap())
}

#[derive(Deserialize)]
struct CertPlanIn {
    sni: Option<String>,
    /// Hex-encoded 32-byte client secrets from the host's CSPRNG, one per probe: two (both, only),
    /// or three (and the classical control).
    secrets: Vec<String>,
    /// As `PlanIn::port`.
    #[serde(default)]
    port: Option<u16>,
}

fn secret(hex: &str) -> Result<[u8; 32], String> {
    hex_decode(hex).and_then(|b| b.try_into().ok()).ok_or_else(|| "a secret is 32 bytes of hex".to_string())
}

/// The certificate check's ClientHellos: [{which: "both" | "only" | "control", label, hello: hex}],
/// one per secret given (2 or 3).
pub fn cert_plan_json(input: &str) -> Result<String, String> {
    let p: CertPlanIn = serde_json::from_str(input).map_err(|e| e.to_string())?;
    if let Some(s) = &p.sni {
        if !pqdoctor::valid_host(s) {
            return Err(format!("{s:?} isn't a hostname"));
        }
    }
    if !(2..=3).contains(&p.secrets.len()) {
        return Err("two or three secrets".into());
    }
    let [both, only] = pqdoctor::auth::cert_offers();
    let plan = [("both", "Classical schemes, then ML-DSA", both), ("only", "Only ML-DSA schemes", only), ("control", "Classical schemes only (control)", pqdoctor::auth::cert_control_offer())];
    let out: Vec<serde_json::Value> = plan
        .into_iter()
        .zip(&p.secrets)
        .map(|((which, label, sigalgs), s)| (which, label, sigalgs, s))
        .map(|(which, label, sigalgs, s)| Ok(serde_json::json!({ "which": which, "label": label, "hello": hex_encode(&pqdoctor::auth::cert_hello(secret(s)?, &p.sni, &sigalgs, no_alpn_for(p.port))) })))
        .collect::<Result<_, String>>()?;
    Ok(serde_json::to_string(&out).unwrap())
}

#[derive(Deserialize)]
struct CertParseIn {
    secret: String,
    hello: String,
    data: String,
}

/// Everything the server sent so far on a certificate probe → CertProbe, or null to read more.
pub fn cert_parse_json(input: &str) -> Result<String, String> {
    let p: CertParseIn = serde_json::from_str(input).map_err(|e| e.to_string())?;
    let hello = hex_decode(&p.hello).ok_or("hello isn't hex")?;
    let data = hex_decode(&p.data).ok_or("data isn't hex")?;
    Ok(serde_json::to_string(&pqdoctor::auth::cert_read(secret(&p.secret)?, &hello, &data)).unwrap())
}

/// The evidence (reports as JSON, as `report` returned them) → the grade. Pure, like the CLI's.
pub fn grade_json(input: &str) -> Result<String, String> {
    let ev: pqdoctor::grade::Evidence = serde_json::from_str(input).map_err(|e| e.to_string())?;
    let d = ev.domain.trim().trim_end_matches('.');
    if !pqdoctor::valid_host(d) || d.contains(':') || d.parse::<std::net::IpAddr>().is_ok() {
        return Err(format!("{:?} isn't a domain name", ev.domain));
    }
    Ok(serde_json::to_string(&pqdoctor::grade::grade(&ev)).unwrap())
}

/// What the user typed → the ASCII (DNS) name, its Unicode form if internationalized, and the
/// look-alike warning: pqdoctor's own IDNA (`pqdoctor::idn`), the same as the CLI's.
pub fn host_json(input: &str) -> Result<String, String> {
    let n = pqdoctor::host_input(input)?;
    Ok(serde_json::json!({ "ascii": n.ascii, "unicode": n.unicode, "mixedScripts": n.mixed_scripts }).to_string())
}

pub fn summarize_json(input: &str) -> Result<String, String> {
    let r: Reply = serde_json::from_str(input).map_err(|e| e.to_string())?;
    Ok(serde_json::to_string(&pqdoctor::summarize(&r)).unwrap())
}

// ── C ABI ──────────────────────────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// # Safety
/// `ptr`/`len` must come from `alloc` (input) or an output of this module.
///
/// Exported as `free` only in the WebAssembly build (pqdoctor-web's engine.ts calls it by that
/// name). In a native build (the tests) an unmangled `free` would replace the C library's `free`
/// for the whole process, which Rust 1.100 refuses to compile.
#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub unsafe extern "C" fn free(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len.max(1)));
}

fn call(ptr: *const u8, len: usize, f: fn(&str) -> Result<String, String>) -> u64 {
    // SAFETY: the host wrote `len` bytes at `ptr`, which it got from `alloc(len)`.
    let input = unsafe { std::slice::from_raw_parts(ptr, len) };
    let out = match std::str::from_utf8(input) {
        Ok(s) => match f(s) {
            Ok(json) => json,
            Err(e) => serde_json::json!({ "error": e }).to_string(),
        },
        Err(_) => r#"{"error":"input isn't UTF-8"}"#.to_string(),
    };
    let mut bytes = out.into_bytes();
    bytes.shrink_to_fit();
    let (p, n) = (bytes.as_mut_ptr(), bytes.len());
    // Capacity == len after shrink_to_fit, so `free(p, n)` rebuilds the same allocation.
    std::mem::forget(bytes);
    ((p as u64) << 32) | n as u64
}

#[no_mangle]
pub extern "C" fn plan(ptr: *const u8, len: usize) -> u64 {
    call(ptr, len, plan_json)
}

#[no_mangle]
pub extern "C" fn parse(ptr: *const u8, len: usize) -> u64 {
    call(ptr, len, parse_json)
}

#[no_mangle]
pub extern "C" fn report(ptr: *const u8, len: usize) -> u64 {
    call(ptr, len, report_json)
}

#[no_mangle]
pub extern "C" fn summarize(ptr: *const u8, len: usize) -> u64 {
    call(ptr, len, summarize_json)
}

#[no_mangle]
pub extern "C" fn grade(ptr: *const u8, len: usize) -> u64 {
    call(ptr, len, grade_json)
}

#[no_mangle]
pub extern "C" fn cert_plan(ptr: *const u8, len: usize) -> u64 {
    call(ptr, len, cert_plan_json)
}

#[no_mangle]
pub extern "C" fn host(ptr: *const u8, len: usize) -> u64 {
    call(ptr, len, host_json)
}

#[no_mangle]
pub extern "C" fn cert_parse(ptr: *const u8, len: usize) -> u64 {
    call(ptr, len, cert_parse_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_matches_the_native_hellos() {
        let plan: Vec<serde_json::Value> = serde_json::from_str(&plan_json(r#"{"sni":"example.org"}"#).unwrap()).unwrap();
        assert_eq!(plan.len(), 7);
        assert_eq!(plan[0]["id"], "tls13Classical");
        assert_eq!(plan[4]["split"], 200);
        assert!(plan[0]["split"].is_null());
        let hello = hex_decode(plan[1]["hello"].as_str().unwrap()).unwrap();
        assert_eq!(hello[0], 22);
        assert!(hello.len() > 1300, "the PQ hello carries a 1216-byte key share");
        assert!(plan_json(r#"{"sni":"x;rm"}"#).is_err());
    }

    #[test]
    fn implicit_tls_ports_get_no_http_alpn() {
        // As the CLI: imap.fastmail.com:993 refused hellos offering HTTP ALPN (2026-11-26).
        let hellos = |input: &str| -> Vec<String> {
            let v: Vec<serde_json::Value> = serde_json::from_str(&plan_json(input).unwrap()).unwrap();
            v.iter().map(|p| p["hello"].as_str().unwrap().to_string()).collect()
        };
        let http11 = hex_encode(b"http/1.1");
        assert!(hellos(r#"{"sni":"mail.example.org","port":993}"#).iter().all(|h| !h.contains(&http11)));
        assert!(hellos(r#"{"sni":"example.org","port":443}"#).iter().any(|h| h.contains(&http11)));
        assert!(hellos(r#"{"sni":"example.org"}"#).iter().any(|h| h.contains(&http11)), "older callers: unchanged");
        let cert = |port: &str| cert_plan_json(&format!(r#"{{"sni":"mail.example.org","secrets":["{s}","{s}"]{port}}}"#, s = "07".repeat(32))).unwrap();
        assert!(!cert(r#","port":993"#).contains(&http11));
        assert!(cert("").contains(&http11));
    }

    #[test]
    fn parse_and_report_round_trip() {
        assert_eq!(parse_json("15030300020228").unwrap(), r#"{"kind":"alert","level":2,"description":40}"#);
        assert_eq!(parse_json("160303").unwrap(), "null", "needs more bytes");
        let probes = serde_json::json!([
            { "id": "tls13Classical", "label": "", "summary": "", "ms": 1, "reply": { "kind": "connectFailed", "message": "refused" } }
        ]);
        let input = serde_json::json!({ "host": "example.org", "port": 443, "ip": null, "probes": probes, "serverHeader": null, "checkedAt": 5, "elapsedMs": 9 });
        let r: serde_json::Value = serde_json::from_str(&report_json(&input.to_string()).unwrap()).unwrap();
        assert_eq!((r["verdict"].as_str(), r["causeCode"].as_str(), r["checkedAt"].as_u64()), (Some("unreachable"), Some("connect-failed"), Some(5)));
        assert_eq!(summarize_json(r#"{"kind":"timeout"}"#).unwrap(), r#""no reply (timed out)""#);
    }

    #[test]
    fn grade_from_the_workers_reports() {
        let probes = serde_json::json!([
            { "id": "tls13Classical", "label": "", "summary": "", "ms": 1, "reply": { "kind": "connectFailed", "message": "refused" } }
        ]);
        let input = serde_json::json!({ "host": "example.org", "port": 443, "ip": null, "probes": probes, "serverHeader": null, "checkedAt": 5, "elapsedMs": 9 });
        let report: serde_json::Value = serde_json::from_str(&report_json(&input.to_string()).unwrap()).unwrap();
        let g: serde_json::Value = serde_json::from_str(&grade_json(&serde_json::json!({ "domain": "example.org", "web": [report.clone()], "mail": null, "vantage": "Cloudflare's EWR data centre", "checkedAt": 7 }).to_string()).unwrap()).unwrap();
        assert!(g["grade"].is_null(), "unreachable: no grade, not F");
        assert_eq!((g["checkedAt"].as_u64(), g["vantage"].as_str()), (Some(7), Some("Cloudflare's EWR data centre")));
        assert_eq!(g["parts"]["web"][0], report);
        assert!(g["coverage"]["missing"].as_array().unwrap().iter().any(|m| m["part"] == "mail" && m["how"].as_str().unwrap().starts_with("pqdoctor grade example.org")));
        // A post-quantum report from Cloudflare grades A at most (no mail there).
        let mut pq = report;
        pq["verdict"] = "pq".into();
        let g: serde_json::Value = serde_json::from_str(&grade_json(&serde_json::json!({ "domain": "example.org", "web": [pq], "vantage": "Cloudflare" }).to_string()).unwrap()).unwrap();
        assert_eq!(g["grade"], "A");
        assert!(grade_json(r#"{"domain":"x;rm","web":[]}"#).is_err());
        assert!(grade_json(r#"{"domain":"192.0.2.1","web":[]}"#).is_err());
        assert!(grade_json("{}").is_err(), "domain is required");
    }

    #[test]
    fn hex() {
        assert_eq!(hex_encode(&[0, 0xab, 0xff]), "00abff");
        assert_eq!(hex_decode("00abff"), Some(vec![0, 0xab, 0xff]));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("zz"), None);
    }
}
