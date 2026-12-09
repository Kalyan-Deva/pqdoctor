//! Why isn't it post-quantum, one level down: can the server's TLS library do ML-KEM at all
//! (then it's a config change), is it too old (upgrade or put something PQ in front), or is the
//! origin a provider's product (their setting, their firmware, or ask them)?
//!
//! Two sources. **Local**: version strings from the server's own binaries, when pqdoctor runs on
//! the origin — exact. **Remote**: the `Server` header and how the handshake answers — a guess
//! with a confidence. Local always wins.

use serde::{Deserialize, Serialize};

/// What a non-PQ origin needs (the `no-mlkem-*` sub-cause).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    /// The library can do ML-KEM; the group list leaves it out.
    Config,
    /// The library can't do ML-KEM.
    Library,
    /// A provider's product or an appliance: its setting, its firmware, or ask the provider.
    Provider,
    Unknown,
}

impl Class {
    pub fn subcause(self) -> &'static str {
        match self {
            Class::Config => "no-mlkem-config",
            Class::Library => "no-mlkem-library",
            Class::Provider => "no-mlkem-provider",
            Class::Unknown => "no-mlkem-unknown",
        }
    }
    pub fn from_subcause(s: &str) -> Option<Class> {
        [Class::Config, Class::Library, Class::Provider, Class::Unknown].into_iter().find(|c| c.subcause() == s)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Mlkem {
    Capable,
    NotCapable,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    Local,
    Remote,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// A TLS library, as far as we can tell.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Library {
    /// openssl, libressl, boringssl, aws-lc, go, schannel, jsse, rustls, or a description.
    pub family: String,
    /// "3.0.13", "1.23" (Go), "10.0.20348" (Windows), or a range like "3.0–3.4".
    pub version: Option<String>,
    pub mlkem: Mlkem,
}

impl Library {
    pub fn new(family: &str, version: Option<&str>) -> Library {
        let mlkem = capability(family, version);
        Library { family: family.into(), version: version.map(str::to_string), mlkem }
    }
    pub fn display(&self) -> String {
        let name = match self.family.as_str() {
            "openssl" => "OpenSSL",
            "libressl" => "LibreSSL",
            "boringssl" => "BoringSSL",
            "aws-lc" => "AWS-LC",
            "go" => "Go crypto/tls",
            "schannel" => "Windows Schannel",
            "jsse" => "Java JSSE",
            "rustls" => "rustls",
            other => other,
        };
        match &self.version {
            Some(v) => format!("{name} {v}"),
            None => name.to_string(),
        }
    }
}

/// `(major, minor, patch)` from the start of a version string ("3.0.13", "1.1.1k", "go1.23.4").
pub fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim().trim_start_matches(['v', 'V']).trim_start_matches("go");
    let mut it = s.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty()).take(3).map(|p| p.parse::<u32>().ok());
    let a = it.next()??;
    // Require a dot right after the major number: "3.0", not "3" alone or "30 Jan".
    if !s.trim_start_matches(|c: char| c.is_ascii_digit()).starts_with('.') {
        return None;
    }
    Some((a, it.next().flatten().unwrap_or(0), it.next().flatten().unwrap_or(0)))
}

/// Does this library and version have hybrid ML-KEM (X25519MLKEM768)? Sources in
/// `lab/fingerprint/SOURCES.md`.
pub fn capability(family: &str, version: Option<&str>) -> Mlkem {
    let v = version.and_then(parse_version);
    match (family, v) {
        // OpenSSL 3.5.0 (2025-04-08) added ML-KEM and X25519MLKEM768, on by default.
        ("openssl", Some(v)) => {
            if v >= (3, 5, 0) {
                Mlkem::Capable
            } else {
                Mlkem::NotCapable
            }
        }
        // Go 1.24 (2025-02) added X25519MLKEM768 to crypto/tls's defaults.
        ("go", Some(v)) => {
            if v >= (1, 24, 0) {
                Mlkem::Capable
            } else {
                Mlkem::NotCapable
            }
        }
        _ => Mlkem::Unknown,
    }
}

// ── The group profile: which classical groups the server accepts ───────────────────────────────

pub const SECP521R1: u16 = 0x0019;
pub const X448: u16 = 0x001e;
pub const FFDHE2048: u16 = 0x0100;

/// Offered one at a time, TLS 1.3 only, with no key share: a supported group comes back as a
/// HelloRetryRequest naming it. Calibrated in `lab/fingerprint/CALIBRATION.md`.
pub const PROFILE_GROUPS: [u16; 6] = [crate::X25519, crate::SECP256R1, crate::SECP384R1, SECP521R1, X448, FFDHE2048];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct GroupProfile {
    pub accepted: Vec<String>,
    pub refused: Vec<String>,
    /// No TLS answer (timeout/reset): the profile is incomplete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub silent: Vec<String>,
    #[serde(skip)]
    pub accepted_codes: Vec<u16>,
}

impl GroupProfile {
    pub fn from_replies(replies: &[(u16, crate::Reply)]) -> GroupProfile {
        let mut p = GroupProfile::default();
        for (g, r) in replies {
            let name = crate::group_name(*g);
            match r {
                crate::Reply::Hello { group: Some(x), .. } if x == g => {
                    p.accepted.push(name);
                    p.accepted_codes.push(*g);
                }
                r if r.silent() => p.silent.push(name),
                _ => p.refused.push(name),
            }
        }
        p
    }
    fn set(&self) -> u8 {
        PROFILE_GROUPS.iter().enumerate().filter(|(_, g)| self.accepted_codes.contains(g)).fold(0u8, |m, (i, _)| m | (1 << i))
    }
    /// A short, stable signature ("x25519,p256,p384") for grouping terminators.
    pub fn signature(&self) -> String {
        self.accepted.iter().map(|s| s.to_ascii_lowercase().replace('-', "")).collect::<Vec<_>>().join(",")
    }
}

/// What a group profile alone says: (library guess, confidence, evidence, is it a library's
/// default list?). Bits: 0 X25519, 1 P-256, 2 P-384, 3 P-521, 4 X448, 5 ffdhe2048.
pub fn read_profile(p: &GroupProfile) -> (Option<Library>, Confidence, String, bool) {
    let complete = p.silent.is_empty();
    let lower = |c: Confidence| if complete { c } else { Confidence::Low };
    let names = p.accepted.join(", ");
    match p.set() {
        0b111111 => (
            Some(Library { family: "openssl".into(), version: Some("3.0–3.4".into()), mlkem: Mlkem::NotCapable }),
            lower(Confidence::High),
            format!("Accepts exactly OpenSSL 3.0–3.4's default groups ({names}) and no ML-KEM — OpenSSL 3.5+ would add X25519MLKEM768 to that list (Java before JEP 527, i.e. before JDK 27 or JDK 25.0.5, has the same list, also without ML-KEM)."),
            true,
        ),
        0b011111 => (
            Some(Library { family: "openssl".into(), version: Some("1.1.1".into()), mlkem: Mlkem::NotCapable }),
            lower(Confidence::High),
            format!("Accepts X448 but no FFDHE in TLS 1.3 ({names}) — OpenSSL 1.1.1's default list; 1.1.1 has no ML-KEM."),
            true,
        ),
        0b001111 => (
            Some(Library { family: "go".into(), version: Some("≤1.23".into()), mlkem: Mlkem::NotCapable }),
            lower(Confidence::Medium),
            format!("Accepts {names}, no X448 or FFDHE — Go crypto/tls's default list before 1.24 (1.24+ adds X25519MLKEM768)."),
            true,
        ),
        0b000111 => (
            None,
            Confidence::Low,
            format!("Accepts {names} — the default of Windows Schannel, rustls on ring and older BoringSSL, or a hand-set list. Can't tell which from outside."),
            false,
        ),
        bits => {
            let openssl = bits & 0b110000 != 0;
            (
                openssl.then(|| Library { family: "openssl".into(), version: None, mlkem: Mlkem::Unknown }),
                Confidence::Low,
                format!("Accepts only {names} — not any library's default, so the group list is set by hand{}. A hand-set list hides the library version: OpenSSL 3.5 and 3.0 answer the same way with the same list.", if openssl { " (X448/FFDHE: an OpenSSL-family library)" } else { "" }),
                false,
            )
        }
    }
}

/// The group profile of the 2019 Mozilla-style curve list (`X25519:prime256v1:secp384r1`): exactly
/// X25519, P-256 and P-384 accepted, nothing silent, and X25519 preferred (not `pinned-nist`).
/// Uses the names, so it also works on a deserialized profile.
pub fn copied_template(profile: Option<&GroupProfile>, cause: &str) -> bool {
    profile.is_some_and(|p| p.silent.is_empty() && p.signature() == "x25519,p256,p384") && cause != "pinned-nist"
}

/// Where a stack keeps its hand-set curve list, for "it's in …".
pub fn curve_directive(stack: Option<&str>) -> &'static str {
    match stack {
        Some("nginx") => "nginx's ssl_ecdh_curve",
        Some("apache") => "Apache's SSLOpenSSLConfCmd Curves / Groups",
        Some("haproxy") => "HAProxy's ssl-default-bind-curves (or `curves` on a bind line)",
        Some("caddy") => "the `curves` option of Caddy's tls block",
        Some("lighttpd") => "lighttpd's ssl.openssl.ssl-conf-cmd Curves / Groups",
        Some("postfix") => "Postfix's tls_eecdh_auto_curves",
        Some("dovecot") => "Dovecot's ssl_curve_list",
        Some("node") => "the server's ecdhCurve option",
        _ => "the server's curve list (nginx ssl_ecdh_curve, Apache SSLOpenSSLConfCmd Groups, HAProxy ssl-default-bind-curves, Caddy curves …)",
    }
}

/// The fingerprint verdict for a non-PQ origin.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Remedy {
    pub class: Class,
    pub subcause: String,
    pub confidence: Confidence,
    pub source: Source,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<Library>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Provider>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<GroupProfile>,
    /// Hand-set group list (not a library default).
    pub hand_set: bool,
    pub evidence: Vec<String>,
    /// Local and remote readings disagreed (local won).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<String>,
}

fn class_of(lib: &Library) -> Class {
    match lib.mlkem {
        Mlkem::Capable => Class::Config,
        Mlkem::NotCapable => Class::Library,
        Mlkem::Unknown => Class::Unknown,
    }
}

/// Remote inference for a non-PQ origin: provider, then a library named by the `Server` header,
/// then the group profile, then stack hints. `cause` is the scan cause code.
pub fn infer(cause: &str, server: Option<&str>, stack: Option<&str>, profile: Option<&GroupProfile>) -> Remedy {
    let mut evidence = Vec::new();
    let mk = |class: Class, confidence: Confidence, library: Option<Library>, provider: Option<Provider>, hand_set: bool, evidence: Vec<String>| Remedy {
        class,
        subcause: class.subcause().into(),
        confidence,
        source: Source::Remote,
        library,
        provider,
        profile: profile.cloned(),
        hand_set,
        evidence,
        conflict: None,
    };
    let read = profile.map(read_profile);
    let hand_set = read.as_ref().is_some_and(|r| !r.3);
    if let Some((_, _, e, _)) = &read {
        evidence.push(e.clone());
    }

    if let Some(p) = provider_of(server) {
        evidence.insert(0, format!("Server header \"{}\": {} terminates TLS.", server.unwrap_or_default().trim(), p.name));
        return mk(Class::Provider, Confidence::High, None, Some(p), hand_set, evidence);
    }
    // The pre-standard Kyber draft and nothing final: the library predates ML-KEM.
    if cause == "kyber-draft-only" {
        evidence.insert(0, "Speaks only X25519Kyber768Draft00, so its TLS library predates final ML-KEM (e.g. Go 1.23, older BoringSSL).".into());
        return mk(Class::Library, Confidence::High, None, None, hand_set, evidence);
    }
    if let Some((lib, conf, e)) = from_header(server) {
        evidence.insert(0, e);
        let class = class_of(&lib);
        // A library that has ML-KEM, answering with exactly X25519, P-256, P-384: not its default,
        // so a hand-set list — the one old config templates carry.
        if class == Class::Config && copied_template(profile, cause) {
            evidence.push(format!("X25519, P-256 and P-384 and nothing else, with X25519 preferred, on a library that has ML-KEM: probably a curve list copied from an old Mozilla (or similar) config template (X25519:prime256v1:secp384r1), in {}.", curve_directive(stack)));
            return mk(class, conf, Some(lib), None, true, evidence);
        }
        return mk(class, conf, Some(lib), None, hand_set, evidence);
    }
    if let Some((Some(lib), conf, _, true)) = &read {
        if lib.mlkem == Mlkem::NotCapable && cause != "tls12-only" {
            return mk(Class::Library, *conf, Some(lib.clone()), None, false, evidence);
        }
    }
    match stack {
        Some("iis") | Some("dotnet") if read.as_ref().is_some_and(|r| r.2.contains("Schannel")) || read.is_none() => {
            evidence.push("Windows Schannel (IIS / Kestrel on Windows): Server 2022 has no ML-KEM; Server 2025 and Windows 11 24H2+ have the hybrids but off by default (ECC Curve Order policy).".into());
            return mk(Class::Unknown, Confidence::Medium, Some(Library { family: "schannel".into(), version: None, mlkem: Mlkem::Unknown }), None, hand_set, evidence);
        }
        Some("caddy") => {
            evidence.push("Caddy 2.10+ (built on Go 1.24) offers X25519MLKEM768 by default, so a non-PQ Caddy is most likely older.".into());
            return mk(Class::Library, Confidence::Medium, Some(Library { family: "go".into(), version: Some("<1.24 (Caddy <2.10)".into()), mlkem: Mlkem::NotCapable }), None, hand_set, evidence);
        }
        _ => {}
    }
    if evidence.is_empty() {
        evidence.push("No header naming the software and no group profile: nothing to go on from outside.".into());
    }
    let lib = read.and_then(|r| r.0);
    mk(Class::Unknown, Confidence::Low, lib, None, hand_set, evidence)
}

/// Local readings override the remote guess.
pub fn with_local(mut remote: Remedy, local: &[LocalReading]) -> Remedy {
    let Some(r) = local.iter().find(|r| r.library.as_ref().is_some_and(|l| l.mlkem != Mlkem::Unknown)) else {
        return remote;
    };
    let lib = r.library.clone().unwrap();
    let class = class_of(&lib);
    if remote.class != class && remote.class != Class::Unknown {
        remote.conflict = Some(format!("From outside it looked like {}, but {} here says {} — usually something else (a load balancer or proxy) terminates TLS in front of this server.", remote.subcause, r.program, lib.display()));
    }
    remote.evidence.insert(0, format!("Local: {} ({}).", r.evidence, lib.display()));
    remote.class = class;
    remote.subcause = class.subcause().into();
    remote.library = Some(lib);
    remote.confidence = Confidence::High;
    remote.source = Source::Local;
    remote
}

// ── The Server header ──────────────────────────────────────────────────────────────────────────

/// A library read from the `Server` header: an explicit `OpenSSL/x.y.z` token (high), or a distro
/// package version that pins the release and so its OpenSSL (medium — the header can be stale or
/// set by a proxy). Tables: `lab/fingerprint/SOURCES.md` ("Distro packages").
pub fn from_header(server: Option<&str>) -> Option<(Library, Confidence, String)> {
    let server = server?;
    if let Some(l) = library_in(server) {
        return Some((l, Confidence::High, format!("Server header names {}", server.trim())));
    }
    let lower = server.to_ascii_lowercase();
    let version_after = |prefix: &str| lower.split(prefix).nth(1).and_then(|v| v.split(|c: char| c.is_whitespace() || c == '(').next()).map(str::to_string);
    // (package version, release, OpenSSL as shipped)
    const NGINX_UBUNTU: [(&str, &str, &str); 6] = [
        ("1.17.10", "Ubuntu 20.04", "1.1.1f"),
        ("1.18.0", "Ubuntu 20.04 or 22.04", "1.1.1f–3.0.2"),
        ("1.24.0", "Ubuntu 24.04", "3.0.13"),
        ("1.26.3", "Ubuntu 25.04", "3.4.1"),
        ("1.28.0", "Ubuntu 25.10", "3.5.3"),
        ("1.28.3", "Ubuntu 26.04", "3.5.5"),
    ];
    const NGINX_DEBIAN: [(&str, &str, &str); 3] = [("1.18.0", "Debian 11", "1.1.1"), ("1.22.1", "Debian 12", "3.0"), ("1.26.3", "Debian 13", "3.5")];
    const APACHE_UBUNTU: [(&str, &str, &str); 6] = [
        ("2.4.41", "Ubuntu 20.04", "1.1.1f"),
        ("2.4.52", "Ubuntu 22.04", "3.0.2"),
        ("2.4.58", "Ubuntu 24.04", "3.0.13"),
        ("2.4.63", "Ubuntu 25.04", "3.4.1"),
        ("2.4.64", "Ubuntu 25.10", "3.5.3"),
        ("2.4.66", "Ubuntu 26.04", "3.5.5"),
    ];
    // Debian security updates move apache2's version; only versions that one release alone ever
    // shipped are listed (2.4.68 is in both 12 and 13, so it isn't).
    const APACHE_DEBIAN: [(&str, &str, &str); 4] = [("2.4.48", "Debian 11", "1.1.1"), ("2.4.62", "Debian 11", "1.1.1"), ("2.4.57", "Debian 12", "3.0"), ("2.4.65", "Debian 13", "3.5")];
    let table: &[(&str, &str, &str)] = match (lower.contains("(ubuntu)"), lower.contains("(debian)"), lower.starts_with("nginx/"), lower.starts_with("apache/")) {
        (true, _, true, _) => &NGINX_UBUNTU,
        (_, true, true, _) => &NGINX_DEBIAN,
        (true, _, _, true) => &APACHE_UBUNTU,
        (_, true, _, true) => &APACHE_DEBIAN,
        _ => return None,
    };
    let v = version_after(if lower.starts_with("nginx/") { "nginx/" } else { "apache/" })?;
    let (_, release, ossl) = table.iter().find(|(pkg, _, _)| *pkg == v)?;
    // A range ("1.1.1f–3.0.2") is judged by its newest end.
    let newest = ossl.rsplit('–').next().unwrap_or(ossl);
    let mut lib = Library::new("openssl", Some(newest));
    lib.version = Some(ossl.to_string());
    Some((lib, Confidence::Medium, format!("{} is {release}'s package, which ships OpenSSL {ossl}", server.trim())))
}

// ── Providers and appliances ────────────────────────────────────────────────────────────────────

/// A managed product in front of (or instead of) the origin's own TLS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Provider {
    pub name: String,
    /// The product can do X25519MLKEM768 today (so the fix is a setting or an upgrade on it).
    pub supports_pq: Option<bool>,
    /// What to do, specific to the product.
    pub fix: String,
    pub snippet: Option<String>,
}

/// The provider behind a `Server` header, if it names one. Facts and sources:
/// `lab/fingerprint/SOURCES.md` ("Managed products").
pub fn provider_of(server: Option<&str>) -> Option<Provider> {
    let s = server?.to_ascii_lowercase();
    let p = |name: &str, supports_pq: Option<bool>, fix: &str, snippet: Option<&str>| Some(Provider { name: name.into(), supports_pq, fix: fix.into(), snippet: snippet.map(str::to_string) });
    if s.starts_with("awselb") {
        return p(
            "AWS Elastic Load Balancing",
            Some(true),
            "Switch the HTTPS/TLS listener to a post-quantum security policy. The console's default is already one; listeners made with the CLI, CloudFormation or CDK default to ELBSecurityPolicy-2016-08, which isn't. (Classic Load Balancers have no PQ policy: move to an ALB/NLB.)",
            Some("aws elbv2 modify-listener --listener-arn <arn> --ssl-policy ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"),
        );
    }
    if s.starts_with("bigip") || s.contains("big-ip") {
        return p(
            "F5 BIG-IP",
            Some(true),
            "BIG-IP 17.5.1 or newer offers X25519MLKEM768 (TLS 1.3) through a cipher rule's DH groups; older versions need the upgrade first. Put the rule in a cipher group and set it on the client SSL profile.",
            Some("tmsh create ltm cipher rule PQC cipher DEFAULT dh-groups X25519MLKEM768:DEFAULT signature-algorithms DEFAULT\ntmsh create ltm cipher group PQC allow add { PQC }\ntmsh modify ltm profile client-ssl <profile> cipher-group PQC ciphers none"),
        );
    }
    if s.starts_with("envoy") || s.starts_with("istio-envoy") {
        return p(
            "Envoy",
            Some(true),
            "Envoy 1.40 (2026-10-13) and later offer X25519MLKEM768 by default; before that the default was X25519:P-256. Upgrade, or set ecdh_curves on the listener's TLS context. (Istio: the mesh's ingress gateway Envoy.)",
            Some("common_tls_context:\n  tls_params:\n    ecdh_curves: [X25519MLKEM768, X25519, P-256]"),
        );
    }
    let ask = |name: &str| p(name, None, &format!("{name} terminates TLS here, so the fix is theirs: ask {name} for X25519MLKEM768 (hybrid ML-KEM) support, or move this host behind a CDN or tunnel that offers it."), None);
    for (needle, name) in [
        ("microsoft-azure-application-gateway", "Azure Application Gateway"),
        ("qrator", "Qrator"),
        ("ddos-guard", "DDoS-Guard"),
        ("arvancloud", "ArvanCloud"),
        ("netlify", "Netlify"),
        ("heroku", "Heroku"),
        ("tencentedgeone", "Tencent EdgeOne"),
        ("sfdcedge", "Salesforce"),
        ("volt-adc", "F5 Distributed Cloud"),
        ("urllo", "urllo"),
    ] {
        if s.contains(needle) {
            return ask(name);
        }
    }
    None
}

/// The provider behind an origin *hostname* (a DNS record's target, e.g. `old-shop.herokuapp.com`):
/// for Cloudflare origins there's no Server header to read, but the record names the platform.
pub fn provider_of_host(host: &str) -> Option<Provider> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let ends = |s: &str| h == s || h.ends_with(&format!(".{s}"));
    if ends("elb.amazonaws.com") {
        return provider_of(Some("awselb/2.0"));
    }
    let ask = |name: &str, what: &str| Some(Provider { name: name.into(), supports_pq: None, fix: format!("{name} terminates TLS for {what}, so the fix is theirs: ask {name} for X25519MLKEM768 (hybrid ML-KEM), or serve the site from somewhere that has it."), snippet: None });
    for (suffix, name, what) in [
        ("herokuapp.com", "Heroku", "*.herokuapp.com apps"),
        ("herokudns.com", "Heroku", "custom domains on Heroku"),
        ("azurewebsites.net", "Azure App Service", "*.azurewebsites.net"),
        ("cloudapp.azure.com", "Azure", "*.cloudapp.azure.com"),
        ("netlify.app", "Netlify", "*.netlify.app"),
        ("onrender.com", "Render", "*.onrender.com"),
        ("fly.dev", "Fly.io", "*.fly.dev"),
        ("github.io", "GitHub Pages", "*.github.io"),
        ("myshopify.com", "Shopify", "*.myshopify.com"),
        ("wpengine.com", "WP Engine", "WP Engine sites"),
        ("wpenginepowered.com", "WP Engine", "WP Engine sites"),
        ("pantheonsite.io", "Pantheon", "Pantheon sites"),
        ("ghost.io", "Ghost(Pro)", "*.ghost.io"),
        ("squarespace.com", "Squarespace", "Squarespace sites"),
    ] {
        if ends(suffix) {
            return ask(name, what);
        }
    }
    None
}

/// An origin hostname that names a provider overrides the remote guess (the platform terminates
/// TLS, whatever library it runs).
pub fn with_origin_provider(mut m: Remedy, origin_host: &str) -> Remedy {
    let Some(p) = provider_of_host(origin_host) else {
        return m;
    };
    if m.source == Source::Local {
        return m;
    }
    m.evidence.insert(0, format!("The origin is {origin_host}: {} terminates TLS there.", p.name));
    m.class = Class::Provider;
    m.subcause = Class::Provider.subcause().into();
    m.confidence = Confidence::High;
    m.library = None;
    m.provider = Some(p);
    m
}

// ── Local: version strings from the server's own binaries ──────────────────────────────────────

/// One local reading: which program said what.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LocalReading {
    /// nginx, apache, haproxy, caddy, node, openssl, windows, java.
    pub program: String,
    /// The program's own version, when it printed one.
    pub version: Option<String>,
    pub library: Option<Library>,
    /// The line(s) the reading came from.
    pub evidence: String,
}

/// "OpenSSL 3.0.13 30 Jan 2024" / "LibreSSL 3.8.2" / "BoringSSL" / "AWS-LC 1.39.0" anywhere in
/// a line → the library. Prefers a "running with" / "Library:" version over the build-time one.
pub fn library_in(text: &str) -> Option<Library> {
    // Where the runtime version is named, it wins over the build-time one.
    for key in ["running with ", "Running on OpenSSL version : ", "Library: "] {
        if let Some(i) = text.find(key) {
            if let Some(l) = library_in_plain(&text[i + key.len()..]) {
                return Some(l);
            }
        }
    }
    library_in_plain(text)
}

fn library_in_plain(text: &str) -> Option<Library> {
    let words: Vec<&str> = text.split_whitespace().collect();
    for (i, w) in words.iter().enumerate() {
        let w = w.trim_matches(|c: char| c == '(' || c == ')' || c == ';' || c == ',');
        let next = words.get(i + 1).map(|n| n.trim_matches(|c: char| c == '(' || c == ')' || c == ';' || c == ','));
        let lower = w.to_ascii_lowercase();
        let versioned = |family: &str| next.filter(|n| parse_version(n).is_some()).map(|n| Library::new(family, Some(n)));
        match lower.as_str() {
            "aws-lc" => return Some(versioned("aws-lc").unwrap_or_else(|| Library::new("aws-lc", None))),
            "boringssl" => return Some(Library::new("boringssl", None)),
            "libressl" => return Some(versioned("libressl").unwrap_or_else(|| Library::new("libressl", None))),
            "openssl" => {
                // "OpenSSL 1.1.1 (compatible; AWS-LC 1.39.0)": the real library is in the brackets.
                if let Some(rest) = text.split("compatible;").nth(1) {
                    if let Some(l) = library_in_plain(rest) {
                        return Some(l);
                    }
                }
                if let Some(l) = versioned("openssl") {
                    return Some(l);
                }
            }
            _ => {
                // "OpenSSL/3.0.13" (Apache's Server header style).
                if let Some(v) = lower.strip_prefix("openssl/") {
                    if parse_version(v).is_some() {
                        return Some(Library::new("openssl", Some(&w[8..])));
                    }
                }
            }
        }
    }
    None
}

/// `nginx -V` (it prints to stderr): "nginx version: nginx/1.24.0 (Ubuntu)" then "built with
/// OpenSSL 3.0.13 30 Jan 2024", maybe "(running with OpenSSL 3.0.15 …)".
pub fn parse_nginx_v(out: &str) -> Option<LocalReading> {
    let version = out.lines().find_map(|l| l.split("nginx/").nth(1)).map(|v| v.split_whitespace().next().unwrap_or("").to_string());
    let line = out.lines().find(|l| l.trim_start().starts_with("built with") && !l.contains("built with gcc") && !l.contains("built by"))?;
    Some(LocalReading { program: "nginx".into(), version, library: library_in(line), evidence: line.trim().into() })
}

/// `haproxy -vv`: "Built with OpenSSL version : …" and "Running on OpenSSL version : …".
pub fn parse_haproxy_vv(out: &str) -> Option<LocalReading> {
    let version = out.lines().find_map(|l| l.strip_prefix("HAProxy version ")).map(|v| v.split_whitespace().next().unwrap_or("").to_string());
    // "Running on OpenSSL version :" up to 3.x; "Running on SSL library version :" in newer releases.
    let starts = |l: &str, w: &str| ["OpenSSL", "SSL library"].iter().any(|lib| l.trim_start().starts_with(&format!("{w} {lib} version")));
    let running = out.lines().find(|l| starts(l, "Running on"));
    let built = out.lines().find(|l| starts(l, "Built with"));
    let line = running.or(built)?;
    let lib = line.split(':').nth(1).and_then(library_in_plain);
    Some(LocalReading { program: "haproxy".into(), version, library: lib, evidence: line.trim().into() })
}

/// `openssl version`: "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)".
pub fn parse_openssl_version(out: &str) -> Option<LocalReading> {
    let line = out.lines().find(|l| !l.trim().is_empty())?;
    let library = library_in(line)?;
    Some(LocalReading { program: "openssl".into(), version: library.version.clone(), library: Some(library), evidence: line.trim().into() })
}

/// `node -p process.versions.openssl`: "3.0.15+quic", "3.5.5".
pub fn parse_node_openssl(out: &str) -> Option<LocalReading> {
    let v = out.trim().split('+').next()?.to_string();
    parse_version(&v)?;
    Some(LocalReading { program: "node".into(), version: None, library: Some(Library::new("openssl", Some(&v))), evidence: format!("process.versions.openssl = {}", out.trim()) })
}

/// `caddy build-info` (first lines "go\tgo1.23.4" and "path\tgithub.com/caddyserver/caddy/v2/…")
/// or `caddy version` ("v2.8.4 h1:…") — Caddy's TLS is Go's, so the Go version decides.
pub fn parse_caddy(build_info: &str, version: &str) -> Option<LocalReading> {
    let go = build_info.lines().find_map(|l| {
        let mut p = l.split_whitespace();
        (p.next() == Some("go")).then(|| p.next()).flatten()
    });
    let caddy = version.split_whitespace().next().filter(|v| v.starts_with('v')).map(str::to_string);
    if go.is_none() && caddy.is_none() {
        return None;
    }
    let library = go.map(|g| Library::new("go", Some(g.trim_start_matches("go"))));
    Some(LocalReading { program: "caddy".into(), version: caddy, library, evidence: go.map(|g| format!("built with {g}")).unwrap_or_else(|| version.trim().into()) })
}

/// `apache2 -v` / `httpd -v`: "Server version: Apache/2.4.58 (Ubuntu)". mod_ssl uses the system
/// OpenSSL, so pair it with `openssl version`.
pub fn parse_apache_v(out: &str, openssl: Option<&LocalReading>) -> Option<LocalReading> {
    let line = out.lines().find(|l| l.contains("Apache/"))?;
    let version = line.split("Apache/").nth(1).map(|v| v.split_whitespace().next().unwrap_or("").to_string());
    Some(LocalReading {
        program: "apache".into(),
        version,
        library: openssl.and_then(|o| o.library.clone()),
        evidence: match openssl {
            Some(o) => format!("{} · {}", line.trim(), o.evidence),
            None => line.trim().into(),
        },
    })
}

/// Runs a program with a 2-second limit; its stdout + stderr, or None if it isn't there.
pub(crate) fn run(program: &str, args: &[&str]) -> Option<String> {
    use std::process::{Command, Stdio};
    let mut child = Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().ok()?;
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() < std::time::Duration::from_secs(2) => std::thread::sleep(std::time::Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let out = child.wait_with_output().ok()?;
    Some(format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// Every local reading we can take: read-only version commands, 2 s each, nothing else touched.
pub fn collect_local() -> Vec<LocalReading> {
    let mut out = Vec::new();
    if let Some(r) = run("nginx", &["-V"]).as_deref().and_then(parse_nginx_v) {
        out.push(r);
    }
    if let Some(r) = run("haproxy", &["-vv"]).as_deref().and_then(parse_haproxy_vv) {
        out.push(r);
    }
    let openssl = run("openssl", &["version"]).as_deref().and_then(parse_openssl_version);
    for bin in ["apache2", "httpd"] {
        if let Some(r) = run(bin, &["-v"]).as_deref().and_then(|o| parse_apache_v(o, openssl.as_ref())) {
            out.push(r);
            break;
        }
    }
    if let (Some(b), v) = (run("caddy", &["build-info"]), run("caddy", &["version"]).unwrap_or_default()) {
        if let Some(r) = parse_caddy(&b, &v) {
            out.push(r);
        }
    }
    if let Some(r) = run("node", &["-p", "process.versions.openssl"]).as_deref().and_then(parse_node_openssl) {
        out.push(r);
    }
    // The system OpenSSL last: a server reading above is about the server itself.
    if let Some(o) = openssl {
        out.push(o);
    }
    // The release (and the OpenSSL it ships), after everything read from a binary.
    if let Some(os) = crate::distro::this_machine().and_then(|s| s.os.as_ref()) {
        out.push(crate::distro::os_reading(os));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse() {
        assert_eq!(parse_version("3.0.13"), Some((3, 0, 13)));
        assert_eq!(parse_version("1.1.1k"), Some((1, 1, 1)));
        assert_eq!(parse_version("go1.23.4"), Some((1, 23, 4)));
        assert_eq!(parse_version("v2.8.4"), Some((2, 8, 4)));
        assert_eq!(parse_version("3.5"), Some((3, 5, 0)));
        assert_eq!(parse_version("30"), None);
        assert_eq!(parse_version("Jan"), None);
    }

    #[test]
    fn capability_thresholds() {
        assert_eq!(capability("openssl", Some("3.4.1")), Mlkem::NotCapable);
        assert_eq!(capability("openssl", Some("3.5.0")), Mlkem::Capable);
        assert_eq!(capability("openssl", Some("1.1.1w")), Mlkem::NotCapable);
        assert_eq!(capability("go", Some("1.23.9")), Mlkem::NotCapable);
        assert_eq!(capability("go", Some("1.24.0")), Mlkem::Capable);
        assert_eq!(capability("openssl", None), Mlkem::Unknown);
    }

    #[test]
    fn nginx_built_and_running() {
        let r = parse_nginx_v("nginx version: nginx/1.24.0 (Ubuntu)\nbuilt with OpenSSL 3.0.13 30 Jan 2024\nTLS SNI support enabled\nconfigure arguments: --with-cc-opt=...").unwrap();
        assert_eq!(r.version.as_deref(), Some("1.24.0"));
        assert_eq!(r.library, Some(Library { family: "openssl".into(), version: Some("3.0.13".into()), mlkem: Mlkem::NotCapable }));
        let r = parse_nginx_v("nginx version: nginx/1.26.2\nbuilt by gcc 12.2.0\nbuilt with OpenSSL 3.0.11 19 Sep 2023 (running with OpenSSL 3.5.1 1 Jul 2025)\n").unwrap();
        assert_eq!(r.library.unwrap().version.as_deref(), Some("3.5.1"));
        let r = parse_nginx_v("nginx version: nginx/1.25.5\nbuilt with BoringSSL\n").unwrap();
        assert_eq!(r.library.unwrap().family, "boringssl");
    }

    #[test]
    fn haproxy_prefers_running_and_reads_aws_lc() {
        let out = "HAProxy version 2.8.5-1ubuntu3 2024/04/01 - https://haproxy.org/\nBuilt with OpenSSL version : OpenSSL 3.0.13 30 Jan 2024\nRunning on OpenSSL version : OpenSSL 3.0.13 30 Jan 2024\n";
        let r = parse_haproxy_vv(out).unwrap();
        assert_eq!((r.version.as_deref(), r.library.unwrap().version.as_deref()), (Some("2.8.5-1ubuntu3"), Some("3.0.13")));
        let out = "HAProxy version 3.2.0\nBuilt with OpenSSL version : OpenSSL 1.1.1 (compatible; AWS-LC 1.49.1)\nRunning on OpenSSL version : AWS-LC 1.49.1\n";
        let l = parse_haproxy_vv(out).unwrap().library.unwrap();
        assert_eq!((l.family.as_str(), l.version.as_deref()), ("aws-lc", Some("1.49.1")));
        // HAProxy 3.4 says "SSL library" (seen on 3.4.9-1, Debian).
        let out = "HAProxy version 3.4.9-1 2026/11/26 - https://haproxy.org/
Built with SSL library version : OpenSSL 3.6.5 29 Sep 2026
Running on SSL library version : OpenSSL 3.6.5 29 Sep 2026
SSL library supports TLS extensions : yes
";
        let r = parse_haproxy_vv(out).unwrap();
        assert!(r.evidence.starts_with("Running on SSL library version"), "{}", r.evidence);
        let l = r.library.unwrap();
        assert_eq!((r.version.as_deref(), l.family.as_str(), l.version.as_deref()), (Some("3.4.9-1"), "openssl", Some("3.6.5")));
    }

    #[test]
    fn openssl_node_caddy_apache() {
        let o = parse_openssl_version("OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.15 3 Sep 2024)\n").unwrap();
        assert_eq!(o.library.as_ref().unwrap().version.as_deref(), Some("3.0.15"));
        assert_eq!(parse_openssl_version("LibreSSL 3.3.6\n").unwrap().library.unwrap().family, "libressl");
        assert_eq!(parse_node_openssl("3.0.15+quic\n").unwrap().library.unwrap().version.as_deref(), Some("3.0.15"));
        assert!(parse_node_openssl("undefined").is_none());
        let c = parse_caddy("go\tgo1.23.4\npath\tgithub.com/caddyserver/caddy/v2/cmd/caddy\n", "v2.8.4 h1:abc=\n").unwrap();
        assert_eq!(c.library.unwrap().mlkem, Mlkem::NotCapable);
        let a = parse_apache_v("Server version: Apache/2.4.58 (Ubuntu)\nServer built:   2024-04-01\n", Some(&o)).unwrap();
        assert_eq!((a.version.as_deref(), a.library.unwrap().version.as_deref()), (Some("2.4.58"), Some("3.0.15")));
    }

    #[test]
    fn server_header_openssl() {
        let l = library_in("Apache/2.4.62 (Amazon Linux) OpenSSL/3.0.8").unwrap();
        assert_eq!((l.family.as_str(), l.version.as_deref(), l.mlkem), ("openssl", Some("3.0.8"), Mlkem::NotCapable));
        assert_eq!(library_in("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/7.4").unwrap().version.as_deref(), Some("1.0.2k-fips"));
        assert!(library_in("nginx/1.24.0 (Ubuntu)").is_none());
    }

    fn profile(accepted: &[u16]) -> GroupProfile {
        let hrr = |g: u16| crate::Reply::Hello { hrr: true, version: crate::TLS13, cipher: 0x1301, group: Some(g), extensions: vec![43, 51] };
        let replies: Vec<(u16, crate::Reply)> = PROFILE_GROUPS.iter().map(|g| (*g, if accepted.contains(g) { hrr(*g) } else { crate::Reply::Alert { level: 2, description: 40 } })).collect();
        GroupProfile::from_replies(&replies)
    }

    use crate::{SECP256R1 as P256, SECP384R1 as P384, X25519 as X};

    #[test]
    fn profiles_from_the_calibration_table() {
        // Rows of lab/fingerprint/CALIBRATION.md.
        let ossl30 = read_profile(&profile(&[X, P256, P384, SECP521R1, X448, FFDHE2048]));
        assert_eq!((ossl30.0.unwrap().mlkem, ossl30.1, ossl30.3), (Mlkem::NotCapable, Confidence::High, true));
        let go = read_profile(&profile(&[X, P256, P384, SECP521R1]));
        assert_eq!((go.0.unwrap().family.as_str(), go.3), ("go", true));
        let ossl111 = read_profile(&profile(&[X, P256, P384, SECP521R1, X448]));
        assert_eq!(ossl111.0.unwrap().version.as_deref(), Some("1.1.1"));
        // Hand-set lists: not a default, library unknown.
        for set in [&[X, P256][..], &[P256, P384], &[P256], &[X]] {
            let r = read_profile(&profile(set));
            assert!(!r.3 && r.1 == Confidence::Low, "{set:?}");
            assert!(r.0.is_none_or_unknown());
        }
        // Silent probes make it low confidence.
        let mut p = profile(&[X, P256, P384, SECP521R1, X448, FFDHE2048]);
        p.silent.push("X448".into());
        assert_eq!(read_profile(&p).1, Confidence::Low);
    }

    trait UnknownLib {
        fn is_none_or_unknown(&self) -> bool;
    }
    impl UnknownLib for Option<Library> {
        fn is_none_or_unknown(&self) -> bool {
            self.as_ref().is_none_or(|l| l.mlkem == Mlkem::Unknown)
        }
    }

    #[test]
    fn infer_orders_its_evidence() {
        // A provider beats everything.
        let r = infer("no-mlkem", Some("awselb/2.0"), Some("aws"), Some(&profile(&[X, P256])));
        assert_eq!((r.class, r.provider.as_ref().unwrap().supports_pq), (Class::Provider, Some(true)));
        // A header naming OpenSSL 3.0.
        let r = infer("no-mlkem", Some("Apache/2.4.62 (Amazon Linux) OpenSSL/3.0.8"), Some("apache"), Some(&profile(&[X, P256])));
        assert_eq!((r.class, r.confidence, r.hand_set), (Class::Library, Confidence::High, true));
        // Ubuntu 25.10's nginx ships OpenSSL 3.5.3, so a hand-set list is the whole story.
        let r = infer("pinned-nist", Some("nginx/1.28.0 (Ubuntu)"), Some("nginx"), Some(&profile(&[P256, P384])));
        assert_eq!((r.class, r.confidence), (Class::Config, Confidence::Medium));
        // OpenSSL 3.0's default list and no header: the library.
        let r = infer("no-mlkem", None, None, Some(&profile(&[X, P256, P384, SECP521R1, X448, FFDHE2048])));
        assert_eq!((r.class, r.confidence), (Class::Library, Confidence::High));
        // A hand-set list and nothing else: unknown, flagged.
        let r = infer("no-mlkem", Some("nginx"), Some("nginx"), Some(&profile(&[X, P256])));
        assert_eq!((r.class, r.hand_set), (Class::Unknown, true));
        // The Kyber draft only: the library is too old.
        assert_eq!(infer("kyber-draft-only", None, None, None).class, Class::Library);
        // IIS: Schannel, unknown but explained.
        let r = infer("no-mlkem", Some("Microsoft-IIS/10.0"), Some("iis"), Some(&profile(&[X, P256, P384])));
        assert!(r.class == Class::Unknown && r.evidence.iter().any(|e| e.contains("Server 2025")));
        // Nothing at all.
        assert_eq!(infer("no-mlkem", None, None, None).class, Class::Unknown);
    }

    #[test]
    fn local_wins_and_notes_a_conflict() {
        let remote = infer("no-mlkem", None, None, Some(&profile(&[X, P256, P384, SECP521R1, X448, FFDHE2048])));
        let local = vec![parse_nginx_v("nginx version: nginx/1.28.0\nbuilt with OpenSSL 3.5.3 16 Sep 2025\n").unwrap()];
        let r = with_local(remote, &local);
        assert_eq!((r.class, r.source, r.confidence), (Class::Config, Source::Local, Confidence::High));
        assert!(r.conflict.unwrap().contains("load balancer"));
        // No usable local reading: the remote verdict stands.
        let remote = infer("no-mlkem", None, None, None);
        assert_eq!(with_local(remote.clone(), &[]), remote);
    }

    #[test]
    fn headers_map_to_releases() {
        assert_eq!(from_header(Some("nginx/1.24.0 (Ubuntu)")).unwrap().0.mlkem, Mlkem::NotCapable);
        assert_eq!(from_header(Some("nginx/1.26.3 (Debian)")).unwrap().0.mlkem, Mlkem::Capable);
        assert_eq!(from_header(Some("nginx/1.26.3 (Ubuntu)")).unwrap().0.mlkem, Mlkem::NotCapable);
        assert_eq!(from_header(Some("Apache/2.4.66 (Ubuntu)")).unwrap().0.mlkem, Mlkem::Capable);
        // Shipped by both Debian 12 and 13: no guess.
        assert!(from_header(Some("Apache/2.4.68 (Debian)")).is_none());
        assert!(from_header(Some("nginx")).is_none());
        let (l, _, e) = from_header(Some("nginx/1.18.0 (Ubuntu)")).unwrap();
        assert_eq!((l.mlkem, l.version.as_deref()), (Mlkem::NotCapable, Some("1.1.1f–3.0.2")));
        assert!(e.contains("20.04 or 22.04"));
    }

    #[test]
    fn providers() {
        assert_eq!(provider_of(Some("BigIP")).unwrap().name, "F5 BIG-IP");
        assert!(provider_of(Some("istio-envoy")).unwrap().snippet.unwrap().contains("X25519MLKEM768"));
        assert_eq!(provider_of(Some("ddos-guard")).unwrap().supports_pq, None);
        assert!(provider_of(Some("nginx")).is_none() && provider_of(None).is_none());
    }

    #[test]
    fn origin_hostnames_name_the_provider() {
        assert_eq!(provider_of_host("old-shop.herokuapp.com").unwrap().name, "Heroku");
        assert_eq!(provider_of_host("my-lb-123.us-east-1.elb.amazonaws.com.").unwrap().supports_pq, Some(true));
        assert!(provider_of_host("203.0.113.5").is_none() && provider_of_host("notherokuapp.com").is_none());
        // It overrides a remote library guess, but never a local reading.
        let remote = infer("no-mlkem", None, None, Some(&profile(&[X, P256, P384, SECP521R1, X448, FFDHE2048])));
        let m = with_origin_provider(remote, "old-shop.herokuapp.com");
        assert_eq!((m.class, m.provider.as_ref().unwrap().name.as_str()), (Class::Provider, "Heroku"));
        assert!(m.evidence[0].contains("old-shop.herokuapp.com"));
        let mut local = infer("no-mlkem", None, None, None);
        local.source = Source::Local;
        assert_eq!(with_origin_provider(local, "a.herokuapp.com").class, Class::Unknown);
    }

    #[test]
    fn remote_template_curve_list() {
        // OpenSSL 3.5 by the header, exactly X25519/P-256/P-384: a copied template, named per stack.
        let r = infer("no-mlkem", Some("nginx/1.28.0 (Ubuntu)"), Some("nginx"), Some(&profile(&[X, P256, P384])));
        assert_eq!((r.class, r.hand_set), (Class::Config, true));
        assert!(r.evidence.iter().any(|e| e.contains("copied from an old Mozilla") && e.contains("ssl_ecdh_curve")), "{:?}", r.evidence);
        let r = infer("no-mlkem", Some("Apache/2.4.66 (Ubuntu)"), Some("apache"), Some(&profile(&[X, P256, P384])));
        assert!(r.evidence.iter().any(|e| e.contains("SSLOpenSSLConfCmd")));
        // P-curves preferred (pinned-nist), another set, or a library without ML-KEM: not the template.
        assert!(!infer("pinned-nist", Some("nginx/1.28.0 (Ubuntu)"), Some("nginx"), Some(&profile(&[X, P256, P384]))).evidence.iter().any(|e| e.contains("Mozilla")));
        assert!(!infer("no-mlkem", Some("nginx/1.28.0 (Ubuntu)"), Some("nginx"), Some(&profile(&[X, P256]))).evidence.iter().any(|e| e.contains("Mozilla")));
        let r = infer("no-mlkem", Some("nginx/1.24.0 (Ubuntu)"), Some("nginx"), Some(&profile(&[X, P256, P384])));
        assert!(r.class == Class::Library && !r.evidence.iter().any(|e| e.contains("Mozilla")));
        assert!(copied_template(Some(&profile(&[X, P256, P384])), "no-mlkem") && !copied_template(None, "no-mlkem"));
    }

    #[test]
    fn subcause_codes_round_trip() {
        for c in [Class::Config, Class::Library, Class::Provider, Class::Unknown] {
            assert_eq!(Class::from_subcause(c.subcause()), Some(c));
            assert_eq!(serde_json::to_value(c).unwrap(), c.subcause().trim_start_matches("no-mlkem-"));
        }
    }
}
