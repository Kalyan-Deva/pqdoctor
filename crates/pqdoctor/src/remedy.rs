//! From a fingerprint verdict to one recommended fix (and its fallbacks).
//!
//! | Class | Recommended | Automatic? |
//! |---|---|---|
//! | config | the config diff (`pqdoctor fix --config … --apply`) | with explicit approval |
//! | library, tls12-only | a PQ sidecar: cloudflared where it fits, else `pqdoctor proxy` (Caddy 2.10+ as a fallback) | with explicit approval |
//! | library | the upgrade path | never — instructions only |
//! | provider | the provider's setting / firmware, or ask them | never |
//! | unknown | run pqdoctor on the origin (`--local`) | — |
//!
//! Every fact behind the upgrade paths and provider steps is in `lab/fingerprint/SOURCES.md`.

use crate::fingerprint::{Class, Library, Remedy, Source};
use serde::Serialize;
use std::net::ToSocketAddrs;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Check {
    pub name: String,
    /// None: not checked (no way to tell from here).
    pub ok: Option<bool>,
    pub detail: String,
}

/// Can cloudflared front this host? All four must hold; an unknown one is reported, not assumed.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Eligibility {
    pub checks: Vec<Check>,
    pub cloudflared: bool,
}

/// What we know about the host when choosing a sidecar.
#[derive(Debug, Clone, Default)]
pub struct Context {
    pub host: String,
    pub port: u16,
    /// The hostname is in a Cloudflare zone the user can manage (Flarebox knows from the token;
    /// the CLI from `--cloudflare-zone`).
    pub cloudflare_zone: Option<bool>,
    /// STARTTLS or a non-HTTP port: a tunnel carries HTTP(S), not SMTP.
    pub starttls: bool,
    pub server_header: Option<String>,
    /// Outbound TCP 7844 to Cloudflare's tunnel edge works from the origin (checked locally).
    pub outbound_7844: Option<bool>,
}

/// A CDN already in front (its own Server header): a tunnel would bypass or fight it.
fn other_cdn(server: Option<&str>) -> Option<&'static str> {
    let s = server?.to_ascii_lowercase();
    [("akamai", "Akamai"), ("cloudfront", "CloudFront"), ("fastly", "Fastly"), ("varnish", "a Varnish cache (often Fastly)"), ("qrator", "Qrator"), ("ddos-guard", "DDoS-Guard"), ("arvancloud", "ArvanCloud"), ("tencentedgeone", "Tencent EdgeOne")].iter().find(|(n, _)| s.contains(n)).map(|(_, name)| *name)
}

pub fn eligibility(c: &Context) -> Eligibility {
    let mut checks = Vec::new();
    checks.push(Check {
        name: "cloudflare-zone".into(),
        ok: c.cloudflare_zone,
        detail: match c.cloudflare_zone {
            Some(true) => format!("{} is in a Cloudflare zone you manage", c.host),
            Some(false) => format!("{} isn't in a Cloudflare zone you manage — a tunnel needs one (adding the zone moves its DNS to Cloudflare)", c.host),
            None => "not known from here (Flarebox checks it with your API token; on the CLI, say --cloudflare-zone)".into(),
        },
    });
    let http = !c.starttls && matches!(c.port, 443 | 8443 | 80 | 8080);
    checks.push(Check { name: "http".into(), ok: Some(http), detail: if http { "an HTTPS service — a tunnel carries it".into() } else { format!("port {}{} isn't HTTP(S); a tunnel (as a public hostname) carries HTTP", c.port, if c.starttls { " with STARTTLS" } else { "" }) } });
    checks.push(Check {
        name: "outbound-7844".into(),
        ok: c.outbound_7844,
        detail: match c.outbound_7844 {
            Some(true) => "outbound TCP 7844 to Cloudflare's tunnel edge works".into(),
            Some(false) => "outbound TCP 7844 to Cloudflare's tunnel edge is blocked (cloudflared needs it, or 443 with --protocol http2)".into(),
            None => "not checked (run on the origin: pqdoctor sidecar <host> --local)".into(),
        },
    });
    let cdn = other_cdn(c.server_header.as_deref());
    checks.push(Check { name: "no-other-cdn".into(), ok: Some(cdn.is_none()), detail: match cdn { Some(n) => format!("{n} is already in front; fix PQ there instead"), None => "no other CDN in front".into() } });
    let cloudflared = checks.iter().all(|c| c.ok == Some(true));
    Eligibility { checks, cloudflared }
}

/// Outbound TCP 7844 to Cloudflare's tunnel edge (`region1.v2.argotunnel.com`), 3 s.
pub fn outbound_7844() -> bool {
    let Ok(mut addrs) = ("region1.v2.argotunnel.com", 7844).to_socket_addrs() else {
        return false;
    };
    addrs.next().is_some_and(|a| std::net::TcpStream::connect_timeout(&a, Duration::from_secs(3)).is_ok())
}

/// Files to write and commands to run, with the undo.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SidecarPlan {
    /// cloudflared | pqdoctor | caddy
    pub kind: String,
    pub files: Vec<(String, String)>,
    pub steps: Vec<String>,
    pub undo: Vec<String>,
    pub notes: Vec<String>,
}

fn slug(host: &str) -> String {
    host.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect()
}

/// cloudflared in front: the edge reaches this server through the tunnel — post-quantum with
/// `--post-quantum`. `proxied`: the name is already a proxied record in the user's zone (Flarebox's
/// origins), so browsers already get PQ from the edge and the tunnel replaces the edge→origin hop;
/// otherwise the name moves onto Cloudflare's edge.
pub fn cloudflared_plan(host: &str, origin: &str, proxied: bool) -> SidecarPlan {
    let name = format!("pq-{}", slug(host));
    let config = format!(
        "# /etc/cloudflared/config.yml — written by pqdoctor\ntunnel: {name}\ncredentials-file: /etc/cloudflared/<TUNNEL-ID>.json   # printed by `cloudflared tunnel create`\n\ningress:\n  - hostname: {host}\n    service: {origin}\n    originRequest:\n      originServerName: {host}\n  - service: http_status:404\n"
    );
    let first = if proxied {
        format!("Browsers already get X25519MLKEM768 from Cloudflare's edge for {host}; what isn't post-quantum is the edge's connection to this server. The tunnel replaces that connection (the proxied record now points at the tunnel), and `--post-quantum` makes cloudflared refuse a classical tunnel connection.")
    } else {
        format!("{host} then resolves to Cloudflare's edge, which negotiates X25519MLKEM768 with browsers; the edge reaches this server through the tunnel, and `--post-quantum` makes cloudflared refuse a classical tunnel connection.")
    };
    SidecarPlan {
        kind: "cloudflared".into(),
        files: vec![("/etc/cloudflared/config.yml".into(), config)],
        steps: vec![
            "cloudflared tunnel login".into(),
            format!("cloudflared tunnel create {name}"),
            "# put the tunnel ID it prints into config.yml (tunnel + credentials-file)".into(),
            if proxied {
                format!("cloudflared tunnel route dns --overwrite-dns {name} {host}   # replaces the record that points at this server's address")
            } else {
                format!("cloudflared tunnel route dns {name} {host}")
            },
            format!("sudo cloudflared --config /etc/cloudflared/config.yml tunnel run --post-quantum {name}"),
            format!("pqdoctor {host}"),
        ],
        undo: vec![format!("# point {host}'s DNS record back at this server's address{}, then:", if proxied { " (proxied, as before)" } else { "" }), format!("cloudflared tunnel delete -f {name}")],
        notes: vec![first, "This server's own TLS is unchanged (and still not post-quantum) for anyone who reaches it directly — firewall 443 to Cloudflare once the tunnel works.".into()],
    }
}

/// Caddy 2.10+ (built on Go 1.24: X25519MLKEM768 by default) terminates TLS on :443 and passes
/// requests to the existing server, moved to a local port.
pub fn caddy_plan(host: &str, upstream: &str, cert: Option<(&str, &str)>) -> SidecarPlan {
    let tls = match cert {
        Some((c, k)) => format!("    tls {c} {k}\n"),
        None => "    # no `tls` line: Caddy gets a certificate for the name by itself (ACME); or `tls cert.pem key.pem`\n".into(),
    };
    let caddyfile = format!(
        "# /etc/caddy/Caddyfile — written by pqdoctor. Caddy 2.10+ offers X25519MLKEM768 by default.\n{host} {{\n{tls}    reverse_proxy https://{upstream} {{\n        transport http {{\n            tls_server_name {host}\n        }}\n    }}\n}}\n"
    );
    SidecarPlan {
        kind: "caddy".into(),
        files: vec![("/etc/caddy/Caddyfile".into(), caddyfile)],
        steps: vec![
            "caddy version   # must be v2.10.0 or newer".into(),
            format!("# move the current server off :443 to {upstream} (e.g. nginx: listen {upstream} ssl;), test and reload it"),
            "caddy validate --config /etc/caddy/Caddyfile".into(),
            "sudo systemctl restart caddy".into(),
            format!("pqdoctor {host}"),
        ],
        undo: vec!["sudo systemctl stop caddy".into(), "# move the server back to :443, test and reload it".into()],
        notes: vec![format!("Caddy terminates TLS for {host} with ML-KEM and forwards to the old server over a local TLS connection; the old server needs no upgrade.")],
    }
}

/// `pqdoctor proxy` in front: the same binary, nothing new to install. It terminates TLS on the
/// server's port with X25519MLKEM768 using the certificate the server already has, and forwards
/// to the server, moved to a local port, over TLS. HTTP(S) ports get http mode (headers, h2,
/// WebSocket); anything else tcp mode.
pub fn proxy_plan(host: &str, port: u16, upstream: &str, cert: Option<(&str, &str)>) -> SidecarPlan {
    let name = slug(host);
    let (c, k) = cert.unwrap_or(("/etc/ssl/certs/SERVER.pem", "/etc/ssl/private/SERVER.key"));
    let cert_note = if cert.is_some() { "" } else { "   # the certificate and key the server uses now" };
    let mode = if matches!(port, 443 | 8443) { "http" } else { "tcp" };
    let toml = format!(
        "# /etc/pqdoctor/proxy.toml — written by pqdoctor sidecar\n[[listener]]\nname = \"{name}\"\nlisten = \"0.0.0.0:{port}\"\nmode = \"{mode}\"\nbackend = \"tls://{upstream}\"\nreuse_port = true\n[listener.tls]\ncert = \"{c}\"{cert_note}\nkey = \"{k}\"\n[listener.backend_tls]\nsni = \"{host}\"\n# ca = \"/etc/ssl/internal-ca.pem\"   # if the server's certificate isn't publicly trusted\n"
    );
    SidecarPlan {
        kind: "pqdoctor".into(),
        files: vec![("/etc/pqdoctor/proxy.toml".into(), toml)],
        steps: vec![
            format!("# move the current server off :{port} to {upstream} (e.g. nginx: listen {upstream} ssl;), test and reload it"),
            "pqdoctor proxy check /etc/pqdoctor/proxy.toml".into(),
            format!("sudo pqdoctor proxy install /etc/pqdoctor/proxy.toml --name {name}"),
            format!("pqdoctor {host}"),
        ],
        undo: vec![format!("sudo pqdoctor proxy uninstall --name {name}"), format!("# move the server back to :{port}, test and reload it")],
        notes: vec![
            format!("pqdoctor proxy terminates TLS for {host} with X25519MLKEM768 (classical for old clients) using the certificate the server already has, and forwards to it over a local TLS connection. Nothing new to install; the server, its TLS library and its keys stay as they are."),
            "Certificate renewals are picked up by themselves (the files are watched); `pqdoctor proxy status` shows the share of post-quantum handshakes.".into(),
        ],
    }
}

/// Every distro with OpenSSL 3.5, for when the release isn't known.
pub(crate) const DISTROS_WITH_3_5: &str = "Distros with OpenSSL 3.5: Debian 13, Ubuntu 25.10 / 26.04 LTS, RHEL-family 9.7+ / 10.1+, current Amazon Linux 2023, Alpine 3.22+. Or a server build linked against 3.5 (nginx -V / haproxy -vv show which).";

/// The shortest real path from this release to OpenSSL 3.5, exact (from /etc/os-release). Says
/// so when the obvious upgrade (LTS to the next LTS, Debian to the next release) doesn't help.
pub fn distro_path(os: &crate::distro::OsRelease) -> Vec<String> {
    use crate::distro::Family;
    let name = os.name();
    let already = format!("{name} already ships OpenSSL 3.5: the system library isn't what's missing — check the server is linked against it (nginx -V, haproxy -vv) and that its group list includes X25519MLKEM768.");
    let v = os.version().unwrap_or((0, 0));
    let line: String = match (os.family(), os.id.as_str()) {
        (Family::Ubuntu, "ubuntu") => match os.version_id.as_str() {
            "20.04" => "Upgrading LTS to LTS from 20.04 to 22.04 (3.0.2) or 24.04 (3.0.13) doesn't help: both still ship OpenSSL 3.0. The first Ubuntu LTS with 3.5 is 26.04 (3.5.5); `sudo do-release-upgrade` goes one LTS at a time (20.04 → 22.04 → 24.04 → 26.04). Moving the service to a fresh 26.04 or Debian 13 host is often quicker.".into(),
            "22.04" => "An LTS-to-LTS upgrade from 22.04 to 24.04 doesn't help: 24.04 still ships OpenSSL 3.0 (3.0.13). The first Ubuntu LTS with 3.5 is 26.04 (3.5.5): `sudo do-release-upgrade` to 24.04, then again to 26.04 (one LTS at a time), or move the service to a fresh 26.04 / Debian 13 host.".into(),
            "24.04" => "Ubuntu 26.04 LTS ships OpenSSL 3.5.5: `sudo do-release-upgrade` (24.04 → 26.04 is the supported LTS-to-LTS path). Staying on 24.04 means OpenSSL 3.0 until its end of support.".into(),
            "25.04" => "Ubuntu 25.04 ships OpenSSL 3.4.1 and is past its end of life: `sudo do-release-upgrade` to 25.10 (3.5.3), then to 26.04 LTS (3.5.5).".into(),
            "25.10" | "26.04" => already,
            _ => "Ubuntu releases with OpenSSL 3.5: 25.10 (3.5.3) and 26.04 LTS (3.5.5); 22.04 and 24.04 both ship 3.0.".into(),
        },
        (Family::Ubuntu, _) => format!("{name} is based on Ubuntu: its packages follow the Ubuntu release it's built on (UBUNTU_CODENAME in /etc/os-release). Ubuntu 22.04 and 24.04 both ship OpenSSL 3.0; 26.04 LTS is the first LTS with 3.5."),
        (Family::Debian, "debian") => match v.0 {
            11 => "Upgrading to Debian 12 doesn't help: 12 still ships OpenSSL 3.0. Debian 13 (trixie) ships 3.5 — upgrade 11 → 12 → 13, one release at a time (change the codename in the apt sources, then `sudo apt full-upgrade`).".into(),
            12 => "Debian 13 (trixie) ships OpenSSL 3.5: upgrade 12 → 13 (bookworm → trixie in the apt sources, then `sudo apt update && sudo apt full-upgrade`).".into(),
            n if n >= 13 => already,
            _ => "Debian 13 (trixie) is the first Debian release with OpenSSL 3.5.".into(),
        },
        (Family::Rhel, id) if crate::distro::RHEL_IDS.contains(&id) => match v {
            (8, _) => format!("{name} stays on OpenSSL 1.1.1 for its whole life: 9.7+ or 10.1+ (OpenSSL 3.5) needs a major upgrade (Leapp; ELevate on Alma / Rocky) or a fresh EL9 / EL10 host."),
            (9, m) if m < 7 && os.version_id.contains('.') => format!("{name} → 9.7 or newer brings OpenSSL 3.5 with a minor update: `sudo dnf upgrade` (no reinstall). In FIPS mode, read the 9.7 release notes first (some packages built against 3.2 needed rebuilds)."),
            (10, 0) if os.version_id.contains('.') => format!("{name} → 10.1 or newer brings OpenSSL 3.5: `sudo dnf upgrade`."),
            (9 | 10, _) if os.version_id.contains('.') => already,
            _ => "RHEL / Alma / Rocky: 9.7+ and 10.1+ ship OpenSSL 3.5 — `sudo dnf upgrade` within 9 or 10; EL8 stays on 1.1.1.".into(),
        },
        (Family::Amazon, "amzn") if v.0 == 2 => "Amazon Linux 2 has OpenSSL 1.0.2 (1.1.1 as openssl11) — move to Amazon Linux 2023, whose current releases ship 3.5.".into(),
        (Family::Amazon, _) => "Amazon Linux 2023: current releases ship OpenSSL 3.5 (`sudo dnf upgrade --releasever=latest`); Amazon Linux 2 has 1.0.2/1.1.1 — move to AL2023.".into(),
        (Family::Alpine, "alpine") => match v {
            (3, m) if m >= 22 => already,
            _ => "Alpine 3.22 and newer ship OpenSSL 3.5: change the release in /etc/apk/repositories (e.g. v3.21 → v3.22 or later), then `apk upgrade --available`.".into(),
        },
        _ => DISTROS_WITH_3_5.into(),
    };
    vec![line]
}

/// The server's own curve/group line with the hybrid group first (for the stopgap).
fn curve_line(stack: Option<crate::fix::Stack>) -> &'static str {
    use crate::fix::Stack;
    match stack {
        Some(Stack::Nginx) => "nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
        Some(Stack::Apache) => "Apache: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1",
        Some(Stack::Haproxy) => "HAProxy (global): ssl-default-bind-curves X25519MLKEM768:X25519:P-256",
        Some(Stack::Postfix) => "Postfix (main.cf): tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1",
        Some(Stack::Dovecot) => "Dovecot: ssl_curve_list = X25519MLKEM768:X25519:prime256v1",
        _ => "the server's group list: X25519MLKEM768:X25519:prime256v1 (nginx ssl_ecdh_curve, Apache SSLOpenSSLConfCmd Groups, HAProxy ssl-default-bind-curves, Postfix tls_eecdh_auto_curves)",
    }
}

/// The oqs-provider stopgap for OpenSSL 3.0–3.4 (guided text only; nothing is written). None for
/// any other library or version: 1.1.1 can't load providers, 3.5+ has ML-KEM itself.
pub fn oqs_stopgap(lib: &Library, stack: Option<crate::fix::Stack>) -> Option<Vec<String>> {
    if !crate::distro::openssl_3_0_to_3_4(lib) {
        return None;
    }
    Some(vec![
        format!("Stopgap while you can't upgrade ({}): the Open Quantum Safe provider (oqs-provider) adds X25519MLKEM768 to OpenSSL 3.0–3.4. It is a stopgap, not distro-supported and not FIPS-validated (the OQS project doesn't recommend it for production) — remove it once the server is on OpenSSL 3.5.", lib.display()),
        "1. Install liboqs (0.11 or newer) and oqs-provider 0.7.0 or newer — 0.7.0 (Oct 2024) is the first with X25519MLKEM768 on its final codepoint 0x11EC; 0.12.0 is current. Debian and Ubuntu have no package: build both from source with cmake (`cmake --install`); Fedora packages them as liboqs and oqsprovider (check the version).".into(),
        "2. Load it in openssl.cnf (`openssl version -d` names the directory). Edit the existing sections rather than adding a second [provider_sect]; once a provider is listed, the default one must be activated too:\n     openssl_conf = openssl_init\n     [openssl_init]\n     providers = provider_sect\n     [provider_sect]\n     default = default_sect\n     oqsprovider = oqsprovider_sect\n     [default_sect]\n     activate = 1\n     [oqsprovider_sect]\n     activate = 1\n     # module = /usr/local/lib/ossl-modules/oqsprovider.so   # if it isn't in OpenSSL's modules directory\n   This loads it into every OpenSSL program on the machine; to limit it to the server, put these lines in a separate file and set OPENSSL_CONF to it in the server's systemd unit.".into(),
        "3. Check: `openssl list -providers` shows oqsprovider as active (a missing or unloadable module fails silently).".into(),
        format!("4. Put the hybrid group first in the server's list, then restart the server (a reload may not re-read openssl.cnf): {}", curve_line(stack)),
        "5. Verify with pqdoctor after enabling it (`pqdoctor <host>`): this stopgap couldn't be tested here against a live server, so the check from outside is what counts.".into(),
    ])
}

/// The upgrade path for a library that can't do ML-KEM — instructions only, never run.
pub fn upgrade_steps(lib: Option<&Library>, server_header: Option<&str>) -> Vec<String> {
    upgrade_steps_for(lib, server_header, None)
}

/// As [`upgrade_steps`], exact for this machine's release when `here` (from /etc/os-release) is
/// known; otherwise inferred from the `Server` header's distro tag.
pub fn upgrade_steps_for(lib: Option<&Library>, server_header: Option<&str>, here: Option<&crate::distro::System>) -> Vec<String> {
    let family = lib.map(|l| l.family.as_str()).unwrap_or("");
    let distro = server_header.map(str::to_ascii_lowercase).unwrap_or_default();
    match family {
        "openssl" => {
            let mut s = vec!["OpenSSL 3.5 or newer is what's needed (3.5.0 added ML-KEM and puts X25519MLKEM768 first by default).".to_string()];
            if let Some(os) = here.and_then(|h| h.os.as_ref()) {
                s.extend(distro_path(os));
            } else if distro.contains("(ubuntu)") {
                s.push("Ubuntu: 25.10 ships OpenSSL 3.5.3 and 26.04 LTS ships 3.5.5 — `sudo do-release-upgrade` to 26.04. 22.04 (3.0.2) and 24.04 (3.0.13) both ship 3.0, so an LTS-to-LTS upgrade between them gains nothing (20.04 has 1.1.1f).".into());
            } else if distro.contains("(debian)") {
                s.push("Debian: 13 (trixie) ships OpenSSL 3.5 — upgrade from 12 (3.0) or 11 (1.1.1); 11 → 12 alone doesn't help.".into());
            } else if distro.contains("(red hat)") || distro.contains("(centos)") || distro.contains("(rocky)") || distro.contains("(almalinux)") {
                s.push("RHEL / Alma / Rocky: 9.7+ and 10.1+ ship OpenSSL 3.5 — `sudo dnf upgrade` within 9 or 10; EL8 stays on 1.1.1.".into());
            } else if distro.contains("(amazon linux)") {
                s.push("Amazon Linux 2023: current releases ship OpenSSL 3.5 (`sudo dnf upgrade --releasever=latest`); Amazon Linux 2 has 1.0.2/1.1.1 — move to AL2023.".into());
            } else {
                s.push(DISTROS_WITH_3_5.into());
            }
            s.push("Then reload the server and check: pqdoctor <host>. Until then, a sidecar (above) makes it PQ without touching OpenSSL.".into());
            if let Some(stop) = lib.and_then(|l| oqs_stopgap(l, None)) {
                s.extend(stop);
            }
            s
        }
        "go" => vec!["Rebuild the server with Go 1.24 or newer (X25519MLKEM768 is in crypto/tls's defaults from 1.24) and leave tls.Config.CurvePreferences unset.".into(), "Caddy: upgrade to v2.10.0+ (the first release built on Go 1.24).".into()],
        "schannel" => vec!["Windows Server 2022 Schannel has no ML-KEM.".into(), "Windows Server 2025 / Windows 11 24H2+: the ML-KEM hybrids are there but off — enable X25519MLKEM768 in the ECC Curve Order policy (or the TLS PowerShell cmdlets), then restart the service.".into()],
        "jsse" => vec!["Java: JDK 27 (JEP 527) adds X25519MLKEM768, on by default, and the JDK 25 October 2026 update (25.0.5) brings it to JDK 25 (seen on OpenJDK 25.0.5). Older JDKs: a Bouncy Castle provider with ML-KEM.".into()],
        _ => vec!["Move the server onto a TLS library with hybrid ML-KEM: OpenSSL 3.5+, current BoringSSL or AWS-LC, Go 1.24+, rustls 0.23.27+ with aws-lc-rs, Node 22.20+ / 24.5+, JDK 27 or 25.0.5+.".into()],
    }
}

/// One recommended next step.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Route {
    /// config-diff | sidecar-cloudflared | sidecar-pqdoctor | provider | investigate
    pub primary: String,
    pub title: String,
    pub why: String,
    /// The CLI command that does (or plans) it.
    pub command: Option<String>,
    /// Can pqdoctor apply it (after explicit approval)?
    pub automatic: bool,
    pub fallbacks: Vec<String>,
    pub upgrade: Vec<String>,
    pub eligibility: Option<Eligibility>,
}

/// The recommended fix for a non-PQ host, from its fingerprint and context.
pub fn route(remedy: &Remedy, cause: &str, ctx: &Context) -> Route {
    // A local verdict was read on the server itself: its release makes the upgrade path exact.
    let here = if remedy.source == Source::Local { crate::distro::this_machine() } else { None };
    route_on(remedy, cause, ctx, here)
}

/// [`route`] with this machine's facts given (None: remote, or not on Linux).
pub fn route_on(remedy: &Remedy, cause: &str, ctx: &Context, here: Option<&crate::distro::System>) -> Route {
    let host = &ctx.host;
    match (remedy.class, cause) {
        (Class::Provider, _) => {
            let p = remedy.provider.as_ref();
            Route {
                primary: "provider".into(),
                title: match p.and_then(|p| p.supports_pq) {
                    Some(true) => format!("Turn on {}'s post-quantum setting", p.map(|p| p.name.as_str()).unwrap_or("the provider")),
                    _ => format!("Ask {} for X25519MLKEM768", p.map(|p| p.name.as_str()).unwrap_or("the provider")),
                },
                why: p.map(|p| p.fix.clone()).unwrap_or_default(),
                command: p.and_then(|p| p.snippet.clone()),
                automatic: false,
                fallbacks: vec!["Move the site behind a CDN or tunnel that offers PQ (e.g. Cloudflare).".into()],
                upgrade: vec![],
                eligibility: None,
            }
        }
        (Class::Config, c) if c != "tls12-only" => Route {
            primary: "config-diff".into(),
            title: "Add X25519MLKEM768 to the group list".into(),
            why: if crate::fingerprint::copied_template(remedy.profile.as_ref(), c) {
                let stack = ctx.server_header.as_deref().and_then(crate::stack_of);
                format!("The TLS library already has ML-KEM; only the configuration leaves it out. The server accepts exactly X25519, P-256 and P-384 — probably a curve list copied from an old Mozilla (or similar) config template, in {}. Put X25519MLKEM768 first in it, or delete the line to use the library's default.", crate::fingerprint::curve_directive(stack.as_deref()))
            } else {
                "The TLS library already has ML-KEM; only the configuration leaves it out.".into()
            },
            command: Some(format!("pqdoctor fix --config <server config> --apply --host {host}")),
            automatic: true,
            fallbacks: vec!["Without the config file at hand: the snippet under How to fix.".into()],
            upgrade: vec![],
            eligibility: None,
        },
        (Class::Library, _) | (_, "tls12-only") if remedy.class != Class::Unknown || cause == "tls12-only" => {
            let e = eligibility(ctx);
            let (primary, title, command) = if e.cloudflared {
                ("sidecar-cloudflared", "Put cloudflared in front (post-quantum tunnel)", format!("pqdoctor sidecar {host} --kind cloudflared"))
            } else {
                ("sidecar-pqdoctor", "Put pqdoctor proxy in front (post-quantum, your certificate)", format!("pqdoctor sidecar {host} --kind pqdoctor"))
            };
            let why = if cause == "tls12-only" && remedy.class != Class::Library {
                "No TLS 1.3, so no hybrid key exchange. Turning on TLS 1.3 may be enough if the library is new enough; a sidecar works either way.".to_string()
            } else {
                format!("{} can't do ML-KEM, so no config change helps; a sidecar makes it post-quantum today, the upgrade later.", remedy.library.as_ref().map(|l| l.display()).unwrap_or_else(|| "The TLS library".into()))
            };
            let mut fallbacks = vec![];
            if e.cloudflared {
                fallbacks.push(format!("On this server instead of a tunnel: pqdoctor sidecar {host} --kind pqdoctor"));
            } else {
                let failed: Vec<String> = e.checks.iter().filter(|c| c.ok != Some(true)).map(|c| c.detail.clone()).collect();
                fallbacks.push(format!("cloudflared isn't the default here: {}", failed.join("; ")));
            }
            fallbacks.push(format!("Caddy 2.10+ in front: pqdoctor sidecar {host} --kind caddy"));
            if cause == "tls12-only" {
                fallbacks.insert(0, "Turn on TLS 1.3 (ssl_protocols TLSv1.2 TLSv1.3;) and re-check.".into());
            }
            Route { primary: primary.into(), title: title.into(), why, command: Some(command), automatic: true, fallbacks, upgrade: upgrade_steps_for(remedy.library.as_ref(), ctx.server_header.as_deref(), here), eligibility: Some(e) }
        }
        // A hand-set group list has to change whatever the library is, and trying is safe: if the
        // library can't do ML-KEM, the server's own config test rejects the group and the apply
        // flow restores the file before anything reloads (lab/APPLY-LAB.md, case 2).
        (Class::Unknown, "no-mlkem" | "pinned-nist") if remedy.hand_set => Route {
            primary: "config-diff".into(),
            title: "Try the config fix — it can't make things worse".into(),
            why: "The group list is set by hand, so it has to change either way. If the TLS library can't do ML-KEM, the server's config test rejects the new list and the file is put back before anything reloads — and then you know it's the library.".into(),
            command: Some(format!("pqdoctor fix --config <server config> --apply --host {host}")),
            automatic: true,
            fallbacks: vec![format!("If the config test refuses it: a sidecar makes it post-quantum without the upgrade — pqdoctor sidecar {host}"), format!("To know first: pqdoctor {host} --local   # on the server")],
            upgrade: upgrade_steps_for(remedy.library.as_ref(), ctx.server_header.as_deref(), here),
            eligibility: None,
        },
        _ => Route {
            primary: "investigate".into(),
            title: "Find out what's there".into(),
            why: "From outside it's not clear whether this is a config change or a library upgrade.".into(),
            command: Some(format!("pqdoctor {host} --local   # on the server itself")),
            automatic: false,
            fallbacks: vec![format!("Either way, a sidecar makes it post-quantum: pqdoctor sidecar {host}")],
            upgrade: vec![],
            eligibility: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::{infer, Confidence, GroupProfile, Mlkem, Source};

    fn ctx(zone: Option<bool>, server: Option<&str>, k7844: Option<bool>) -> Context {
        Context { host: "shop.example".into(), port: 443, cloudflare_zone: zone, starttls: false, server_header: server.map(str::to_string), outbound_7844: k7844 }
    }

    fn remedy(class: Class, lib: Option<Library>) -> Remedy {
        Remedy { class, subcause: class.subcause().into(), confidence: Confidence::High, source: Source::Remote, library: lib, provider: None, profile: Some(GroupProfile::default()), hand_set: false, evidence: vec![], conflict: None }
    }

    #[test]
    fn cloudflared_needs_all_four() {
        assert!(eligibility(&ctx(Some(true), Some("nginx"), Some(true))).cloudflared);
        let e = eligibility(&ctx(None, Some("nginx"), Some(true)));
        assert!(!e.cloudflared && e.checks[0].ok.is_none(), "unknown isn't assumed");
        assert!(!eligibility(&ctx(Some(true), Some("AkamaiGHost"), Some(true))).cloudflared);
        assert!(!eligibility(&ctx(Some(true), None, Some(false))).cloudflared);
        let mut smtp = ctx(Some(true), None, Some(true));
        smtp.port = 25;
        smtp.starttls = true;
        assert!(!eligibility(&smtp).cloudflared);
    }

    #[test]
    fn routes_by_class() {
        let lib = Library { family: "openssl".into(), version: Some("3.0–3.4".into()), mlkem: Mlkem::NotCapable };
        let r = route(&remedy(Class::Library, Some(lib.clone())), "no-mlkem", &ctx(Some(true), Some("nginx/1.24.0 (Ubuntu)"), Some(true)));
        assert_eq!((r.primary.as_str(), r.automatic), ("sidecar-cloudflared", true));
        assert!(r.upgrade.iter().any(|s| s.contains("26.04")), "{:?}", r.upgrade);
        // Not on Cloudflare: pqdoctor proxy, it says why, and Caddy is still offered.
        let r = route(&remedy(Class::Library, Some(lib)), "no-mlkem", &ctx(Some(false), None, Some(true)));
        assert_eq!(r.primary, "sidecar-pqdoctor");
        assert!(r.fallbacks[0].contains("isn't in a Cloudflare zone"));
        assert!(r.fallbacks.iter().any(|f| f.contains("--kind caddy")));
        // Config: the diff, automatic with approval.
        let r = route(&remedy(Class::Config, None), "pinned-nist", &ctx(None, None, None));
        assert_eq!((r.primary.as_str(), r.automatic), ("config-diff", true));
        assert!(r.command.unwrap().contains("--apply"));
        // Provider: never automatic.
        let m = infer("no-mlkem", Some("awselb/2.0"), Some("aws"), None);
        let r = route(&m, "no-mlkem", &ctx(None, Some("awselb/2.0"), None));
        assert_eq!((r.primary.as_str(), r.automatic), ("provider", false));
        assert!(r.command.unwrap().contains("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"));
        // Unknown: investigate locally.
        let r = route(&remedy(Class::Unknown, None), "no-mlkem", &ctx(None, None, None));
        assert_eq!((r.primary.as_str(), r.automatic), ("investigate", false));
        // Unknown but hand-set: try the config fix (the config test is the safety net).
        let mut hs = remedy(Class::Unknown, None);
        hs.hand_set = true;
        let r = route(&hs, "pinned-nist", &ctx(None, None, None));
        assert_eq!((r.primary.as_str(), r.automatic), ("config-diff", true));
        assert!(r.title.contains("can't make things worse") && r.fallbacks[0].contains("sidecar"));
        // TLS 1.2 only, unknown library: turn on 1.3 first, a sidecar as the sure thing.
        let r = route(&remedy(Class::Unknown, None), "tls12-only", &ctx(None, None, None));
        assert_eq!(r.primary, "sidecar-pqdoctor");
        assert!(r.fallbacks[0].contains("TLS 1.3"));
    }

    #[test]
    fn sidecar_files_are_complete() {
        let c = cloudflared_plan("shop.example", "https://localhost:443", false);
        assert!(cloudflared_plan("shop.example", "https://localhost:443", true).steps.iter().any(|s| s.contains("--overwrite-dns")));
        let (_, yml) = &c.files[0];
        assert!(yml.contains("hostname: shop.example") && yml.contains("originServerName: shop.example") && yml.contains("http_status:404"));
        assert!(c.steps.iter().any(|s| s.contains("--post-quantum pq-shop-example")));
        assert!(c.undo.iter().any(|s| s.contains("tunnel delete")));
        let k = caddy_plan("shop.example", "127.0.0.1:8443", Some(("/etc/ssl/a.pem", "/etc/ssl/a.key")));
        let (_, cf) = &k.files[0];
        assert!(cf.contains("tls /etc/ssl/a.pem /etc/ssl/a.key") && cf.contains("reverse_proxy https://127.0.0.1:8443") && cf.contains("tls_server_name shop.example"));
        // Balanced braces.
        assert_eq!(cf.matches('{').count(), cf.matches('}').count());
        let p = proxy_plan("shop.example", 443, "127.0.0.1:8443", Some(("/etc/ssl/a.pem", "/etc/ssl/a.key")));
        let (path, toml) = &p.files[0];
        assert_eq!(path, "/etc/pqdoctor/proxy.toml");
        assert!(toml.contains("mode = \"http\"") && toml.contains("backend = \"tls://127.0.0.1:8443\"") && toml.contains("sni = \"shop.example\""));
        assert!(p.steps.iter().any(|s| s.contains("proxy install")) && p.undo.iter().any(|s| s.contains("proxy uninstall")));
        assert!(proxy_plan("mail.example", 993, "127.0.0.1:1993", None).files[0].1.contains("mode = \"tcp\""));
    }

    fn os(t: &str) -> crate::distro::OsRelease {
        crate::distro::parse_os_release(t).unwrap()
    }

    #[test]
    fn exact_distro_paths() {
        let path = |t: &str| distro_path(&os(t)).join(" ");
        let u2204 = path("ID=ubuntu\nVERSION_ID=\"22.04\"\n");
        assert!(u2204.contains("LTS-to-LTS upgrade from 22.04 to 24.04 doesn't help") && u2204.contains("26.04 (3.5.5)"), "{u2204}");
        assert!(path("ID=ubuntu\nVERSION_ID=\"20.04\"\n").contains("20.04 → 22.04 → 24.04 → 26.04"));
        assert!(path("ID=ubuntu\nVERSION_ID=\"24.04\"\n").contains("26.04 LTS ships OpenSSL 3.5.5"));
        assert!(path("ID=ubuntu\nVERSION_ID=\"26.04\"\n").contains("already ships OpenSSL 3.5"));
        assert!(path("ID=debian\nVERSION_ID=\"11\"\n").contains("Upgrading to Debian 12 doesn't help"));
        assert!(path("ID=debian\nVERSION_ID=\"12\"\n").contains("Debian 13 (trixie) ships OpenSSL 3.5"));
        assert!(path("ID=debian\nVERSION_ID=\"13\"\n").contains("already ships"));
        assert!(path("ID=\"rhel\"\nVERSION_ID=\"9.6\"\n").contains("RHEL 9.6 → 9.7 or newer"));
        assert!(path("ID=\"rocky\"\nVERSION_ID=\"9.7\"\n").contains("Rocky Linux 9.7 already ships"));
        assert!(path("ID=\"almalinux\"\nVERSION_ID=\"8.10\"\n").contains("major upgrade"));
        assert!(path("ID=alpine\nVERSION_ID=3.21.3\n").contains("Alpine 3.22 and newer"));
        assert!(path("ID=nixos\nVERSION_ID=\"25.05\"\n").contains("Distros with OpenSSL 3.5"));
        // Local facts win over the header's distro tag.
        let here = crate::distro::System { os: Some(os("ID=ubuntu\nVERSION_ID=\"22.04\"\n")), ..Default::default() };
        let o = Library::new("openssl", Some("3.0.2"));
        let s = upgrade_steps_for(Some(&o), Some("nginx/1.18.0 (Debian)"), Some(&here)).join(" ");
        assert!(s.contains("22.04 to 24.04 doesn't help") && !s.contains("Debian: 13"), "{s}");
        // And a local remedy's route uses them.
        let mut m = remedy(Class::Library, Some(o));
        m.source = Source::Local;
        let r = route_on(&m, "no-mlkem", &ctx(Some(false), None, None), Some(&here));
        assert!(r.upgrade.iter().any(|u| u.contains("24.04 still ships OpenSSL 3.0")), "{:?}", r.upgrade);
    }

    #[test]
    fn stopgap_only_for_3_0_to_3_4() {
        let l = |f: &str, v: &str| Library { family: f.into(), version: Some(v.into()), mlkem: Mlkem::NotCapable };
        let s = oqs_stopgap(&l("openssl", "3.0.13"), Some(crate::fix::Stack::Haproxy)).unwrap().join("\n");
        assert!(s.contains("stopgap") && s.contains("not distro-supported") && s.contains("not FIPS-validated") && s.contains("OpenSSL 3.5"));
        assert!(s.contains("oqsprovider = oqsprovider_sect") && s.contains("default = default_sect") && s.matches("activate = 1").count() == 2);
        assert!(s.contains("0.7.0") && s.contains("0x11EC") && s.contains("ssl-default-bind-curves X25519MLKEM768") && s.contains("Verify with pqdoctor after enabling it"));
        assert!(oqs_stopgap(&l("openssl", "3.4.1"), None).is_some() && oqs_stopgap(&l("openssl", "3.0–3.4"), None).is_some());
        for (f, v) in [("openssl", "1.1.1f"), ("openssl", "1.1.1f–3.0.2"), ("openssl", "3.5.0"), ("libressl", "3.8.2"), ("go", "1.23")] {
            assert!(oqs_stopgap(&l(f, v), None).is_none(), "{f} {v}");
        }
        // In the upgrade steps: for OpenSSL 3.0, not for 1.1.1.
        assert!(upgrade_steps(Some(&l("openssl", "3.0.13")), Some("nginx/1.24.0 (Ubuntu)")).iter().any(|s| s.contains("oqs-provider")));
        assert!(!upgrade_steps(Some(&l("openssl", "1.1.1")), None).iter().any(|s| s.contains("oqs-provider")));
        let ub = upgrade_steps(Some(&l("openssl", "3.0.13")), Some("nginx/1.24.0 (Ubuntu)")).join(" ");
        assert!(ub.contains("LTS-to-LTS upgrade between them gains nothing"), "{ub}");
    }

    #[test]
    fn remote_template_route() {
        let hrr = |g: u16| crate::Reply::Hello { hrr: true, version: crate::TLS13, cipher: 0x1301, group: Some(g), extensions: vec![43, 51] };
        let replies: Vec<(u16, crate::Reply)> = crate::fingerprint::PROFILE_GROUPS.iter().map(|g| (*g, if [crate::X25519, crate::SECP256R1, crate::SECP384R1].contains(g) { hrr(*g) } else { crate::Reply::Alert { level: 2, description: 40 } })).collect();
        let p = GroupProfile::from_replies(&replies);
        let m = infer("no-mlkem", Some("nginx/1.28.0 (Ubuntu)"), Some("nginx"), Some(&p));
        let r = route(&m, "no-mlkem", &ctx(None, Some("nginx/1.28.0 (Ubuntu)"), None));
        assert_eq!(r.primary, "config-diff");
        assert!(r.why.contains("copied from an old Mozilla") && r.why.contains("ssl_ecdh_curve"), "{}", r.why);
        // Without the template profile, the plain explanation.
        let r = route(&remedy(Class::Config, None), "no-mlkem", &ctx(None, None, None));
        assert!(!r.why.contains("Mozilla"));
    }

    #[test]
    fn upgrade_paths_follow_the_distro() {
        let o = Library { family: "openssl".into(), version: Some("3.0.13".into()), mlkem: Mlkem::NotCapable };
        assert!(upgrade_steps(Some(&o), Some("Apache/2.4.57 (Debian)")).iter().any(|s| s.contains("Debian: 13")));
        assert!(upgrade_steps(Some(&o), Some("Apache/2.4.62 (Amazon Linux) OpenSSL/3.0.8")).iter().any(|s| s.contains("AL2023") || s.contains("Amazon Linux 2023")));
        let g = Library { family: "go".into(), version: Some("≤1.23".into()), mlkem: Mlkem::NotCapable };
        assert!(upgrade_steps(Some(&g), None)[0].contains("Go 1.24"));
        assert!(upgrade_steps(None, None)[0].contains("OpenSSL 3.5+"));
    }
}
