//! `pqdoctor fix --config PATH [--stack …] [--write]`: put the post-quantum group (or key
//! exchange) first in a server's config.
//!
//! By default it only prints a unified diff. `--write` keeps a backup (PATH.bak, or .bak.1, … if
//! that exists), writes the file and prints the commands to test the config, reload, and re-check
//! — it never reloads anything itself. Caddy and IIS have no config line to change; for them it
//! explains instead.
//!
//! Settings (from each project's docs; check them against your version):
//! - nginx `ssl_ecdh_curve`, `ssl_protocols`;  Apache mod_ssl `SSLOpenSSLConfCmd Groups`, `SSLProtocol`
//! - HAProxy `ssl-default-bind-curves` (global) and `curves` on `bind` lines
//! - Postfix `tls_eecdh_auto_curves`;  Dovecot 2.3 `ssl_curve_list`
//! - OpenSSH `KexAlgorithms` (the first one before any `Match` wins)
//!
//! Run on the server itself (Linux), it reads /etc/os-release and the OpenSSL the server uses
//! (`crate::distro`): when that's older than 3.5 it doesn't offer the config-only change, which
//! can't work, and gives the release's upgrade path (and the oqs-provider stopgap on 3.0–3.4).
//! Hand-set curve lists — often copied from an old Mozilla template — are named as such.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Stack {
    Nginx,
    Apache,
    Haproxy,
    Postfix,
    Dovecot,
    Sshd,
    Caddy,
    Iis,
    /// IKEv2 VPNs: swanctl.conf proposals (strongSwan 6 adds ML-KEM as an additional key exchange).
    Strongswan,
    /// WireGuard: the handshake is X25519 only; Rosenpass adds a post-quantum preshared key.
    Wireguard,
    /// pqdoctor proxy's own proxy.toml: `groups` in [listener.tls] / [listener.http3].
    Pqdoctor,
}

impl Stack {
    pub fn parse(s: &str) -> Option<Stack> {
        Some(match s.to_ascii_lowercase().as_str() {
            "nginx" | "openresty" => Stack::Nginx,
            "apache" | "httpd" | "apache2" => Stack::Apache,
            "haproxy" => Stack::Haproxy,
            "postfix" => Stack::Postfix,
            "dovecot" => Stack::Dovecot,
            "sshd" | "ssh" | "openssh" => Stack::Sshd,
            "caddy" => Stack::Caddy,
            "iis" | "schannel" => Stack::Iis,
            "strongswan" | "swanctl" | "ipsec" | "ikev2" => Stack::Strongswan,
            "wireguard" | "wg" => Stack::Wireguard,
            "pqdoctor" | "pqdoctor-proxy" => Stack::Pqdoctor,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Stack::Nginx => "nginx",
            Stack::Apache => "apache",
            Stack::Haproxy => "haproxy",
            Stack::Postfix => "postfix",
            Stack::Dovecot => "dovecot",
            Stack::Sshd => "sshd",
            Stack::Caddy => "caddy",
            Stack::Iis => "iis",
            Stack::Strongswan => "strongswan",
            Stack::Wireguard => "wireguard",
            Stack::Pqdoctor => "pqdoctor",
        }
    }
    pub const NAMES: [&'static str; 11] = ["nginx", "apache", "haproxy", "postfix", "dovecot", "sshd", "caddy", "iis", "strongswan", "wireguard", "pqdoctor"];
}

/// The stack a config file belongs to, from its name and contents.
pub fn detect(path: &str, text: &str) -> Option<Stack> {
    let name = path.replace('\\', "/").rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    let lower = text.to_ascii_lowercase();
    if name.ends_with(".toml") && lower.contains("[[listener]]") {
        return Some(Stack::Pqdoctor);
    }
    if name == "swanctl.conf" || (lower.contains("connections {") && lower.contains("proposals")) {
        return Some(Stack::Strongswan);
    }
    if lower.contains("[interface]") && lower.contains("privatekey") {
        return Some(Stack::Wireguard);
    }
    if name.starts_with("sshd_config") || lower.contains("\nkexalgorithms") || lower.contains("permitrootlogin") {
        return Some(Stack::Sshd);
    }
    if name == "main.cf" || lower.contains("smtpd_tls_") {
        return Some(Stack::Postfix);
    }
    if name.contains("dovecot") || lower.contains("ssl_cert = <") {
        return Some(Stack::Dovecot);
    }
    if name.contains("haproxy") || (lower.contains("frontend ") && lower.contains("bind ")) {
        return Some(Stack::Haproxy);
    }
    if name.eq_ignore_ascii_case("Caddyfile") || name == "caddyfile" {
        return Some(Stack::Caddy);
    }
    if name.ends_with(".config") && lower.contains("<system.webserver") {
        return Some(Stack::Iis);
    }
    if lower.contains("<virtualhost") || lower.contains("sslengine") || name.contains("httpd") || name.contains("apache") {
        return Some(Stack::Apache);
    }
    if lower.contains("server {") || lower.contains("ssl_certificate") || name.contains("nginx") {
        return Some(Stack::Nginx);
    }
    None
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub stack: Stack,
    /// The new file, when anything changes.
    pub new_text: Option<String>,
    pub notes: Vec<String>,
    /// Test the config, then reload (never run by pqdoctor).
    pub reload: Vec<String>,
    /// A change was possible, but not offered: this machine's OpenSSL can't use it (see the notes).
    #[serde(default)]
    pub withheld: bool,
}

const NGINX_GROUPS: &str = "X25519MLKEM768:X25519:prime256v1";

fn indent_of(l: &str) -> &str {
    &l[..l.len() - l.trim_start().len()]
}

fn is_comment(l: &str) -> bool {
    l.trim_start().starts_with('#')
}

/// `value` with `first` put at the front (unless it's already in the list), keeping the rest.
fn prepend(value: &str, sep: char, first: &[&str]) -> Option<String> {
    let parts: Vec<&str> = value.split(sep).map(str::trim).filter(|p| !p.is_empty()).collect();
    let missing: Vec<&str> = first.iter().copied().filter(|f| !parts.iter().any(|p| p.eq_ignore_ascii_case(f))).collect();
    if missing.is_empty() {
        return None;
    }
    let mut out: Vec<&str> = missing;
    out.extend(parts);
    Some(out.join(&sep.to_string()))
}

/// Splits `key value[;] [# comment]` keeping what's after the value.
fn split_directive<'a>(l: &'a str, key: &str, term: &str) -> Option<(&'a str, &'a str, &'a str)> {
    let t = l.trim_start();
    let rest = t.strip_prefix(key)?;
    if !rest.starts_with([' ', '\t', '=']) {
        return None;
    }
    let rest = rest.trim_start_matches([' ', '\t', '=']);
    let end = if term.is_empty() { rest.find(" #").unwrap_or(rest.len()) } else { rest.find(term).unwrap_or(rest.len()) };
    let (v, tail) = rest.split_at(end);
    Some((indent_of(l), v.trim_end(), tail))
}

fn nginx(lines: &mut Vec<String>, notes: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut have = false;
    for l in lines.iter_mut().filter(|l| !is_comment(l)) {
        if let Some((ind, v, tail)) = split_directive(l, "ssl_ecdh_curve", ";") {
            have = true;
            let v = if v.eq_ignore_ascii_case("auto") { "X25519:prime256v1".to_string() } else { v.to_string() };
            if let Some(nv) = prepend(&v, ':', &["X25519MLKEM768"]) {
                *l = format!("{ind}ssl_ecdh_curve {nv}{tail}");
                changed = true;
            }
        } else if let Some((ind, v, tail)) = split_directive(l, "ssl_protocols", ";") {
            if !v.split_whitespace().any(|p| p == "TLSv1.3") {
                *l = format!("{ind}ssl_protocols {v} TLSv1.3{tail}");
                changed = true;
                notes.push("Added TLSv1.3 to ssl_protocols: hybrid ML-KEM only exists in TLS 1.3.".into());
            }
        }
    }
    if !have {
        // http {} if the file has it (the setting is inherited by every server), else after the
        // first ssl_certificate of each server {}.
        if let Some(i) = lines.iter().position(|l| !is_comment(l) && l.trim_start().starts_with("http") && l.contains('{')) {
            let ind = format!("{}    ", indent_of(&lines[i]));
            lines.insert(i + 1, format!("{ind}ssl_ecdh_curve {NGINX_GROUPS};  # pqdoctor: post-quantum first"));
            changed = true;
        } else {
            let mut i = 0;
            let mut done_in_block = false;
            while i < lines.len() {
                let t = lines[i].trim_start().to_string();
                if t.starts_with("server") && t.contains('{') {
                    done_in_block = false;
                }
                if !is_comment(&lines[i]) && t.starts_with("ssl_certificate ") && !done_in_block {
                    let ind = indent_of(&lines[i]).to_string();
                    lines.insert(i + 1, format!("{ind}ssl_ecdh_curve {NGINX_GROUPS};  # pqdoctor: post-quantum first"));
                    done_in_block = true;
                    changed = true;
                    i += 1;
                }
                i += 1;
            }
        }
        if !changed {
            notes.push("No http {} block or ssl_certificate line found to add ssl_ecdh_curve to; add it where TLS is configured.".into());
        }
    }
    notes.push("Needs nginx linked against OpenSSL 3.5+ (check `nginx -V`); with an older OpenSSL, `nginx -t` rejects X25519MLKEM768.".into());
    changed
}

fn apache(lines: &mut Vec<String>, notes: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut have = false;
    for l in lines.iter_mut().filter(|l| !is_comment(l)) {
        let t = l.trim_start();
        let lower = t.to_ascii_lowercase();
        if lower.starts_with("sslopensslconfcmd") {
            let mut w = t.split_whitespace();
            let (_, cmd, val) = (w.next(), w.next().unwrap_or(""), w.next().unwrap_or(""));
            if cmd.eq_ignore_ascii_case("groups") || cmd.eq_ignore_ascii_case("curves") {
                have = true;
                if let Some(nv) = prepend(val, ':', &["X25519MLKEM768"]) {
                    *l = format!("{}SSLOpenSSLConfCmd {cmd} {nv}", indent_of(l));
                    changed = true;
                }
            }
        } else if lower.starts_with("sslprotocol ") && lower.contains("-all") && !lower.contains("tlsv1.3") {
            *l = format!("{} +TLSv1.3", l.trim_end());
            changed = true;
            notes.push("Added +TLSv1.3 to SSLProtocol.".into());
        }
    }
    if !have {
        let mut i = 0;
        let mut done = false;
        while i < lines.len() {
            let lower = lines[i].trim_start().to_ascii_lowercase();
            if lower.starts_with("<virtualhost") {
                done = false;
            }
            if !is_comment(&lines[i]) && !done && (lower.starts_with("sslengine on") || lower.starts_with("sslcertificatefile")) {
                let ind = indent_of(&lines[i]).to_string();
                lines.insert(i + 1, format!("{ind}SSLOpenSSLConfCmd Groups {NGINX_GROUPS}"));
                done = true;
                changed = true;
                i += 1;
            }
            i += 1;
        }
    }
    notes.push("Needs mod_ssl built against OpenSSL 3.5+ (`httpd -V`, `openssl version`).".into());
    changed
}

fn haproxy(lines: &mut Vec<String>, notes: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut have = false;
    for l in lines.iter_mut().filter(|l| !is_comment(l)) {
        if let Some((ind, v, tail)) = split_directive(l, "ssl-default-bind-curves", "") {
            have = true;
            if let Some(nv) = prepend(v, ':', &["X25519MLKEM768"]) {
                *l = format!("{ind}ssl-default-bind-curves {nv}{tail}");
                changed = true;
            }
        } else if l.trim_start().starts_with("bind ") && l.contains(" curves ") {
            let (before, after) = l.split_once(" curves ").unwrap();
            let (v, rest) = after.split_once(' ').unwrap_or((after, ""));
            if let Some(nv) = prepend(v, ':', &["X25519MLKEM768"]) {
                *l = format!("{before} curves {nv}{}{rest}", if rest.is_empty() { "" } else { " " });
                changed = true;
            }
        }
    }
    if !have {
        if let Some(i) = lines.iter().position(|l| l.trim() == "global") {
            lines.insert(i + 1, "    ssl-default-bind-curves X25519MLKEM768:X25519:P-256".into());
            changed = true;
        } else {
            notes.push("No `global` section found to add ssl-default-bind-curves to.".into());
        }
    }
    notes.push("Needs HAProxy built with OpenSSL 3.5+ or AWS-LC (`haproxy -vv`).".into());
    changed
}

fn keyed(lines: &mut Vec<String>, key: &str, sep: char, default: &str, notes: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut have = false;
    for l in lines.iter_mut().filter(|l| !is_comment(l)) {
        if let Some((ind, v, tail)) = split_directive(l, key, "") {
            have = true;
            if let Some(nv) = prepend(v, sep, &["X25519MLKEM768"]) {
                *l = format!("{ind}{key} = {nv}{tail}");
                changed = true;
            }
        }
    }
    if !have {
        lines.push(String::new());
        lines.push("# pqdoctor: post-quantum key exchange first".into());
        lines.push(format!("{key} = {default}"));
        changed = true;
        notes.push(format!("Added {key} at the end of the file."));
    }
    changed
}

const SSH_PQ: [&str; 3] = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];

fn sshd(lines: &mut [String], notes: &mut Vec<String>) -> bool {
    // The first KexAlgorithms outside a Match block is the one that applies.
    let first_match = lines.iter().position(|l| l.trim_start().to_ascii_lowercase().starts_with("match ")).unwrap_or(lines.len());
    let Some(i) = lines[..first_match].iter().position(|l| !is_comment(l) && l.trim_start().to_ascii_lowercase().starts_with("kexalgorithms")) else {
        notes.push("No KexAlgorithms line: OpenSSH's default applies, which is post-quantum since 9.0 (ML-KEM first since 10.0). If the check still says not post-quantum, look for a KexAlgorithms line in an Include'd file (sshd_config.d/) or upgrade OpenSSH; `sshd -T | grep kexalgorithms` shows what's in effect.".into());
        return false;
    };
    let l = lines[i].clone();
    let t = l.trim_start();
    let (key, v) = t.split_once(char::is_whitespace).unwrap_or((t, ""));
    let v = v.trim();
    if v.starts_with('-') {
        notes.push("KexAlgorithms removes methods from the default (-…); make sure none of the removed ones is mlkem768x25519-sha256 or sntrup761.".into());
        return false;
    }
    if v.starts_with('+') {
        notes.push("KexAlgorithms only appends to OpenSSH's default (+…), and the default is post-quantum since 9.0: nothing to change here. If the check says not post-quantum, upgrade OpenSSH.".into());
        return false;
    }
    let (prefix, list) = match v.strip_prefix('^') {
        Some(rest) => ("^", rest),
        None => ("", v),
    };
    let Some(nv) = prepend(list, ',', &SSH_PQ) else { return false };
    lines[i] = format!("{}{key} {prefix}{nv}", indent_of(&l));
    notes.push("mlkem768x25519-sha256 and sntrup761x25519-sha512 need OpenSSH 9.9+ (sntrup761x25519-sha512@openssh.com: 8.5+); `sshd -t` rejects names your version doesn't know, so run it before the reload.".into());
    true
}

/// One IKE/ESP proposal with an ML-KEM additional key exchange (RFC 9370, strongSwan 6.0+):
/// `aes256-sha256-x25519` → `aes256-sha256-x25519-ke1_mlkem768`. A proposal without a DH group
/// (ESP without PFS) is left alone: there's no key exchange to add to.
fn ike_proposal(p: &str) -> Option<String> {
    let t = p.trim();
    if t.is_empty() || t == "default" || t.contains("mlkem") || t.contains("ke1_") {
        return None;
    }
    let dh = ["x25519", "x448", "ecp256", "ecp384", "ecp521", "modp2048", "modp3072", "modp4096", "curve25519", "curve448"];
    t.split('-').any(|x| dh.contains(&x)).then(|| format!("{t}-ke1_mlkem768"))
}

fn strongswan(lines: &mut [String], notes: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut seen = false;
    for l in lines.iter_mut() {
        if is_comment(l) {
            continue;
        }
        let t = l.trim_start();
        let Some((k, v)) = t.split_once('=') else { continue };
        let key = k.trim();
        if key != "proposals" && key != "esp_proposals" {
            continue;
        }
        seen = true;
        let parts: Vec<String> = v.split(',').map(|p| ike_proposal(p).unwrap_or_else(|| p.trim().to_string())).collect();
        let nv = parts.join(", ");
        if nv != v.split(',').map(|p| p.trim()).collect::<Vec<_>>().join(", ") {
            *l = format!("{}{key} = {nv}", indent_of(l));
            changed = true;
        }
    }
    if !seen {
        notes.push("No proposals lines: strongSwan's defaults don't include ML-KEM. In each connection add `proposals = aes256-sha256-x25519-ke1_mlkem768, default` and in each child `esp_proposals = aes256gcm16-x25519-ke1_mlkem768, default`.".into());
    }
    notes.push("ke1_mlkem768 is an additional key exchange (RFC 9370, IKEv2 Intermediate): strongSwan 6.0+ on both ends, built with the ml plugin (`swanctl --list-algs | grep -i mlkem`). Keep a classical proposal after it (or `default`) until the peer is upgraded.".into());
    changed
}

/// pqdoctor proxy.toml: in [listener.tls] and [listener.http3], put X25519MLKEM768 first in
/// `groups` (a missing `groups` is already post-quantum first: the defaults are).
fn pqdoctor_proxy(lines: &mut [String], notes: &mut Vec<String>) -> bool {
    let mut section = String::new();
    let mut changed = false;
    for l in lines.iter_mut() {
        let t = l.trim();
        if t.starts_with('[') {
            section = t.trim_matches(|c| c == '[' || c == ']').trim().to_string();
            continue;
        }
        if !(section == "listener.tls" || section == "listener.http3") {
            continue;
        }
        let Some(rest) = t.strip_prefix("groups") else { continue };
        let Some(v) = rest.trim_start().strip_prefix('=') else { continue };
        let v = v.split('#').next().unwrap_or("").trim();
        let Some(inner) = v.strip_prefix('[').and_then(|x| x.strip_suffix(']')) else { continue };
        let mut gs: Vec<String> = inner.split(',').map(|g| g.trim().trim_matches('"').to_string()).filter(|g| !g.is_empty()).collect();
        if gs.first().map(String::as_str) == Some("X25519MLKEM768") {
            continue;
        }
        gs.retain(|g| !g.eq_ignore_ascii_case("X25519MLKEM768"));
        gs.insert(0, "X25519MLKEM768".into());
        let indent = &l[..l.len() - l.trim_start().len()];
        *l = format!("{indent}groups = [{}]", gs.iter().map(|g| format!("\"{g}\"")).collect::<Vec<_>>().join(", "));
        changed = true;
        notes.push(format!("[{section}] groups: X25519MLKEM768 first, the classical ones kept after it for older clients"));
    }
    if !changed {
        notes.push("No pinned classical groups: pqdoctor proxy's default groups already put X25519MLKEM768 first.".into());
    }
    changed
}

// ── Convergence settings (`fix --drain S --max-age S`; see `pqdoctor converge advise`) ──────────

/// The stacks whose convergence settings `fix --drain` / `--max-age` edits.
pub const CONVERGE_STACKS: [Stack; 3] = [Stack::Nginx, Stack::Haproxy, Stack::Pqdoctor];

/// Brace depth before each line (comments left out).
fn depths(lines: &[String]) -> Vec<i32> {
    let mut d = 0;
    lines
        .iter()
        .map(|l| {
            let before = d;
            let code = l.split('#').next().unwrap_or("");
            d += code.matches('{').count() as i32 - code.matches('}').count() as i32;
            before
        })
        .collect()
}

/// Sets `key value` everywhere it's set (outside comments). True when some line had it.
fn set_all(lines: &mut [String], key: &str, value: &str, term: &str, changed: &mut bool) -> bool {
    let mut have = false;
    for l in lines.iter_mut().filter(|l| !is_comment(l)) {
        if let Some((ind, v, tail)) = split_directive(l, key, term) {
            have = true;
            if v != value {
                // pqdoctor's own comment names the value: keep it true.
                let tail = if tail.contains("# pqdoctor converge") { tail.replace(v, value) } else { tail.to_string() };
                *l = format!("{ind}{key} {value}{tail}");
                *changed = true;
            }
        }
    }
    have
}

/// `l` opens a `key {` block.
fn opens(l: &str, key: &str) -> bool {
    !is_comment(l) && l.trim_start().strip_prefix(key).is_some_and(|r| r.trim_start().starts_with('{'))
}

fn nginx_converge(lines: &mut Vec<String>, drain: Option<u64>, max_age: Option<u64>, notes: &mut Vec<String>) -> bool {
    let mut changed = false;
    if let Some(d) = drain {
        let v = format!("{d}s");
        if !set_all(lines, "worker_shutdown_timeout", &v, ";", &mut changed) {
            let dep = depths(lines);
            match (0..lines.len()).find(|&i| dep[i] == 0 && (opens(&lines[i], "events") || opens(&lines[i], "http"))) {
                Some(i) => {
                    lines.insert(i, format!("worker_shutdown_timeout {v};  # pqdoctor converge: a reload ends old connections after {v}"));
                    changed = true;
                }
                None => notes.push(format!("worker_shutdown_timeout goes in nginx.conf's main context (outside http {{}}), and this file has no events {{}} or http {{}} block: add `worker_shutdown_timeout {v};` there.")),
            }
        }
        notes.push(format!("worker_shutdown_timeout {v}: after a reload, the old workers close the connections they still hold after {v}, so every connection from before the switch is gone by then. Measured (lab/converge testbed, nginx-shutdown20 vs nginx-reload): 100 % by connection 21 s instead of 85 s, classical bytes after the switch 2.5 MB instead of 10.0 MB; the cost was the 3 downloads still running, cut at the timeout."));
    }
    if let Some(m) = max_age {
        let v = format!("{m}s");
        if !set_all(lines, "keepalive_time", &v, ";", &mut changed) {
            let dep = depths(lines);
            let http: Vec<usize> = (0..lines.len()).filter(|&i| dep[i] == 0 && opens(&lines[i], "http")).collect();
            let at: Vec<usize> = if http.is_empty() { (0..lines.len()).filter(|&i| dep[i] == 0 && opens(&lines[i], "server")).collect() } else { http };
            if at.is_empty() {
                notes.push(format!("No http {{}} or server {{}} block found for keepalive_time; add `keepalive_time {v};` where your servers are configured."));
            }
            for &i in at.iter().rev() {
                let ind = format!("{}    ", indent_of(&lines[i]));
                lines.insert(i + 1, format!("{ind}keepalive_time {v};  # pqdoctor converge: no keep-alive connection serves requests longer than {v}"));
                changed = true;
            }
        }
        notes.push(format!("keepalive_time {v} (nginx 1.19.10+; the default is 1h): a keep-alive connection is closed once it has served requests for {v}, so clients that keep one open reconnect, post-quantum, within {v} even without a reload. Not measured in the testbed; its cost is a new handshake per such client every {v}."));
    }
    changed
}

fn haproxy_converge(lines: &mut Vec<String>, drain: Option<u64>, max_age: Option<u64>, notes: &mut Vec<String>) -> bool {
    let mut changed = false;
    if let Some(d) = drain {
        let v = format!("{d}s");
        if !set_all(lines, "hard-stop-after", &v, "", &mut changed) {
            match lines.iter().position(|l| l.trim() == "global") {
                Some(i) => {
                    lines.insert(i + 1, format!("    hard-stop-after {v}  # pqdoctor converge: a reload ends the old process's connections after {v}"));
                    changed = true;
                }
                None => notes.push(format!("No `global` section found to add `hard-stop-after {v}` to.")),
            }
        }
        notes.push(format!("hard-stop-after {v}: after a reload, the old process, which still holds the connections from before the switch, is stopped after {v}. Not measured in the testbed; the cost, as with nginx's worker_shutdown_timeout, is whatever is still running then (long downloads, WebSockets) being cut."));
    }
    if max_age.is_some() {
        notes.push("--max-age: pqdoctor doesn't edit a connection-age limit for HAProxy; --drain (hard-stop-after) is the setting it changes.".into());
    }
    changed
}

fn pqdoctor_converge(lines: &mut Vec<String>, drain: Option<u64>, max_age: Option<u64>, notes: &mut Vec<String>) -> Result<bool, String> {
    let mut changed = false;
    if let Some(d) = drain {
        if d > 3600 {
            return Err("--drain: the pqdoctor proxy's drain_timeout is at most 3600 seconds".into());
        }
        let first_table = lines.iter().position(|l| l.trim_start().starts_with('[')).unwrap_or(lines.len());
        let mut have = false;
        for l in lines[..first_table].iter_mut().filter(|l| !is_comment(l)) {
            let t = l.trim_start();
            let Some(rest) = t.strip_prefix("drain_timeout") else { continue };
            if !rest.trim_start().starts_with('=') {
                continue;
            }
            have = true;
            let tail = rest.find('#').map(|i| format!("  {}", &rest[i..])).unwrap_or_default();
            let new = format!("{}drain_timeout = {d}{tail}", indent_of(l));
            if *l != new {
                *l = new;
                changed = true;
            }
        }
        if !have {
            let at_end = first_table == lines.len();
            lines.insert(first_table, format!("drain_timeout = {d}                  # pqdoctor converge: open connections get {d} s on stop"));
            if !at_end {
                lines.insert(first_table + 1, String::new());
            }
            changed = true;
        }
        notes.push(format!("drain_timeout = {d}: on stop, open connections get GOAWAY / Connection: close and {d} s, then the rest are closed. A reload keeps open connections on the handshake they made, so after switching the groups, restart the proxy (stop, then start) to bound convergence to {d} s; the cost is whatever is still running after {d} s being cut."));
    }
    if max_age.is_some() {
        notes.push("--max-age: the pqdoctor proxy has no connection-age limit; --drain (drain_timeout, then a restart) is the setting it changes.".into());
    }
    Ok(changed)
}

/// Settings that end the connections still open from before a switch, so the traffic converges
/// on the post-quantum groups the switch put first: `drain` bounds how long a reload (nginx,
/// HAProxy) or a stop (the pqdoctor proxy) lets them run; `max_age` bounds a keep-alive
/// connection's life (nginx). The new text when anything changes, and what each setting does.
pub fn converge_edit(stack: Stack, text: &str, drain: Option<u64>, max_age: Option<u64>) -> Result<(Option<String>, Vec<String>), String> {
    if drain == Some(0) || max_age == Some(0) {
        return Err("--drain and --max-age are seconds, more than 0".into());
    }
    if !CONVERGE_STACKS.contains(&stack) {
        return Err(format!("--drain / --max-age edit {} only; for {} see `pqdoctor converge advise --platform {}`", CONVERGE_STACKS.map(|s| s.name()).join(", "), stack.name(), stack.name()));
    }
    let crlf = text.contains("\r\n");
    let trailing_nl = text.ends_with('\n');
    let mut lines: Vec<String> = text.lines().map(|l| l.trim_end_matches('\r').to_string()).collect();
    let mut notes = vec![];
    let changed = match stack {
        Stack::Nginx => nginx_converge(&mut lines, drain, max_age, &mut notes),
        Stack::Haproxy => haproxy_converge(&mut lines, drain, max_age, &mut notes),
        _ => pqdoctor_converge(&mut lines, drain, max_age, &mut notes)?,
    };
    let nl = if crlf { "\r\n" } else { "\n" };
    let new_text = changed.then(|| {
        let mut s = lines.join(nl);
        if trailing_nl {
            s += nl;
        }
        s
    });
    Ok((new_text, notes))
}

/// The note for a run that puts the convergence settings in first.
pub const SETTINGS_FIRST: &str = "Stage 1 of 2: only the drain settings this run, in a reload of their own. A worker reads them from the configuration it was started with: in the lab (lab/converge advise-lab), worker_shutdown_timeout added in the same reload as the group switch left a download from before the switch running to its end, 52 s later; set beforehand, the switch's reload cut it at the timeout. Connections opened before this reload aren't bounded by it either. Run the same command again for stage 2, the switch to post-quantum, once the connections from before now have had time to end (or right away, accepting that those may run on).";

/// What `fix --drain / --max-age` changes in this run: the plan, and whether it is the settings
/// alone (stage 1, when the group switch is still to come on nginx or HAProxy, whose old workers
/// keep the drain they started with) or the switch with them.
pub fn plan_converge(stack: Stack, text: &str, drain: Option<u64>, max_age: Option<u64>) -> Result<(Plan, bool), String> {
    let mut p = plan(stack, text);
    if p.withheld {
        // No switch possible here yet: the settings only matter after it.
        return Ok((p, false));
    }
    let (alone, notes) = converge_edit(stack, text, drain, max_age)?;
    p.notes.extend(notes);
    if stack != Stack::Pqdoctor && p.new_text.is_some() && alone.is_some() {
        p.new_text = alone;
        p.notes.push(SETTINGS_FIRST.into());
        return Ok((p, true));
    }
    if let Some(switched) = p.new_text.clone() {
        if let (Some(both), _) = converge_edit(stack, &switched, drain, max_age)? {
            p.new_text = Some(both);
        }
    } else {
        p.new_text = alone;
    }
    Ok((p, false))
}

// ── Hand-set curve lists ───────────────────────────────────────────────────────

/// One curve name, normalised: prime256v1 / secp256r1 / P-256 → "p256".
fn curve_key(c: &str) -> String {
    match c.trim().to_ascii_lowercase().as_str() {
        "prime256v1" | "secp256r1" | "p-256" | "p256" => "p256".into(),
        "secp384r1" | "p-384" | "p384" => "p384".into(),
        "secp521r1" | "p-521" | "p521" => "p521".into(),
        other => other.into(),
    }
}

/// The curve lists old config templates carry (Mozilla's 2019 generator and the guides that
/// copied it): `X25519:prime256v1:secp384r1`, `prime256v1:secp384r1`, `secp384r1`.
const TEMPLATES: [&[&str]; 3] = [&["x25519", "p256", "p384"], &["p256", "p384"], &["p384"]];

/// A hand-set list without a post-quantum group: Some(true) when it's a known template,
/// Some(false) otherwise; None when it has a PQ group or isn't a list (`auto`, empty).
pub fn template_kind(value: &str) -> Option<bool> {
    let keys: Vec<String> = value.split([':', ',', ' ', '\t']).filter(|c| !c.trim().is_empty()).map(curve_key).collect();
    if keys.is_empty() || keys.iter().any(|k| k == "auto" || k.contains("mlkem") || k.contains("kyber")) {
        return None;
    }
    Some(TEMPLATES.iter().any(|t| t.len() == keys.len() && t.iter().zip(&keys).all(|(a, b)| a == b)))
}

fn curve_finding(directive: &str, value: &str, caddy: bool) -> Option<String> {
    let kind = if template_kind(value)? { "a curve list copied from an old Mozilla (or similar) config template" } else { "a hand-set curve list" };
    let fix = if caddy {
        "Put x25519mlkem768 first (Caddy 2.10+), or delete the line: Caddy's default already starts with it."
    } else {
        "Put X25519MLKEM768 first and keep the rest (the change pqdoctor proposes when the library can do it), or delete the line to use the library default: OpenSSL 3.5's default already starts with X25519MLKEM768."
    };
    Some(format!("`{directive} {value}` is {kind} with no post-quantum group: it overrides the library's default, so ML-KEM can't be negotiated even on a library that has it. {fix}"))
}

/// Findings for each hand-set curve list in the file (before any change).
pub fn curve_findings(stack: Stack, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in text.lines().map(|l| l.trim_end_matches('\r')).filter(|l| !is_comment(l)) {
        let t = l.trim_start();
        let found: Option<(String, String)> = match stack {
            Stack::Nginx => split_directive(l, "ssl_ecdh_curve", ";").map(|(_, v, _)| ("ssl_ecdh_curve".into(), v.into())),
            Stack::Apache => {
                let mut w = t.split_whitespace();
                match (w.next(), w.next(), w.next()) {
                    (Some(k), Some(cmd), Some(v)) if k.eq_ignore_ascii_case("SSLOpenSSLConfCmd") && (cmd.eq_ignore_ascii_case("groups") || cmd.eq_ignore_ascii_case("curves")) => Some((format!("SSLOpenSSLConfCmd {cmd}"), v.into())),
                    _ => None,
                }
            }
            Stack::Haproxy => split_directive(l, "ssl-default-bind-curves", "").map(|(_, v, _)| ("ssl-default-bind-curves".into(), v.into())).or_else(|| {
                (t.starts_with("bind ") && l.contains(" curves ")).then(|| ("bind … curves".into(), l.split_once(" curves ").unwrap().1.split_whitespace().next().unwrap_or("").into()))
            }),
            Stack::Postfix => split_directive(l, "tls_eecdh_auto_curves", "").map(|(_, v, _)| ("tls_eecdh_auto_curves =".into(), v.into())),
            Stack::Dovecot => split_directive(l, "ssl_curve_list", "").map(|(_, v, _)| ("ssl_curve_list =".into(), v.into())),
            Stack::Caddy => t.strip_prefix("curves").filter(|r| r.starts_with([' ', '\t'])).map(|r| ("curves".into(), r.trim().into())),
            _ => None,
        };
        if let Some((d, v)) = found {
            if let Some(f) = curve_finding(&d, &v, stack == Stack::Caddy) {
                out.push(f);
            }
        }
    }
    out
}

/// Stacks whose post-quantum group comes from OpenSSL (the ones the local gate applies to).
fn on_openssl(stack: Stack) -> bool {
    matches!(stack, Stack::Nginx | Stack::Apache | Stack::Haproxy | Stack::Postfix | Stack::Dovecot)
}

/// What to change in `text` for `stack`. On the server itself, exact for its OpenSSL and release.
pub fn plan(stack: Stack, text: &str) -> Plan {
    plan_on(stack, text, crate::distro::this_machine())
}

/// [`plan`] with this machine's facts given (None: not on the server, or not known).
pub fn plan_on(stack: Stack, text: &str, here: Option<&crate::distro::System>) -> Plan {
    let mut p = plan_text(stack, text);
    let findings = curve_findings(stack, text);
    let gate = match here {
        Some(sys) if on_openssl(stack) => crate::distro::gate(sys, stack),
        _ => crate::distro::Gate::NotHere,
    };
    match gate {
        crate::distro::Gate::TooOld(r) => {
            let lib = r.library.clone().expect("a gated reading has a library");
            let mut notes = findings;
            notes.push(format!(
                "Not offering the config-only fix: {} on this machine uses {} ({}), and X25519MLKEM768 needs OpenSSL 3.5 or newer — adding it to the curve list would only make the config test fail.",
                r.program,
                lib.display(),
                r.evidence
            ));
            match here.and_then(|h| h.os.as_ref()) {
                Some(os) => notes.extend(crate::remedy::distro_path(os)),
                None => notes.push(crate::remedy::DISTROS_WITH_3_5.into()),
            }
            if let Some(stop) = crate::remedy::oqs_stopgap(&lib, Some(stack)) {
                notes.extend(stop);
            }
            notes.push("Or make it post-quantum today without touching OpenSSL: `pqdoctor sidecar <host>` (pqdoctor proxy or cloudflared in front).".into());
            p.notes = notes;
            p.withheld = p.new_text.is_some();
            p.new_text = None;
        }
        crate::distro::Gate::Capable(r) => {
            p.notes.retain(|n| !n.starts_with("Needs "));
            p.notes.push(format!("Checked on this machine: {} uses {} — it has ML-KEM, so this config change is enough.", r.program, r.library.as_ref().map(|l| l.display()).unwrap_or_default()));
            p.notes.splice(0..0, findings);
        }
        crate::distro::Gate::NotHere => {
            p.notes.splice(0..0, findings);
        }
    }
    p
}

fn plan_text(stack: Stack, text: &str) -> Plan {
    let crlf = text.contains("\r\n");
    let trailing_nl = text.ends_with('\n');
    let mut lines: Vec<String> = text.lines().map(|l| l.trim_end_matches('\r').to_string()).collect();
    let mut notes = vec![];
    let changed = match stack {
        Stack::Nginx => nginx(&mut lines, &mut notes),
        Stack::Apache => apache(&mut lines, &mut notes),
        Stack::Haproxy => haproxy(&mut lines, &mut notes),
        Stack::Postfix => {
            notes.push("Postfix gets PQ from OpenSSL 3.5+ (`postconf -a`, `openssl version`); tls_eecdh_auto_curves is its group list (see postconf(5)).".into());
            keyed(&mut lines, "tls_eecdh_auto_curves", ' ', "X25519MLKEM768 X25519 prime256v1", &mut notes)
        }
        Stack::Dovecot => {
            notes.push("ssl_curve_list is Dovecot 2.3's name; check `doveconf -d | grep curve` on 2.4. Needs OpenSSL 3.5+.".into());
            keyed(&mut lines, "ssl_curve_list", ':', NGINX_GROUPS, &mut notes)
        }
        Stack::Sshd => sshd(&mut lines, &mut notes),
        Stack::Caddy => {
            notes.push("Caddy built with Go 1.24+ offers X25519MLKEM768 by default: upgrade Caddy and remove any `curves` option from the tls block (or put x25519mlkem768 first in it). Nothing to rewrite automatically.".into());
            false
        }
        Stack::Iis => {
            notes.push("IIS uses Windows Schannel: post-quantum key exchange depends on the Windows Server version, not a config file. Until yours offers ML-KEM, put a PQ-capable reverse proxy or Cloudflare Tunnel in front.".into());
            false
        }
        Stack::Strongswan => strongswan(&mut lines, &mut notes),
        Stack::Wireguard => {
            notes.push("WireGuard's handshake is X25519 only; nothing in wg0.conf makes it post-quantum. Rosenpass runs next to it and rotates a post-quantum preshared key (Classic McEliece + ML-KEM) into the tunnel every two minutes: `rosenpass gen-keys`, exchange the public keys, then `rosenpass exchange-config` with `device = \"wg0\"` and the peer's WireGuard public key. The PSK protects recorded traffic against a future quantum attacker; WireGuard itself is unchanged.".into());
            notes.push("Or carry the UDP through pqdoctor: `pqdoctor proxy wrap DIR --udp --tunnel host:port --target 127.0.0.1:51820` (QUIC datagrams, ML-KEM) and set the WireGuard MTU to 1280.".into());
            false
        }
        Stack::Pqdoctor => pqdoctor_proxy(&mut lines, &mut notes),
    };
    let nl = if crlf { "\r\n" } else { "\n" };
    let new_text = changed.then(|| {
        let mut s = lines.join(nl);
        if trailing_nl {
            s += nl;
        }
        s
    });
    let reload = match stack {
        Stack::Nginx => vec!["sudo nginx -t".into(), "sudo systemctl reload nginx".into()],
        Stack::Apache => vec!["sudo apachectl configtest".into(), "sudo systemctl reload apache2   # httpd on RHEL-like systems".into()],
        Stack::Haproxy => vec!["sudo haproxy -c -f /etc/haproxy/haproxy.cfg".into(), "sudo systemctl reload haproxy".into()],
        Stack::Postfix => vec!["sudo postfix check".into(), "sudo postfix reload".into()],
        Stack::Dovecot => vec!["sudo doveconf -n > /dev/null".into(), "sudo systemctl reload dovecot".into()],
        Stack::Sshd => vec!["sudo sshd -t".into(), "sudo systemctl reload ssh   # 'sshd' on some systems; open sessions stay up".into()],
        Stack::Caddy => vec!["caddy validate --config /etc/caddy/Caddyfile".into(), "sudo systemctl reload caddy".into()],
        Stack::Iis => vec![],
        Stack::Strongswan => vec!["sudo swanctl --load-all".into(), "sudo swanctl --list-sas   # re-keyed SAs show KE1_MLKEM_768".into()],
        Stack::Wireguard => vec![],
        Stack::Pqdoctor => vec!["pqdoctor proxy check proxy.toml".into(), "pqdoctor proxy reload proxy.toml".into()],
    };
    Plan { stack, new_text, notes, reload, withheld: false }
}

// ── Unified diff (Myers) ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Keep,
    Del,
    Add,
}

/// Myers' O(ND) diff: the edit script turning `a` into `b`.
fn myers(a: &[&str], b: &[&str]) -> Vec<(Op, usize, usize)> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    let max = (n + m) as usize;
    let off = max as isize;
    let mut v = vec![0isize; 2 * max + 2];
    let mut trace: Vec<Vec<isize>> = Vec::new();
    'outer: for d in 0..=max as isize {
        trace.push(v.clone());
        let mut k = -d;
        while k <= d {
            let idx = (k + off) as usize;
            let mut x = if k == -d || (k != d && v[idx - 1] < v[idx + 1]) { v[idx + 1] } else { v[idx - 1] + 1 };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[idx] = x;
            if x >= n && y >= m {
                trace.push(v.clone());
                break 'outer;
            }
            k += 2;
        }
    }
    // Backtrack.
    let mut ops = Vec::new();
    let (mut x, mut y) = (n, m);
    for d in (0..trace.len() as isize - 1).rev() {
        let v = &trace[d as usize];
        let k = x - y;
        let idx = (k + off) as usize;
        let prev_k = if k == -d || (k != d && v[idx - 1] < v[idx + 1]) { k + 1 } else { k - 1 };
        let prev_x = v[(prev_k + off) as usize];
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            ops.push((Op::Keep, x as usize, y as usize));
        }
        if d > 0 {
            if x == prev_x {
                y -= 1;
                ops.push((Op::Add, x as usize, y as usize));
            } else {
                x -= 1;
                ops.push((Op::Del, x as usize, y as usize));
            }
        }
    }
    ops.reverse();
    ops
}

/// A unified diff (3 lines of context) between two texts.
pub fn unified_diff(old: &str, new: &str, path: &str) -> String {
    let a: Vec<&str> = old.lines().map(|l| l.trim_end_matches('\r')).collect();
    let b: Vec<&str> = new.lines().map(|l| l.trim_end_matches('\r')).collect();
    let ops = myers(&a, &b);
    if ops.iter().all(|o| o.0 == Op::Keep) {
        return String::new();
    }
    let mut out = format!("--- {path}\n+++ {path} (pqdoctor)\n");
    let ctx = 3;
    let changes: Vec<usize> = ops.iter().enumerate().filter(|(_, o)| o.0 != Op::Keep).map(|(i, _)| i).collect();
    let mut i = 0;
    while i < changes.len() {
        let start = changes[i].saturating_sub(ctx);
        let mut end = changes[i];
        while i < changes.len() && changes[i] <= end + 2 * ctx {
            end = changes[i];
            i += 1;
        }
        let end = (end + ctx + 1).min(ops.len());
        let hunk = &ops[start..end];
        let a0 = hunk.iter().find(|o| o.0 != Op::Add).map(|o| o.1).unwrap_or(hunk[0].1);
        let b0 = hunk.iter().find(|o| o.0 != Op::Del).map(|o| o.2).unwrap_or(hunk[0].2);
        let alen = hunk.iter().filter(|o| o.0 != Op::Add).count();
        let blen = hunk.iter().filter(|o| o.0 != Op::Del).count();
        out += &format!("@@ -{},{alen} +{},{blen} @@\n", if alen == 0 { a0 } else { a0 + 1 }, if blen == 0 { b0 } else { b0 + 1 });
        for (op, x, y) in hunk {
            match op {
                Op::Keep => out += &format!(" {}\n", a[*x]),
                Op::Del => out += &format!("-{}\n", a[*x]),
                Op::Add => out += &format!("+{}\n", b[*y]),
            }
        }
    }
    out
}

/// PATH.bak, or PATH.bak.1, .2, … when that's taken.
pub fn backup_path(path: &str) -> String {
    let base = format!("{path}.bak");
    if !std::path::Path::new(&base).exists() {
        return base;
    }
    (1..).map(|n| format!("{base}.{n}")).find(|p| !std::path::Path::new(p).exists()).unwrap()
}

#[cfg(test)]
mod distro_tests {
    use super::*;
    use crate::distro::{Outputs, System};

    const UBUNTU_2204: &str = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"22.04\"\n";
    const UBUNTU_2004: &str = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"20.04\"\n";
    const NGINX_CONF: &str = "http {\n    server {\n        listen 443 ssl;\n        ssl_certificate /etc/ssl/a.pem;\n        ssl_ecdh_curve X25519:prime256v1:secp384r1;\n    }\n}\n";

    fn sys(os: &str, openssl: &str, nginx: Option<&str>) -> System {
        System::from_outputs(&Outputs {
            os_release: Some(os.into()),
            openssl_version: Some(format!("OpenSSL {openssl} 1 Jan 2024\n")),
            nginx_v: nginx.map(|v| format!("nginx version: nginx/1.24.0\nbuilt with OpenSSL {v} 1 Jan 2024\n")),
            ..Default::default()
        })
    }

    #[test]
    fn templates_for_each_directive() {
        let has = |stack: Stack, text: &str, what: &str| curve_findings(stack, text).iter().any(|f| f.contains(what));
        const T: &str = "copied from an old Mozilla";
        assert!(has(Stack::Nginx, "ssl_ecdh_curve X25519:prime256v1:secp384r1;\n", T));
        assert!(has(Stack::Nginx, "  ssl_ecdh_curve secp384r1;\n", T));
        assert!(has(Stack::Apache, "SSLOpenSSLConfCmd Curves X25519:P-256:P-384\n", T));
        assert!(has(Stack::Apache, "SSLOpenSSLConfCmd Groups prime256v1:secp384r1\n", T));
        assert!(has(Stack::Haproxy, "global\n    ssl-default-bind-curves X25519:P-256:P-384\n", T));
        assert!(has(Stack::Haproxy, "frontend f\n    bind :443 ssl crt /a.pem curves prime256v1:secp384r1 alpn h2\n", T));
        assert!(has(Stack::Postfix, "tls_eecdh_auto_curves = X25519 prime256v1 secp384r1\n", T));
        assert!(has(Stack::Dovecot, "ssl_curve_list = X25519:prime256v1:secp384r1\n", T));
        assert!(has(Stack::Caddy, "example.com {\n    tls {\n        curves x25519 secp256r1 secp384r1\n    }\n}\n", "x25519mlkem768 first"));
        // Not a template: a hand-set list, said so.
        let f = curve_findings(Stack::Nginx, "ssl_ecdh_curve secp521r1:X448;\n");
        assert!(f.len() == 1 && f[0].contains("a hand-set curve list") && !f[0].contains("Mozilla"));
        // A PQ group, `auto`, a comment or no list at all: nothing to say.
        assert!(curve_findings(Stack::Nginx, "ssl_ecdh_curve X25519MLKEM768:X25519;\nssl_ecdh_curve auto;\n# ssl_ecdh_curve secp384r1;\n").is_empty());
        assert!(curve_findings(Stack::Sshd, "KexAlgorithms curve25519-sha256\n").is_empty());
        assert_eq!((template_kind("X25519:P-256:P-384"), template_kind("P-384:P-256"), template_kind("auto")), (Some(true), Some(false), None));
        // The plan carries the finding first, and the diff keeps the rest after the PQ group.
        let p = plan_on(Stack::Nginx, NGINX_CONF, None);
        assert!(p.notes[0].contains(T));
        assert!(p.new_text.unwrap().contains("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;"));
    }

    #[test]
    fn no_config_only_fix_on_old_openssl() {
        // Ubuntu 22.04, nginx on OpenSSL 3.0.2: no diff, why, the LTS trap, and the stopgap.
        let p = plan_on(Stack::Nginx, NGINX_CONF, Some(&sys(UBUNTU_2204, "3.0.2", Some("3.0.2"))));
        assert!(p.new_text.is_none());
        let all = p.notes.join("\n");
        assert!(all.contains("Not offering the config-only fix") && all.contains("OpenSSL 3.0.2"), "{all}");
        assert!(all.contains("24.04 still ships OpenSSL 3.0") && all.contains("26.04"), "{all}");
        assert!(all.contains("oqs-provider") && all.contains("not FIPS-validated") && all.contains("ssl_ecdh_curve X25519MLKEM768"), "{all}");
        assert!(all.contains("copied from an old Mozilla"), "the finding stays");
        // Ubuntu 20.04 on 1.1.1f: no diff, no stopgap (1.1.1 can't load providers).
        let p = plan_on(Stack::Nginx, NGINX_CONF, Some(&sys(UBUNTU_2004, "1.1.1f", Some("1.1.1f"))));
        assert!(p.new_text.is_none() && !p.notes.join("\n").contains("oqs-provider"));
        // nginx on 3.5: the diff, and it says it checked.
        let p = plan_on(Stack::Nginx, NGINX_CONF, Some(&sys(UBUNTU_2204, "3.0.2", Some("3.5.3"))));
        assert!(p.new_text.is_some() && p.notes.iter().any(|n| n.starts_with("Checked on this machine")) && !p.notes.iter().any(|n| n.starts_with("Needs ")));
        // nginx isn't installed here (a copy of the config): the diff as before.
        let p = plan_on(Stack::Nginx, NGINX_CONF, Some(&sys(UBUNTU_2204, "3.0.2", None)));
        assert!(p.new_text.is_some());
        // Postfix on the system OpenSSL 3.0.
        let mut s = sys(UBUNTU_2204, "3.0.2", None);
        s = System { servers: vec![crate::fingerprint::LocalReading { program: "postfix".into(), version: Some("3.6.4".into()), library: s.openssl.as_ref().and_then(|o| o.library.clone()), evidence: "postfix 3.6.4".into() }], ..s };
        let p = plan_on(Stack::Postfix, "tls_eecdh_auto_curves = X25519 prime256v1\n", Some(&s));
        assert!(p.new_text.is_none() && p.notes.join("\n").contains("tls_eecdh_auto_curves = X25519MLKEM768"));
        // sshd isn't gated by OpenSSL.
        assert!(plan_on(Stack::Sshd, "KexAlgorithms curve25519-sha256\n", Some(&s)).new_text.is_some());
    }
}

#[cfg(test)]
mod vpn_tests {
    use super::*;

    #[test]
    fn strongswan_gets_an_mlkem_additional_key_exchange() {
        let conf = "connections {\n  site {\n    proposals = aes256-sha256-x25519, aes128-sha256-ecp256\n    children {\n      net {\n        esp_proposals = aes256gcm16-x25519, aes256gcm16\n      }\n    }\n  }\n}\n";
        assert_eq!(detect("/etc/swanctl/swanctl.conf", conf), Some(Stack::Strongswan));
        let p = plan(Stack::Strongswan, conf);
        let t = p.new_text.unwrap();
        assert!(t.contains("proposals = aes256-sha256-x25519-ke1_mlkem768, aes128-sha256-ecp256-ke1_mlkem768"), "{t}");
        assert!(t.contains("esp_proposals = aes256gcm16-x25519-ke1_mlkem768, aes256gcm16\n"), "no DH, no PFS: left alone: {t}");
        assert!(plan(Stack::Strongswan, &t).new_text.is_none(), "idempotent");
    }

    #[test]
    fn a_pqdoctor_proxy_pinned_to_x25519_gets_ml_kem_first() {
        let conf = "[[listener]]
name = \"api\"
[listener.tls]
cert = \"c\"
groups = [\"X25519\", \"secp256r1\"]
[listener.backend_tls]
groups = [\"X25519\"]
";
        assert_eq!(detect("/etc/pqdoctor/api.toml", conf), Some(Stack::Pqdoctor));
        let p = plan(Stack::Pqdoctor, conf);
        let t = p.new_text.unwrap();
        assert!(t.contains("[listener.tls]
cert = \"c\"
groups = [\"X25519MLKEM768\", \"X25519\", \"secp256r1\"]"), "{t}");
        assert!(t.contains("[listener.backend_tls]
groups = [\"X25519\"]"), "the backend side is the client's choice: untouched");
        assert!(plan(Stack::Pqdoctor, &t).new_text.is_none(), "idempotent");
    }

    #[test]
    fn wireguard_explains_rosenpass() {
        let conf = "[Interface]\nPrivateKey = x\nListenPort = 51820\n";
        assert_eq!(detect("/etc/wireguard/wg0.conf", conf), Some(Stack::Wireguard));
        let p = plan(Stack::Wireguard, conf);
        assert!(p.new_text.is_none() && p.notes.iter().any(|n| n.contains("Rosenpass")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nginx_existing_curve_and_protocols() {
        let conf = "server {\n    listen 443 ssl;\n    ssl_certificate /e/c.pem;\n    ssl_protocols TLSv1.2;\n    ssl_ecdh_curve X25519:prime256v1;  # tuned\n}\n";
        let p = plan(Stack::Nginx, conf);
        let new = p.new_text.unwrap();
        assert!(new.contains("    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;  # tuned\n"), "{new}");
        assert!(new.contains("ssl_protocols TLSv1.2 TLSv1.3;"));
        // Idempotent.
        assert!(plan(Stack::Nginx, &new).new_text.is_none());
        let d = unified_diff(conf, &new, "site.conf");
        assert!(d.starts_with("--- site.conf\n+++ site.conf (pqdoctor)\n@@ -1,6 +1,6 @@\n"), "{d}");
        assert!(d.contains("-    ssl_ecdh_curve X25519:prime256v1;  # tuned\n") && d.contains("+    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;  # tuned\n"), "{d}");
    }

    #[test]
    fn nginx_inserts_into_http_or_each_server() {
        let p = plan(Stack::Nginx, "events {}\nhttp {\n    include mime.types;\n}\n");
        assert!(p.new_text.unwrap().contains("http {\n    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"));
        let two = "server {\n  ssl_certificate a.pem;\n  ssl_certificate b.pem;\n}\nserver {\n  ssl_certificate c.pem;\n}\n";
        let n = plan(Stack::Nginx, two).new_text.unwrap();
        assert_eq!(n.matches("ssl_ecdh_curve").count(), 2, "one per server block: {n}");
        assert!(n.starts_with("server {\n  ssl_certificate a.pem;\n  ssl_ecdh_curve"));
    }

    #[test]
    fn every_listener_in_the_file_is_rewritten_and_none_added() {
        // PQD-1880: a partial rewrite must not leave one server classical next to a repaired one,
        // and a fix never adds or removes a listener.
        let conf = "server {
    listen 443 ssl;
    ssl_ecdh_curve X25519:prime256v1;
}
server {
    listen 8443 ssl;
    ssl_ecdh_curve prime256v1;
}
server {
    listen 80;
}
";
        let new = plan(Stack::Nginx, conf).new_text.unwrap();
        assert!(new.contains("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;") && new.contains("ssl_ecdh_curve X25519MLKEM768:prime256v1;"), "{new}");
        assert!(!new.lines().any(|l| l.trim_start().starts_with("ssl_ecdh_curve") && !l.contains("X25519MLKEM768")), "{new}");
        let listens = |t: &str| t.lines().filter(|l| l.trim_start().starts_with("listen")).map(str::to_string).collect::<Vec<_>>();
        assert_eq!(listens(&new), listens(conf));
        let ha = "frontend a
    bind :443 ssl crt /e/a.pem curves X25519:P-256
frontend b
    bind :8443 ssl crt /e/b.pem curves P-256
";
        let new = plan(Stack::Haproxy, ha).new_text.unwrap();
        assert_eq!(new.matches("X25519MLKEM768").count(), 2, "{new}");
        assert_eq!(new.matches("bind ").count(), 2);
    }

    #[test]
    fn apache_haproxy_postfix_dovecot() {
        let a = plan(Stack::Apache, "<VirtualHost *:443>\n  SSLEngine on\n  SSLProtocol -all +TLSv1.2\n</VirtualHost>\n").new_text.unwrap();
        assert!(a.contains("  SSLEngine on\n  SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1\n") && a.contains("+TLSv1.2 +TLSv1.3"), "{a}");
        let a2 = plan(Stack::Apache, "SSLOpenSSLConfCmd Curves X25519:secp384r1\n").new_text.unwrap();
        assert_eq!(a2, "SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:secp384r1\n");
        let h = plan(Stack::Haproxy, "global\n    log stdout\nfrontend f\n    bind :443 ssl crt /c.pem curves X25519:P-256 alpn h2\n").new_text.unwrap();
        assert!(h.contains("global\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-256\n") && h.contains("curves X25519MLKEM768:X25519:P-256 alpn h2"), "{h}");
        let pf = plan(Stack::Postfix, "smtpd_tls_security_level = may\ntls_eecdh_auto_curves = X25519 prime256v1\n").new_text.unwrap();
        assert!(pf.ends_with("tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1\n"), "{pf}");
        let pf2 = plan(Stack::Postfix, "smtpd_tls_security_level = may\n").new_text.unwrap();
        assert!(pf2.ends_with("tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1\n"));
        let dv = plan(Stack::Dovecot, "ssl = required\r\nssl_curve_list = X25519:prime256v1\r\n").new_text.unwrap();
        assert_eq!(dv, "ssl = required\r\nssl_curve_list = X25519MLKEM768:X25519:prime256v1\r\n", "CRLF kept");
    }

    #[test]
    fn sshd_only_the_effective_line() {
        let conf = "Port 22\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\nMatch User git\n    KexAlgorithms curve25519-sha256\n";
        let n = plan(Stack::Sshd, conf).new_text.unwrap();
        assert!(n.contains("\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256\n"), "{n}");
        assert!(n.ends_with("    KexAlgorithms curve25519-sha256\n"), "inside Match untouched");
        assert!(plan(Stack::Sshd, "Port 22\n").new_text.is_none());
        assert!(plan(Stack::Sshd, "KexAlgorithms +curve25519-sha256\n").new_text.is_none());
        assert!(plan(Stack::Sshd, "KexAlgorithms ^curve25519-sha256\n").new_text.unwrap().contains("KexAlgorithms ^mlkem768x25519-sha256,"));
        let c = plan(Stack::Caddy, "example.com {\n}\n");
        assert!(c.new_text.is_none() && c.notes[0].contains("Go 1.24"));
        assert!(plan(Stack::Iis, "").notes[0].contains("Schannel"));
    }

    #[test]
    fn detects_stacks() {
        assert_eq!(detect("/etc/ssh/sshd_config", "Port 22"), Some(Stack::Sshd));
        assert_eq!(detect("/etc/postfix/main.cf", ""), Some(Stack::Postfix));
        assert_eq!(detect("/etc/nginx/sites-enabled/x", "server {\n listen 443 ssl;"), Some(Stack::Nginx));
        assert_eq!(detect("a.conf", "<VirtualHost *:443>"), Some(Stack::Apache));
        assert_eq!(detect("/etc/haproxy/haproxy.cfg", ""), Some(Stack::Haproxy));
        assert_eq!(detect("Caddyfile", ""), Some(Stack::Caddy));
        assert_eq!(detect("notes.txt", "hello"), None);
    }

    #[test]
    fn diff_of_inserts_and_far_apart_changes() {
        let a = (1..=20).map(|i| format!("l{i}")).collect::<Vec<_>>().join("\n") + "\n";
        let b = a.replace("l2\n", "l2\nNEW\n").replace("l18\n", "L18\n");
        let d = unified_diff(&a, &b, "f");
        assert_eq!(d.matches("@@").count(), 4, "two hunks: {d}");
        assert!(d.contains("@@ -1,5 +1,6 @@\n l1\n l2\n+NEW\n l3\n"), "{d}");
        assert!(d.contains("-l18\n+L18\n"));
        assert_eq!(unified_diff(&a, &a, "f"), "");
    }
}

#[cfg(test)]
mod converge_settings {
    use super::*;

    #[test]
    fn nginx_drain_and_max_age() {
        let conf = "user www-data;\nworker_processes auto;\n\nevents {\n    worker_connections 768;\n}\n\nhttp {\n    ssl_ecdh_curve X25519MLKEM768:X25519;\n    server {\n        listen 443 ssl;\n    }\n}\n";
        let (new, notes) = converge_edit(Stack::Nginx, conf, Some(20), Some(600)).unwrap();
        let new = new.unwrap();
        // Main context, before events {}; keepalive_time in http {}.
        assert!(new.contains("worker_processes auto;\n\nworker_shutdown_timeout 20s;"), "{new}");
        assert!(new.contains("http {\n    keepalive_time 600s;"), "{new}");
        assert!(notes.iter().any(|n| n.contains("Measured")) && notes.iter().any(|n| n.contains("Not measured")));
        // Run again: already set, nothing changes; a different value is replaced in place.
        assert!(converge_edit(Stack::Nginx, &new, Some(20), Some(600)).unwrap().0.is_none());
        let again = converge_edit(Stack::Nginx, &new, Some(30), None).unwrap().0.unwrap();
        assert!(again.contains("worker_shutdown_timeout 30s;") && !again.contains("20s"));
        // A sites-enabled file: no main context; keepalive_time goes in each server {}.
        let site = "server {\n    listen 443 ssl;\n}\nserver {\n    listen 8443 ssl;\n}\n";
        let (n, notes) = converge_edit(Stack::Nginx, site, Some(20), Some(300)).unwrap();
        let n = n.unwrap();
        assert_eq!(n.matches("keepalive_time 300s;").count(), 2, "{n}");
        assert!(!n.contains("worker_shutdown_timeout") && notes.iter().any(|x| x.contains("main context")));
        // CRLF stays CRLF.
        let crlf = conf.replace('\n', "\r\n");
        let c = converge_edit(Stack::Nginx, &crlf, Some(20), None).unwrap().0.unwrap();
        assert!(c.contains("worker_shutdown_timeout 20s;  # pqdoctor converge: a reload ends old connections after 20s\r\n"));
        assert_eq!(c.matches('\n').count(), c.matches("\r\n").count());
    }

    #[test]
    fn the_drain_goes_in_a_reload_before_the_switch() {
        let conf = "events {
}
http {
    server {
        listen 443 ssl;
        ssl_certificate c.pem;
        ssl_ecdh_curve X25519;
    }
}
";
        let (p1, first) = plan_converge(Stack::Nginx, conf, Some(15), None).unwrap();
        if p1.withheld {
            return; // this machine's nginx can't do ML-KEM: nothing to stage
        }
        let s1 = p1.new_text.unwrap();
        assert!(first && s1.contains("worker_shutdown_timeout 15s;") && s1.contains("ssl_ecdh_curve X25519;"), "{s1}");
        assert!(p1.notes.iter().any(|n| n.starts_with("Stage 1 of 2")));
        let (p2, first) = plan_converge(Stack::Nginx, &s1, Some(15), None).unwrap();
        let s2 = p2.new_text.unwrap();
        assert!(!first && s2.contains("worker_shutdown_timeout 15s;") && s2.contains("ssl_ecdh_curve X25519MLKEM768:X25519;"), "{s2}");
        // Already switched: just the settings. The proxy reads drain_timeout at stop: one run.
        let (p3, first) = plan_converge(Stack::Nginx, &s2.replace("worker_shutdown_timeout 15s;", ""), Some(15), None).unwrap();
        assert!(!first && p3.new_text.unwrap().contains("worker_shutdown_timeout 15s;"));
        let proxy = "[[listener]]
name = \"web\"
[listener.tls]
groups = [\"X25519\"]
";
        let (pp, first) = plan_converge(Stack::Pqdoctor, proxy, Some(15), None).unwrap();
        let t = pp.new_text.unwrap();
        assert!(!first && t.contains("drain_timeout = 15") && t.contains("\"X25519MLKEM768\", \"X25519\""), "{t}");
    }

    #[test]
    fn haproxy_and_the_proxy() {
        let h = "global\n    log /dev/log local0\n\nfrontend web\n    bind :443 ssl crt /etc/haproxy/site.pem\n";
        let n = converge_edit(Stack::Haproxy, h, Some(20), Some(600)).unwrap();
        assert!(n.0.unwrap().starts_with("global\n    hard-stop-after 20s"));
        assert!(n.1.iter().any(|x| x.contains("--max-age")));
        let set = "global\n    hard-stop-after 1m\n";
        assert_eq!(converge_edit(Stack::Haproxy, set, Some(20), None).unwrap().0.unwrap(), "global\n    hard-stop-after 20s\n");

        let p = "# proxy\nwatch_interval = 5\n\n[admin]\nlisten = \"127.0.0.1:9900\"\n";
        let n = converge_edit(Stack::Pqdoctor, p, Some(15), None).unwrap().0.unwrap();
        assert!(n.contains("watch_interval = 5\n\ndrain_timeout = 15 ") && n.contains("\n\n[admin]"), "{n}");
        let set = "drain_timeout = 30   # seconds\n[admin]\n";
        assert_eq!(converge_edit(Stack::Pqdoctor, set, Some(15), None).unwrap().0.unwrap(), "drain_timeout = 15  # seconds\n[admin]\n");
        assert!(converge_edit(Stack::Pqdoctor, p, Some(4000), None).is_err());
        assert!(converge_edit(Stack::Apache, "x", Some(20), None).unwrap_err().contains("converge advise"));
        assert!(converge_edit(Stack::Nginx, "x", Some(0), None).is_err());
    }
}
