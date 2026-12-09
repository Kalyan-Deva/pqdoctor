//! Which OS and which OpenSSL, when pqdoctor runs on the server itself (`fix`, `local`).
//!
//! Everything here is a pure function over the text of `/etc/os-release` and of the version
//! commands (`openssl version`, `nginx -V`, `apache2 -v`, `haproxy -vv`, `postconf`, `dovecot
//! --version`); only [`this_machine`] reads the file and runs the commands, on Linux, once.
//!
//! What each release ships (checked 2026-11; sources in `lab/fingerprint/SOURCES.md`):
//! Ubuntu 20.04 1.1.1f, 22.04 3.0.2, 24.04 3.0.13, 25.04 3.4.1, 25.10 3.5.3, 26.04 LTS 3.5.5;
//! Debian 11 1.1.1, 12 3.0, 13 3.5; RHEL / Alma / Rocky / Oracle 8 1.1.1, 9.0–9.4 3.0, 9.5–9.6
//! 3.2, 9.7+ 3.5, 10.0 before 3.5, 10.1+ 3.5; Alpine 3.21 3.3, 3.22+ 3.5. Amazon Linux 2023's
//! OpenSSL depends on the release version it's locked to, so it's read from `openssl version`.

use crate::fingerprint::{self, Library, LocalReading, Mlkem};
use crate::fix::Stack;
use serde::Serialize;

/// The fields of `/etc/os-release` pqdoctor uses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OsRelease {
    /// `ID`, lowercase: ubuntu, debian, rhel, rocky, almalinux, ol, centos, amzn, alpine, …
    pub id: String,
    /// `VERSION_ID`: "24.04", "12", "9.6", "2023", "3.21.3". Empty on rolling releases.
    pub version_id: String,
    /// `ID_LIKE`, split: ["debian"], ["rhel", "centos", "fedora"].
    pub id_like: Vec<String>,
    /// `PRETTY_NAME`, for display when the ID isn't one we know.
    pub pretty: String,
}

/// Distro families with a known OpenSSL table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Ubuntu,
    Debian,
    Rhel,
    Amazon,
    Alpine,
    Other,
}

pub const RHEL_IDS: [&str; 5] = ["rhel", "rocky", "almalinux", "ol", "centos"];

/// `KEY=value` lines (values may be quoted); None when there's no ID.
pub fn parse_os_release(text: &str) -> Option<OsRelease> {
    let mut os = OsRelease::default();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
        match k.trim() {
            "ID" => os.id = v.to_ascii_lowercase(),
            "VERSION_ID" => os.version_id = v,
            "ID_LIKE" => os.id_like = v.split_whitespace().map(str::to_ascii_lowercase).collect(),
            "PRETTY_NAME" => os.pretty = v,
            _ => {}
        }
    }
    (!os.id.is_empty()).then_some(os)
}

impl OsRelease {
    /// The family by `ID`, else by `ID_LIKE` (a derivative: the release table doesn't apply).
    pub fn family(&self) -> Family {
        let of = |id: &str| match id {
            "ubuntu" => Some(Family::Ubuntu),
            "debian" => Some(Family::Debian),
            "amzn" => Some(Family::Amazon),
            "alpine" => Some(Family::Alpine),
            "fedora" => None,
            x if RHEL_IDS.contains(&x) => Some(Family::Rhel),
            _ => None,
        };
        of(&self.id).or_else(|| self.id_like.iter().find_map(|i| of(i))).unwrap_or(Family::Other)
    }

    /// "Ubuntu 24.04", "RHEL 9.6", "Debian 12".
    pub fn name(&self) -> String {
        let n = match self.id.as_str() {
            "ubuntu" => "Ubuntu",
            "debian" => "Debian",
            "rhel" => "RHEL",
            "rocky" => "Rocky Linux",
            "almalinux" => "AlmaLinux",
            "ol" => "Oracle Linux",
            "centos" => "CentOS",
            "amzn" => "Amazon Linux",
            "alpine" => "Alpine",
            _ => return if self.pretty.is_empty() { format!("{} {}", self.id, self.version_id).trim().to_string() } else { self.pretty.clone() },
        };
        format!("{n} {}", self.version_id).trim().to_string()
    }

    /// (major, minor) of VERSION_ID: "9.6" → (9, 6), "24.04" → (24, 4), "12" → (12, 0).
    pub fn version(&self) -> Option<(u32, u32)> {
        let mut it = self.version_id.split('.');
        let a = it.next()?.parse().ok()?;
        let b = it.next().map(|b| b.parse().ok()).unwrap_or(Some(0))?;
        Some((a, b))
    }

    /// True when VERSION_ID has a minor part ("9.6", not "9" — CentOS Stream).
    fn has_minor(&self) -> bool {
        self.version_id.contains('.')
    }
}

/// The OpenSSL a release ships, when its own ID and version pin it. Ranges use an en dash.
pub fn shipped_openssl(os: &OsRelease) -> Option<&'static str> {
    let v = os.version()?;
    match os.id.as_str() {
        "ubuntu" => match os.version_id.as_str() {
            "20.04" => Some("1.1.1f"),
            "22.04" => Some("3.0.2"),
            "24.04" => Some("3.0.13"),
            "25.04" => Some("3.4.1"),
            "25.10" => Some("3.5.3"),
            "26.04" => Some("3.5.5"),
            _ => None,
        },
        "debian" => match v.0 {
            11 => Some("1.1.1"),
            12 => Some("3.0"),
            13 => Some("3.5"),
            _ => None,
        },
        id if RHEL_IDS.contains(&id) && os.has_minor() => match v {
            (8, _) => Some("1.1.1"),
            (9, 0..=4) => Some("3.0"),
            (9, 5..=6) => Some("3.2"),
            (9, _) => Some("3.5"),
            (10, 0) => Some("3.0–3.4"),
            (10, _) => Some("3.5"),
            _ => None,
        },
        "amzn" if v.0 == 2 => Some("1.0.2"),
        "alpine" => match v {
            (3, 21) => Some("3.3"),
            (3, m) if m >= 22 => Some("3.5"),
            _ => None,
        },
        _ => None,
    }
}

/// (major, minor, patch).
pub type Version = (u32, u32, u32);

/// `(lowest, newest)` of "3.0.13", "1.1.1f–3.0.2", "3.0–3.4".
pub fn bounds(version: &str) -> Option<(Version, Version)> {
    let lo = fingerprint::parse_version(version.split('–').next()?)?;
    let hi = fingerprint::parse_version(version.rsplit('–').next()?)?;
    Some((lo, hi))
}

/// OpenSSL 3.0–3.4: providers load, but there's no ML-KEM of its own — the oqs-provider stopgap
/// applies. Not 1.1.1 (no providers), not 3.5+ (has it), not other libraries.
pub fn openssl_3_0_to_3_4(lib: &Library) -> bool {
    lib.family == "openssl" && lib.version.as_deref().and_then(bounds).is_some_and(|(lo, hi)| lo >= (3, 0, 0) && hi < (3, 5, 0))
}

/// What pqdoctor found on this machine.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct System {
    pub os: Option<OsRelease>,
    /// `openssl version` (the system library mod_ssl, Postfix and Dovecot load).
    pub openssl: Option<LocalReading>,
    /// Server programs found, each with the library it uses as far as its output tells.
    pub servers: Vec<LocalReading>,
}

/// The raw texts [`System::from_outputs`] reads; None: the file or program isn't there.
#[derive(Debug, Clone, Default)]
pub struct Outputs {
    pub os_release: Option<String>,
    pub openssl_version: Option<String>,
    pub nginx_v: Option<String>,
    /// `apache2 -v` or `httpd -v`.
    pub apache_v: Option<String>,
    pub haproxy_vv: Option<String>,
    /// `postconf -h mail_version`.
    pub postconf: Option<String>,
    /// `dovecot --version`.
    pub dovecot: Option<String>,
}

/// A program that links the system OpenSSL: its version line paired with `openssl version`.
fn on_system_openssl(program: &str, out: &str, openssl: Option<&LocalReading>) -> Option<LocalReading> {
    let version = out.split_whitespace().next().filter(|v| fingerprint::parse_version(v).is_some())?.to_string();
    Some(LocalReading {
        program: program.into(),
        library: openssl.and_then(|o| o.library.clone()),
        evidence: match openssl {
            Some(o) => format!("{program} {version} · {}", o.evidence),
            None => format!("{program} {version}"),
        },
        version: Some(version),
    })
}

impl System {
    pub fn from_outputs(o: &Outputs) -> System {
        let os = o.os_release.as_deref().and_then(parse_os_release);
        let openssl = o.openssl_version.as_deref().and_then(fingerprint::parse_openssl_version);
        let mut servers = Vec::new();
        if let Some(r) = o.nginx_v.as_deref().and_then(fingerprint::parse_nginx_v) {
            servers.push(r);
        }
        if let Some(r) = o.apache_v.as_deref().and_then(|a| fingerprint::parse_apache_v(a, openssl.as_ref())) {
            servers.push(r);
        }
        if let Some(r) = o.haproxy_vv.as_deref().and_then(fingerprint::parse_haproxy_vv) {
            servers.push(r);
        }
        if let Some(r) = o.postconf.as_deref().and_then(|p| on_system_openssl("postfix", p, openssl.as_ref())) {
            servers.push(r);
        }
        if let Some(r) = o.dovecot.as_deref().and_then(|d| on_system_openssl("dovecot", d, openssl.as_ref())) {
            servers.push(r);
        }
        System { os, openssl, servers }
    }

    /// The reading for the server a stack's config belongs to, if that server is installed here.
    pub fn server(&self, stack: Stack) -> Option<&LocalReading> {
        let program = match stack {
            Stack::Nginx => "nginx",
            Stack::Apache => "apache",
            Stack::Haproxy => "haproxy",
            Stack::Postfix => "postfix",
            Stack::Dovecot => "dovecot",
            _ => return None,
        };
        self.servers.iter().find(|r| r.program == program)
    }
}

/// Can a config-only fix work for this stack on this machine?
#[derive(Debug, Clone, PartialEq)]
pub enum Gate {
    /// Not run on the server (the server program isn't here), or its library isn't known:
    /// behave as without local facts.
    NotHere,
    /// The server's library has ML-KEM.
    Capable(LocalReading),
    /// The server uses OpenSSL older than 3.5: no config line makes it post-quantum.
    TooOld(LocalReading),
}

pub fn gate(sys: &System, stack: Stack) -> Gate {
    let Some(r) = sys.server(stack) else { return Gate::NotHere };
    match r.library.as_ref() {
        Some(l) if l.mlkem == Mlkem::Capable => Gate::Capable(r.clone()),
        Some(l) if l.mlkem == Mlkem::NotCapable && l.family == "openssl" => Gate::TooOld(r.clone()),
        _ => Gate::NotHere,
    }
}

/// The OS as a local reading (for `pqdoctor local`): the release, and the OpenSSL it ships when
/// the release pins it.
pub fn os_reading(os: &OsRelease) -> LocalReading {
    let shipped = shipped_openssl(os);
    let mut evidence = format!("/etc/os-release: {}", os.name());
    if let Some(v) = shipped {
        evidence += &format!(" ships OpenSSL {v}");
    }
    let path = crate::remedy::distro_path(os);
    if let Some(first) = path.first() {
        evidence += &format!(" — {first}");
    }
    LocalReading {
        program: "os".into(),
        version: Some(os.name()),
        library: shipped.map(|v| {
            let newest = v.rsplit('–').next().unwrap_or(v);
            let mut l = Library::new("openssl", Some(newest));
            l.version = Some(v.to_string());
            l
        }),
        evidence,
    }
}

/// Reads /etc/os-release and runs the version commands, once (Linux only; elsewhere and in unit
/// tests: None, so nothing is gated).
#[cfg(all(target_os = "linux", not(test)))]
pub fn this_machine() -> Option<&'static System> {
    static SYSTEM: std::sync::OnceLock<System> = std::sync::OnceLock::new();
    Some(SYSTEM.get_or_init(|| {
        let run = |p: &str, a: &[&str]| fingerprint::run(p, a);
        System::from_outputs(&Outputs {
            os_release: std::fs::read_to_string("/etc/os-release").or_else(|_| std::fs::read_to_string("/usr/lib/os-release")).ok(),
            openssl_version: run("openssl", &["version"]),
            nginx_v: run("nginx", &["-V"]),
            apache_v: run("apache2", &["-v"]).or_else(|| run("httpd", &["-v"])),
            haproxy_vv: run("haproxy", &["-vv"]),
            postconf: run("postconf", &["-h", "mail_version"]),
            dovecot: run("dovecot", &["--version"]),
        })
    }))
}

#[cfg(not(all(target_os = "linux", not(test))))]
pub fn this_machine() -> Option<&'static System> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(text: &str) -> OsRelease {
        parse_os_release(text).unwrap()
    }

    const UBUNTU_2204: &str = "PRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.5 LTS (Jammy Jellyfish)\"\nID=ubuntu\nID_LIKE=debian\n";
    const UBUNTU_2404: &str = "PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n";
    const UBUNTU_2604: &str = "PRETTY_NAME=\"Ubuntu 26.04 LTS\"\nVERSION_ID=\"26.04\"\nID=ubuntu\nID_LIKE=debian\n";
    const DEBIAN_12: &str = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nVERSION_ID=\"12\"\nID=debian\n";
    const DEBIAN_13: &str = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nVERSION_ID=\"13\"\nID=debian\n";
    const RHEL_96: &str = "NAME=\"Red Hat Enterprise Linux\"\nVERSION_ID=\"9.6\"\nID=\"rhel\"\nID_LIKE=\"fedora\"\n";
    const ROCKY_97: &str = "NAME=\"Rocky Linux\"\nVERSION_ID=\"9.7\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n";
    const ALPINE: &str = "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.21.3\nPRETTY_NAME=\"Alpine Linux v3.21\"\n";

    #[test]
    fn os_release_parses() {
        let u = os(UBUNTU_2204);
        assert_eq!((u.id.as_str(), u.version_id.as_str(), u.id_like.clone(), u.family()), ("ubuntu", "22.04", vec!["debian".to_string()], Family::Ubuntu));
        assert_eq!(u.name(), "Ubuntu 22.04");
        assert_eq!(shipped_openssl(&u), Some("3.0.2"));
        assert_eq!(shipped_openssl(&os(UBUNTU_2404)), Some("3.0.13"));
        assert_eq!(shipped_openssl(&os(UBUNTU_2604)), Some("3.5.5"));
        assert_eq!(shipped_openssl(&os(DEBIAN_12)), Some("3.0"));
        assert_eq!(shipped_openssl(&os(DEBIAN_13)), Some("3.5"));
        let r = os(RHEL_96);
        assert_eq!((r.family(), r.name().as_str(), shipped_openssl(&r)), (Family::Rhel, "RHEL 9.6", Some("3.2")));
        let r = os(ROCKY_97);
        assert_eq!((r.family(), shipped_openssl(&r)), (Family::Rhel, Some("3.5")));
        let a = os(ALPINE);
        assert_eq!((a.family(), a.version(), shipped_openssl(&a)), (Family::Alpine, Some((3, 21)), Some("3.3")));
        // A derivative: the family is known, its own version numbers aren't Ubuntu's.
        let mint = os("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\nPRETTY_NAME=\"Linux Mint 22\"\n");
        assert_eq!((mint.family(), shipped_openssl(&mint), mint.name().as_str()), (Family::Ubuntu, None, "Linux Mint 22"));
        // Unknown, and nothing at all.
        let x = os("ID=nixos\nVERSION_ID=\"25.05\"\n");
        assert_eq!((x.family(), shipped_openssl(&x)), (Family::Other, None));
        assert!(parse_os_release("").is_none() && parse_os_release("# nothing\n").is_none());
        // CentOS Stream has no minor: not pinned.
        assert_eq!(shipped_openssl(&os("ID=\"centos\"\nVERSION_ID=\"9\"\n")), None);
    }

    #[test]
    fn three_zero_to_three_four() {
        let l = |v: &str| Library::new("openssl", Some(v));
        assert!(openssl_3_0_to_3_4(&l("3.0.13")) && openssl_3_0_to_3_4(&l("3.4.1")) && openssl_3_0_to_3_4(&l("3.0–3.4")));
        assert!(!openssl_3_0_to_3_4(&l("1.1.1f")) && !openssl_3_0_to_3_4(&l("3.5.0")) && !openssl_3_0_to_3_4(&l("1.1.1f–3.0.2")));
        assert!(!openssl_3_0_to_3_4(&Library::new("libressl", Some("3.8.2"))));
    }

    #[test]
    fn system_and_gate() {
        let sys = System::from_outputs(&Outputs {
            os_release: Some(UBUNTU_2204.into()),
            openssl_version: Some("OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n".into()),
            nginx_v: Some("nginx version: nginx/1.18.0 (Ubuntu)\nbuilt with OpenSSL 3.0.2 15 Mar 2022\n".into()),
            postconf: Some("3.6.4\n".into()),
            ..Default::default()
        });
        assert_eq!(sys.os.as_ref().unwrap().version_id, "22.04");
        assert!(matches!(gate(&sys, Stack::Nginx), Gate::TooOld(r) if r.library.as_ref().unwrap().version.as_deref() == Some("3.0.2")));
        assert!(matches!(gate(&sys, Stack::Postfix), Gate::TooOld(r) if r.evidence.contains("postfix 3.6.4")));
        // Apache isn't installed here: not this server, nothing gated.
        assert_eq!(gate(&sys, Stack::Apache), Gate::NotHere);
        assert_eq!(gate(&sys, Stack::Sshd), Gate::NotHere);
        // nginx built against 3.5 on a 3.0 system: the server's own library decides.
        let sys = System::from_outputs(&Outputs { openssl_version: Some("OpenSSL 3.0.13 30 Jan 2024\n".into()), nginx_v: Some("nginx version: nginx/1.28.0\nbuilt with OpenSSL 3.5.3 16 Sep 2025\n".into()), ..Default::default() });
        assert!(matches!(gate(&sys, Stack::Nginx), Gate::Capable(_)));
        assert_eq!(System::from_outputs(&Outputs::default()), System::default());
    }

    #[test]
    fn os_reading_names_the_release() {
        let r = os_reading(&os(UBUNTU_2404));
        assert_eq!((r.program.as_str(), r.version.as_deref()), ("os", Some("Ubuntu 24.04")));
        assert_eq!(r.library.unwrap().mlkem, Mlkem::NotCapable);
        assert!(r.evidence.contains("ships OpenSSL 3.0.13") && r.evidence.contains("26.04"), "{}", r.evidence);
    }
}
