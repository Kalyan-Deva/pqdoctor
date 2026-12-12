//! An SSH server's identification line, binary packet and KEXINIT.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|d: &[u8]| {
    let _ = pqdoctor::ssh::parse_ident(d);
    if let Ok(Some((p, _))) = pqdoctor::ssh::parse_packet(d) {
        let _ = pqdoctor::ssh::parse_kexinit(p);
    }
    let _ = pqdoctor::ssh::parse_kexinit(d);
});
