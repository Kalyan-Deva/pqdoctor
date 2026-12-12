//! STARTTLS replies read from a server: MySQL's greeting and RDP's Connection Confirm.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|d: &[u8]| {
    let _ = pqdoctor::starttls::mysql_greeting(d);
    let _ = pqdoctor::starttls::rdp_confirm(d);
});
