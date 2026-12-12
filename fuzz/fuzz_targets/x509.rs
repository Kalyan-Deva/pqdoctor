//! A certificate (DER) from a server's chain.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|d: &[u8]| {
    let _ = pqdoctor::auth::parse_cert(d);
});
