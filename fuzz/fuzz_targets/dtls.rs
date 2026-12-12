//! DTLS records from a server, reassembled into handshake messages (twice, as on a retransmit).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|d: &[u8]| {
    let mut f = pqdoctor::dtls::Flight::default();
    f.add(d);
    f.add(d);
    for (_, body) in f.messages() {
        let _ = pqdoctor::dtls::sh_extension(&body, 0x33);
    }
});
