//! A QUIC datagram from a server, decrypted with the Initial keys of a fixed connection ID.
#![no_main]
use libfuzzer_sys::fuzz_target;

const DCID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

fuzz_target!(|d: &[u8]| {
    let (_, server) = pqdoctor::quic::initial_keys(&DCID);
    let _ = pqdoctor::quic::parse_datagram_for(&server, Some(&DCID), d);
    let _ = pqdoctor::quic::read_varint(d);
});
