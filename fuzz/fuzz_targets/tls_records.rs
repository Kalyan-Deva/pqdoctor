//! TLS records from a server: the reply to a ClientHello, and the ServerHello inside it.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|d: &[u8]| {
    let _ = pqdoctor::parse_reply(d);
    let _ = pqdoctor::parse_reply_as(d, true);
    let _ = pqdoctor::parse_server_hello(d);
});
