//! A name in a DNS reply, compression pointers included, read from a few offsets.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|d: &[u8]| {
    for pos in [12usize, 0, d.len() / 2] {
        let _ = pqdoctor::dns::read_name(d, pos);
    }
});
