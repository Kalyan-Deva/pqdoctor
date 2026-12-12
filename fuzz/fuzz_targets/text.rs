//! Text a user gives pqdoctor: host names (IDN), target lists and history files.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|d: &[u8]| {
    let s = String::from_utf8_lossy(d);
    for line in s.lines() {
        let _ = pqdoctor::idn::to_ascii(line);
        let _ = pqdoctor::idn::decode(line.trim_start_matches("xn--"));
        if let Ok(n) = pqdoctor::host_input(line) {
            // What comes out is a valid name, and converting it again changes nothing.
            assert!(pqdoctor::valid_host(&n.ascii), "{line:?} -> {:?}", n.ascii);
            assert_eq!(pqdoctor::host_input(&n.ascii).unwrap().ascii, n.ascii, "{line:?}");
        }
    }
    let _ = pqdoctor::scan::parse_targets(&s, 443);
    let _ = pqdoctor::history::parse(&s);
});
