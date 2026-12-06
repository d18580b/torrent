#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| torrentd_fuzz::openvpn_directives(data));
