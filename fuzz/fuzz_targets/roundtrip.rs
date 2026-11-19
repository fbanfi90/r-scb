//! Encrypt then decrypt arbitrary input with arbitrary parameters.
//!
//! Input layout: `[max_count, max_hash, key (16 bytes), plaintext...]`.
//!
//! Checks:
//! - nothing panics, whatever the parameters;
//! - parameters are accepted exactly when both are <= `MAX_PARAM`;
//! - ciphertext has the same length as the plaintext;
//! - the roundtrip is exact whenever the oracle guarantees it.
//!   SCB is lossy by design for small `max_hash` (see `src/oracle.rs`), so
//!   asserting `decrypt(encrypt(x)) == x` unconditionally is wrong. The
//!   reverse ("oracle says lossy, so it must fail") isn't asserted either: a
//!   lossy-looking roundtrip can come out right by coincidence, and libFuzzer
//!   is good at building such coincidences.
#![no_main]
use libfuzzer_sys::fuzz_target;
use r_scb::scb::MAX_PARAM;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 + 16 {
        return;
    }
    // Values up to 16 so invalid parameters get exercised too.
    let max_count = (data[0] % 17) as usize;
    let max_hash = (data[1] % 17) as usize;
    let key: [u8; 16] = data[2..18].try_into().unwrap();
    let input = &data[18..];

    let enc = r_scb::encrypt(&key, input, max_count, max_hash);
    let params_ok = max_count <= MAX_PARAM && max_hash <= MAX_PARAM;
    if input.len() < 16 || !params_ok {
        assert!(enc.is_err());
        return;
    }
    let enc = enc.expect("valid parameters and input must encrypt");
    assert_eq!(enc.len(), input.len());

    let dec = r_scb::decrypt(&key, &enc, max_count, max_hash).expect("decrypt failed");
    assert_eq!(dec.len(), input.len());

    let guaranteed = r_scb::roundtrip_is_lossless(&key, input, max_count, max_hash).unwrap();
    if guaranteed {
        assert_eq!(
            dec, input,
            "oracle guaranteed a lossless roundtrip, max_count = {max_count}, max_hash = {max_hash}"
        );
    }
});
