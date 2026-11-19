//! Decrypt arbitrary bytes, as if from a corrupted or hostile ciphertext.
//!
//! Input layout: `[max_count, max_hash, key (16 bytes), ciphertext...]`.
//!
//! Checks that decryption never panics and always returns output of the same
//! length as its input.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 + 16 {
        return;
    }
    let max_count = (data[0] % 17) as usize;
    let max_hash = (data[1] % 17) as usize;
    let key: [u8; 16] = data[2..18].try_into().unwrap();
    let ctx = &data[18..];

    if let Ok(dec) = r_scb::decrypt(&key, ctx, max_count, max_hash) {
        assert_eq!(dec.len(), ctx.len());
    }
});
