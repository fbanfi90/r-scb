//! Predicts whether `decrypt(encrypt(x))` returns `x`.
//!
//! SCB is lossy by design: it identifies repeated plaintext blocks by a
//! hash truncated to `max_hash` bytes, so with small parameters decryption
//! can return the wrong block. This module replays the encryption-side
//! bookkeeping (without any AES) and reports whether one of the two failure
//! modes occurs:
//!
//! 1. **Hash collision**: two *different* plaintext blocks share the same
//!    truncated hash. The encryptor treats the second as a repeat of the
//!    first, so the decryptor returns the first block in its place.
//! 2. **False repeat**: a block seen for the first time decrypts to a
//!    value `p` where `p ^ key` looks like a repeat marker (its first
//!    `16 - max_count - max_hash` bytes are zero) and its last `max_hash`
//!    bytes match the hash of an earlier block. The decryptor then
//!    substitutes that earlier block. When `max_count + max_hash == 16` the
//!    zero-prefix check is empty, so this happens with probability roughly
//!    `blocks_seen / 256^max_hash` per new block.
//!
//! A repeat counter that wraps (more than `256^max_count` repeats of one
//! block) does **not** break decryption; it only makes ciphertext blocks
//! repeat, which is a security issue, not a correctness one.

use crate::scb::{block_hash, bytes_to_int, encrypt};
use std::collections::HashMap;

/// Returns `Some(true)` if decrypting the ciphertext of `input` is expected
/// to give back `input` exactly, `Some(false)` if one of the failure modes
/// described in the module docs occurs, and `None` if the parameters are
/// rejected by [`encrypt`].
///
/// The fuzz target `roundtrip` and the test `test_oracle_predicts_roundtrip`
/// check that this prediction matches the real roundtrip exactly.
///
/// # Example
///
/// ```
/// use r_scb::{decrypt, encrypt, roundtrip_is_lossless};
///
/// let key = [3u8; 16];
/// let input = [0x55u8; 48]; // three identical blocks: genuine repeats are fine
/// assert_eq!(roundtrip_is_lossless(&key, &input, 2, 2), Some(true));
/// let ctx = encrypt(&key, &input, 2, 2).unwrap();
/// assert_eq!(decrypt(&key, &ctx, 2, 2).unwrap(), input);
///
/// // Invalid parameters.
/// assert_eq!(roundtrip_is_lossless(&key, &input, 99, 2), None);
/// ```
pub fn roundtrip_is_lossless(
    key: &[u8; 16],
    input: &[u8],
    max_count: usize,
    max_hash: usize,
) -> Option<bool> {
    encrypt(key, input, max_count, max_hash).ok()?;

    // The exact sequence of 16-byte blocks that `encrypt` feeds to the
    // block cipher, including the ciphertext-stealing block at the end.
    let full = input.len() / 16;
    let rem = input.len() % 16;
    let mut blocks: Vec<[u8; 16]> = input[..full * 16]
        .chunks_exact(16)
        .map(|c| c.try_into().unwrap())
        .collect();
    if rem != 0 {
        // The stealing block is the input tail followed by the tail of the
        // previous ciphertext block. Encryption is deterministic and
        // block-by-block, so encrypting just the full-block prefix gives
        // that previous ciphertext block.
        let prefix_ctx = encrypt(key, &input[..full * 16], max_count, max_hash).ok()?;
        let prev = &prefix_ctx[(full - 1) * 16..];
        let mut last = [0u8; 16];
        last[..rem].copy_from_slice(&input[full * 16..]);
        last[rem..].copy_from_slice(&prev[rem..]);
        blocks.push(last);
    }

    let th = |b: &[u8; 16]| {
        let mut h = [0u8; 16];
        block_hash(b, &mut h);
        bytes_to_int(&h, max_hash)
    };

    // Pass 1, in encryption order: decide which blocks the encryptor emits
    // as "first occurrence" and which as "repeat". Two different blocks
    // sharing a truncated hash is failure mode 1.
    let mut enc_mem: HashMap<usize, [u8; 16]> = HashMap::new();
    let mut is_repeat = Vec::with_capacity(blocks.len());
    for block in &blocks {
        match enc_mem.get(&th(block)) {
            Some(prev) if prev != block => return Some(false),
            Some(_) => is_repeat.push(true),
            None => {
                enc_mem.insert(th(block), *block);
                is_repeat.push(false);
            }
        }
    }

    // Pass 2, in decryption order. With ciphertext stealing the decryptor
    // processes the stealing block *before* the last full block, so the
    // last two blocks swap places.
    let mut order: Vec<usize> = (0..blocks.len()).collect();
    if rem != 0 {
        let n = order.len();
        order.swap(n - 2, n - 1);
    }
    let zero_prefix = 16 - max_count - max_hash;
    let mut dec_mem: HashMap<usize, [u8; 16]> = HashMap::new();
    for &i in &order {
        let block = &blocks[i];
        if is_repeat[i] {
            // The decryptor looks the original up by its truncated hash, so
            // it must already have seen it.
            if dec_mem.get(&th(block)) != Some(block) {
                return Some(false);
            }
        } else {
            let mut x = [0u8; 16];
            for j in 0..16 {
                x[j] = block[j] ^ key[j];
            }
            let looks_like_repeat = x[..zero_prefix].iter().all(|&b| b == 0);
            if looks_like_repeat && dec_mem.contains_key(&bytes_to_int(&x, max_hash)) {
                return Some(false); // failure mode 2
            }
            dec_mem.insert(th(block), *block);
        }
    }
    Some(true)
}
