//! The SCB (Secure CodeBook) block cipher mode on top of AES-128.
//!
//! # How it works
//!
//! The input is processed one 16-byte block at a time, in order. Each block
//! is hashed with [`block_hash`], and the last `max_hash` bytes of that hash
//! (the *truncated hash*) identify it.
//!
//! - **First occurrence** (truncated hash not seen yet): the block is
//!   encrypted with plain AES-128, `ctx = AES(key, ptx)`.
//! - **Repeat** (truncated hash already seen): instead of the block itself, a
//!   *repeat marker* is encrypted, so equal plaintext blocks don't produce
//!   equal ciphertext blocks:
//!
//!   ```text
//!   marker = key XOR [ 0 .. 0 | counter | truncated hash ]
//!                      ^^^^^^   ^^^^^^^   ^^^^^^^^^^^^^^
//!            16 - max_count -   max_count    max_hash bytes
//!            max_hash bytes     bytes (big-endian)
//!   ctx    = AES(key, marker)
//!   ```
//!
//!   The counter is how many times this block has been seen before, minus
//!   one. It wraps after `256^max_count` repeats, and from then on
//!   ciphertext blocks repeat.
//!
//! When decrypting, a block whose AES decryption XOR `key` starts with the
//! zero prefix is read as a repeat marker: its truncated hash is looked up
//! among the blocks decrypted so far. Anything else is a first occurrence.
//!
//! If the input length isn't a multiple of 16, the last partial block is
//! handled with *ciphertext stealing*, so the ciphertext is exactly as long
//! as the plaintext.
//!
//! The scheme is lossy for small `max_hash`: see [`crate::oracle`] for when
//! decryption fails to return the original.
//!
//! # Example
//!
//! ```
//! use r_scb::scb::{decrypt, encrypt};
//!
//! let key = [0x2a; 16];
//! let plaintext = [b'A'; 64]; // four identical blocks
//! let ciphertext = encrypt(&key, &plaintext, 4, 4).unwrap();
//!
//! // Identical plaintext blocks give different ciphertext blocks.
//! assert_ne!(ciphertext[..16], ciphertext[16..32]);
//! assert_eq!(decrypt(&key, &ciphertext, 4, 4).unwrap(), plaintext);
//! ```

use sha2::{Sha256, Digest};
use aes::Aes128;
use aes::cipher::{BlockEncrypt, BlockDecrypt, KeyInit, generic_array::GenericArray};
use std::collections::HashMap;

/// Encrypts a single 16-byte block with AES-128: `ctx = AES(key, ptx)`.
///
/// # Panics
///
/// Panics if `key` is not exactly 16 bytes long.
pub fn block_encode(key: &[u8], ptx: &[u8; 16], ctx: &mut [u8; 16]) {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = GenericArray::clone_from_slice(ptx);
    cipher.encrypt_block(&mut block);
    ctx.copy_from_slice(&block);
}

/// Decrypts a single 16-byte block with AES-128, the inverse of
/// [`block_encode`].
///
/// # Panics
///
/// Panics if `key` is not exactly 16 bytes long.
pub fn block_decode(key: &[u8], ctx: &[u8; 16], ptx: &mut [u8; 16]) {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = GenericArray::clone_from_slice(ctx);
    cipher.decrypt_block(&mut block);
    ptx.copy_from_slice(&block);
}

/// Hashes a block: writes the first 16 bytes of `SHA-256(in_block)` to `out`.
///
/// SCB only uses the last `max_hash` of these bytes; see [`bytes_to_int`].
pub fn block_hash(in_block: &[u8; 16], out: &mut [u8; 16]) {
    let mut hasher = Sha256::new();
    hasher.update(in_block);
    let hash = hasher.finalize();
    out.copy_from_slice(&hash[..16]);
}

/// Reads the last `max` bytes of a 16-byte buffer as a big-endian integer.
///
/// This turns a hash into a *truncated hash*, used as a map key. With
/// `max == 0` the result is always `0`.
///
/// # Panics
///
/// Panics if `input` is shorter than 16 bytes (when `max > 0`) or if
/// `max > 16`. In debug builds it also panics with a shift overflow if `max`
/// exceeds [`MAX_PARAM`]; [`encrypt`] and [`decrypt`] reject such values.
///
/// # Example
///
/// ```
/// use r_scb::scb::bytes_to_int;
///
/// let mut buf = [0u8; 16];
/// buf[14] = 0x12;
/// buf[15] = 0x34;
/// assert_eq!(bytes_to_int(&buf, 2), 0x1234);
/// assert_eq!(bytes_to_int(&buf, 1), 0x34);
/// ```
pub fn bytes_to_int(input: &[u8], max: usize) -> usize {
    let mut out = 0usize;
    for i in 0..max {
        out += (input[15 - i] as usize) << (8 * i);
    }
    out
}

/// XORs two 16-byte blocks: `out = in0 ^ in1`.
pub fn block_xor(in0: &[u8; 16], in1: &[u8; 16], out: &mut [u8; 16]) {
    for i in 0..16 {
        out[i] = in0[i] ^ in1[i];
    }
}

/// Encrypts one block in SCB mode.
///
/// `mem` maps each truncated hash seen so far to the number of times that
/// block has been repeated since. It must start empty and be passed to every
/// block of the same message, in order. See the [module docs](self) for the
/// format of the repeat marker.
///
/// # Panics
///
/// May panic if `max_count` or `max_hash` exceeds [`MAX_PARAM`]. Use
/// [`encrypt`], which validates its parameters.
pub fn scb_block_encrypt(
    key: &[u8; 16],
    ptx: &[u8; 16],
    ctx: &mut [u8; 16],
    max_count: usize,
    max_hash: usize,
    mem: &mut HashMap<usize, usize>,
) {
    let mut hash_buf = [0u8; 16];
    block_hash(ptx, &mut hash_buf);
    let hash = bytes_to_int(&hash_buf, max_hash);
    let count = mem.get(&hash).copied();
    if count.is_none() {
        // First occurrence: plain AES.
        block_encode(key, ptx, ctx);
        mem.insert(hash, 0);
    } else {
        // Repeat: build [0 .. 0 | counter | truncated hash] in place, keeping
        // the hash bytes at the end and overwriting the rest.
        let mut hash_buf_mod = hash_buf;
        let c = count.unwrap();
        for j in 0..max_count {
            hash_buf_mod[15 - max_hash - j] = ((c >> (j * 8)) & 0xFF) as u8;
        }
        for j in 0..(16 - max_count - max_hash) {
            hash_buf_mod[j] = 0;
        }
        // Mask with the key so the marker depends on it, then encrypt.
        let mut xor_buf = [0u8; 16];
        block_xor(key, &hash_buf_mod, &mut xor_buf);
        block_encode(key, &xor_buf, ctx);
        mem.insert(hash, c + 1);
    }
}

/// Decrypts one block in SCB mode, the inverse of [`scb_block_encrypt`].
///
/// `mem` maps the truncated hash of each first-occurrence block decrypted so
/// far to the block itself. It must start empty and be passed to every block
/// of the same message, in order.
///
/// A block is read as a repeat marker when `AES⁻¹(key, ctx) XOR key` starts
/// with `16 - max_count - max_hash` zero bytes *and* its truncated hash is in
/// `mem`. Otherwise it is a first occurrence.
///
/// # Panics
///
/// May panic if `max_count` or `max_hash` exceeds [`MAX_PARAM`]. Use
/// [`decrypt`], which validates its parameters.
pub fn scb_block_decrypt(
    key: &[u8; 16],
    ctx: &[u8; 16],
    ptx: &mut [u8; 16],
    max_count: usize,
    max_hash: usize,
    mem: &mut HashMap<usize, [u8; 16]>,
) {
    let mut xor_buf = [0u8; 16];
    block_decode(key, ctx, ptx);
    block_xor(key, ptx, &mut xor_buf);
    // Does it have the zero prefix of a repeat marker?
    let mut rep = true;
    for j in 0..(16 - (max_count + max_hash)) {
        if xor_buf[j] != 0 {
            rep = false;
            break;
        }
    }
    // A repeat: return the original block it refers to.
    let hash = bytes_to_int(&xor_buf, max_hash);
    if rep {
        if let Some(block) = mem.get(&hash) {
            *ptx = *block;
            return;
        }
    }
    // A first occurrence: `ptx` is already the plaintext; remember it.
    let mut hash_buf = [0u8; 16];
    block_hash(ptx, &mut hash_buf);
    let hash2 = bytes_to_int(&hash_buf, max_hash);
    mem.insert(hash2, *ptx);
}

/// Largest allowed value for `max_count` and for `max_hash`.
///
/// Truncated hashes and repeat counters are handled as `usize`, so each can
/// use at most `size_of::<usize>()` bytes (8 on 64-bit targets). Larger
/// values used to overflow a shift and panic. This also keeps
/// `max_count + max_hash <= 16`.
///
/// # Example
///
/// ```
/// use r_scb::scb::{encrypt, MAX_PARAM};
///
/// let key = [0u8; 16];
/// let data = [0u8; 32];
/// assert!(encrypt(&key, &data, MAX_PARAM, MAX_PARAM).is_ok());
/// assert!(encrypt(&key, &data, MAX_PARAM + 1, 0).is_err());
/// ```
pub const MAX_PARAM: usize = std::mem::size_of::<usize>();

/// Rejects `max_count` or `max_hash` values above [`MAX_PARAM`].
fn check_params(max_count: usize, max_hash: usize) -> Result<(), &'static str> {
    if max_count > MAX_PARAM || max_hash > MAX_PARAM {
        return Err("max_count and max_hash must each be <= 8 (<= 4 on 32-bit targets)");
    }
    Ok(())
}

/// Encrypts a message in SCB mode.
///
/// - `key`: the 16-byte AES-128 key.
/// - `input`: the plaintext, at least 16 bytes. Its length doesn't need to
///   be a multiple of 16.
/// - `max_count`: size of the repeat counter in bytes, `0..=`[`MAX_PARAM`].
///   Ciphertext blocks only start repeating once one plaintext block has
///   repeated more than `256^max_count` times.
/// - `max_hash`: size of the truncated hash in bytes, `0..=`[`MAX_PARAM`].
///   Larger values make decryption errors less likely; see
///   [`crate::oracle`].
///
/// Returns a ciphertext exactly as long as `input`.
///
/// # Errors
///
/// Returns an error if `key` isn't 16 bytes, `input` is shorter than 16
/// bytes, or `max_count` or `max_hash` exceeds [`MAX_PARAM`].
///
/// # Example
///
/// ```
/// use r_scb::scb::encrypt;
///
/// let key = [7u8; 16];
/// let ciphertext = encrypt(&key, b"seventeen bytes!!", 2, 4).unwrap();
/// assert_eq!(ciphertext.len(), 17);
/// assert!(encrypt(&key, b"too short", 2, 4).is_err());
/// ```
pub fn encrypt(
    key: &[u8],
    input: &[u8],
    max_count: usize,
    max_hash: usize,
) -> Result<Vec<u8>, &'static str> {
    if key.len() != 16 {
        return Err("Key must be 16 bytes");
    }
    if input.len() < 16 {
        return Err("Input must be at least 16 bytes");
    }
    check_params(max_count, max_hash)?;
    let mut mem: HashMap<usize, usize> = HashMap::new();
    let l = (input.len() + 15) / 16; // number of blocks, the last may be partial
    let mut output = vec![0u8; input.len()];
    // All blocks but the last.
    for i in 0..l - 1 {
        let mut ptx = [0u8; 16];
        ptx.copy_from_slice(&input[i * 16..i * 16 + 16]);
        let mut ctx = [0u8; 16];
        scb_block_encrypt(
            key.try_into().unwrap(),
            &ptx,
            &mut ctx,
            max_count,
            max_hash,
            &mut mem,
        );
        output[i * 16..i * 16 + 16].copy_from_slice(&ctx);
    }
    let m = input.len() % 16;
    if m == 0 {
        // The last block is full: encrypt it normally.
        let mut ptx = [0u8; 16];
        ptx.copy_from_slice(&input[(l - 1) * 16..(l - 1) * 16 + 16]);
        let mut ctx = [0u8; 16];
        scb_block_encrypt(
            key.try_into().unwrap(),
            &ptx,
            &mut ctx,
            max_count,
            max_hash,
            &mut mem,
        );
        output[(l - 1) * 16..(l - 1) * 16 + 16].copy_from_slice(&ctx);
    } else {
        // Ciphertext stealing: the last `m` bytes of plaintext are padded
        // with the tail of the previous ciphertext block, and that combined
        // block is encrypted in the previous block's place. The output's
        // partial last block gets the head of the previous ciphertext block.
        let mut block = [0u8; 16];
        let (out_prev, out_last) = output.split_at_mut((l - 1) * 16);
        let prev_ctx = &out_prev[(l - 2) * 16..];
        out_last.copy_from_slice(&prev_ctx[..m]);
        block[..m].copy_from_slice(&input[(l - 1) * 16..]);
        block[m..].copy_from_slice(&prev_ctx[m..]);
        let mut ctx = [0u8; 16];
        scb_block_encrypt(
            key.try_into().unwrap(),
            &block,
            &mut ctx,
            max_count,
            max_hash,
            &mut mem,
        );
        out_prev[(l - 2) * 16..].copy_from_slice(&ctx);
    }
    Ok(output)
}

/// Decrypts a message encrypted with [`encrypt`].
///
/// `max_count` and `max_hash` must be the values used for encryption.
/// Decryption always succeeds for valid parameters, but it can return a
/// different plaintext when hashes collide.
/// [`roundtrip_is_lossless`](crate::oracle::roundtrip_is_lossless) predicts
/// exactly when this happens.
///
/// Returns a plaintext exactly as long as `input`.
///
/// # Errors
///
/// Returns an error if `key` isn't 16 bytes, `input` is shorter than 16
/// bytes, or `max_count` or `max_hash` exceeds [`MAX_PARAM`].
///
/// # Example
///
/// ```
/// use r_scb::scb::{decrypt, encrypt};
///
/// let key = [7u8; 16];
/// let ciphertext = encrypt(&key, b"seventeen bytes!!", 2, 4).unwrap();
/// assert_eq!(decrypt(&key, &ciphertext, 2, 4).unwrap(), b"seventeen bytes!!");
/// ```
pub fn decrypt(
    key: &[u8],
    input: &[u8],
    max_count: usize,
    max_hash: usize,
) -> Result<Vec<u8>, &'static str> {
    if key.len() != 16 {
        return Err("Key must be 16 bytes");
    }
    if input.len() < 16 {
        return Err("Input must be at least 16 bytes");
    }
    check_params(max_count, max_hash)?;
    let mut mem: HashMap<usize, [u8; 16]> = HashMap::new();
    let l = (input.len() + 15) / 16; // number of blocks, the last may be partial
    let mut output = vec![0u8; input.len()];
    // All blocks but the last.
    for i in 0..l - 1 {
        let mut ctx = [0u8; 16];
        ctx.copy_from_slice(&input[i * 16..i * 16 + 16]);
        let mut ptx = [0u8; 16];
        scb_block_decrypt(
            key.try_into().unwrap(),
            &ctx,
            &mut ptx,
            max_count,
            max_hash,
            &mut mem,
        );
        output[i * 16..i * 16 + 16].copy_from_slice(&ptx);
    }
    let m = input.len() % 16;
    if m == 0 {
        // The last block is full: decrypt it normally.
        let mut ctx = [0u8; 16];
        ctx.copy_from_slice(&input[(l - 1) * 16..(l - 1) * 16 + 16]);
        let mut ptx = [0u8; 16];
        scb_block_decrypt(
            key.try_into().unwrap(),
            &ctx,
            &mut ptx,
            max_count,
            max_hash,
            &mut mem,
        );
        output[(l - 1) * 16..(l - 1) * 16 + 16].copy_from_slice(&ptx);
    } else {
        // Undo ciphertext stealing. The block just decrypted is the combined
        // block: its head is the plaintext tail, and its rest is the tail of
        // the original previous ciphertext block. Putting the partial input
        // block in front of that tail gives the ciphertext block back, which
        // decrypts to the previous plaintext block. The decryptor therefore
        // sees these last two blocks in the opposite order from the encryptor.
        let mut block = [0u8; 16];
        let (out_prev, out_last) = output.split_at_mut((l - 1) * 16);
        let prev_ptx = &out_prev[(l - 2) * 16..];
        out_last.copy_from_slice(&prev_ptx[..m]);
        block[..m].copy_from_slice(&input[(l - 1) * 16..]);
        block[m..].copy_from_slice(&prev_ptx[m..]);
        let mut ptx = [0u8; 16];
        scb_block_decrypt(
            key.try_into().unwrap(),
            &block,
            &mut ptx,
            max_count,
            max_hash,
            &mut mem,
        );
        out_prev[(l - 2) * 16..].copy_from_slice(&ptx);
    }
    Ok(output)
}

/// Counts the 16-byte blocks (the last may be partial) in which the first
/// `len` bytes of `ptx` and `dec` differ.
///
/// The CLI uses it to report how many blocks failed to decrypt correctly.
///
/// # Panics
///
/// Panics if `ptx` or `dec` is shorter than `len`.
///
/// # Example
///
/// ```
/// use r_scb::scb::block_diff;
///
/// let a = [0u8; 40];
/// let mut b = a;
/// b[0] = 1;  // block 0
/// b[39] = 1; // block 2 (partial)
/// assert_eq!(block_diff(&a, &b, 40), 2);
/// ```
pub fn block_diff(ptx: &[u8], dec: &[u8], len: usize) -> usize {
    let mut errors = 0;
    let l = (len + 15) / 16;
    for i in 0..l {
        let start = i * 16;
        let end = std::cmp::min(start + 16, len);
        if ptx[start..end] != dec[start..end] {
            errors += 1;
        }
    }
    errors
}

/// Unit tests. `cargo test` also runs the doc examples above.
#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

    /// Parameters above `MAX_PARAM` are rejected.
    #[test]
    fn test_invalid_parameters() {
        let mut rng = rand::thread_rng();
        let key: [u8; 16] = rng.gen();
        let plaintext: Vec<u8> = (0..32).map(|_| rng.gen()).collect();
        let max_count = 10;
        let max_hash = 10;
        let result = encrypt(&key, &plaintext, max_count, max_hash);
        assert!(result.is_err(), "Encryption should fail when max_count + max_hash > 16");
    }

    /// Random data with roomy parameters decrypts back to itself.
    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let mut rng = rand::thread_rng();
        let key: [u8; 16] = rng.gen();
        let plaintext: Vec<u8> = (0..1024).map(|_| rng.gen()).collect();
        let max_count = 4;
        let max_hash = 4;
        let ciphertext = encrypt(&key, &plaintext, max_count, max_hash).expect("encryption failed");
        let decrypted = decrypt(&key, &ciphertext, max_count, max_hash).expect("decryption failed");
        assert_eq!(plaintext, decrypted);
    }

    /// With a large enough counter, even a message made of one repeated block
    /// produces no repeated ciphertext blocks.
    #[test]
    fn test_all_same_byte_no_repeats() {
        let mut rng = rand::thread_rng();
        let key: [u8; 16] = rng.gen();
        let byte = rng.gen::<u8>();
        let plaintext = vec![byte; 1024];
        let max_count = 8;
        let max_hash = 8;
        let ciphertext = encrypt(&key, &plaintext, max_count, max_hash).expect("encryption failed");
        let mut seen = std::collections::HashSet::new();
        for block in ciphertext.chunks(16) {
            seen.insert(block);
        }
        assert_eq!(seen.len(), ciphertext.len() / 16, "Repeated ciphertext blocks detected");
    }

    /// With a 1-byte counter, a block repeated many times gives ciphertext
    /// that repeats every 256 blocks, once the counter wraps. This is the
    /// documented security limit, not a bug.
    #[test]
    fn test_max_count_overflow_repeats() {
        let mut rng = rand::thread_rng();
        let key: [u8; 16] = rng.gen();
        let byte = rng.gen::<u8>();
        let max_count = 1;
        let max_hash = 8;
        let num_blocks = 512;
        let plaintext = vec![byte; 16 * num_blocks];
        let ciphertext = encrypt(&key, &plaintext, max_count, max_hash).expect("encryption failed");
        let blocks: Vec<&[u8]> = ciphertext.chunks(16).collect();
        let period = 256;
        for i in 1..period {
            assert_eq!(blocks[i], blocks[i + period], "Expected periodic repeats every 4096 bytes (period = 256 blocks) starting from block 1");
        }
    }

    /// Random plaintext almost never repeats a block, so no ciphertext block
    /// should repeat either.
    #[test]
    fn test_random_plaintext_statistical() {
        let mut rng = rand::thread_rng();
        let key: [u8; 16] = rng.gen();
        let plaintext: Vec<u8> = (0..1024).map(|_| rng.gen()).collect();
        let max_count = 8;
        let max_hash = 8;
        let ciphertext = encrypt(&key, &plaintext, max_count, max_hash).expect("encryption failed");
        let mut seen = std::collections::HashSet::new();
        for block in ciphertext.chunks(16) {
            seen.insert(block);
        }
        assert_eq!(seen.len(), ciphertext.len() / 16, "Repeated ciphertext blocks detected for random plaintext");
    }

    /// Found by fuzzing: these used to panic with shift/add overflow instead
    /// of returning an error.
    #[test]
    fn test_oversized_parameters_are_rejected_not_panicking() {
        let key = [7u8; 16];
        let data = [0u8; 64];
        for (mc, mh) in [(0, 9), (9, 0), (9, 7), (16, 0), (0, 16), (usize::MAX, 1), (1, usize::MAX)] {
            assert!(encrypt(&key, &data, mc, mh).is_err(), "encrypt({mc}, {mh})");
            assert!(decrypt(&key, &data, mc, mh).is_err(), "decrypt({mc}, {mh})");
        }
        for (mc, mh) in [(8, 8), (0, 8), (8, 0), (0, 0)] {
            assert!(encrypt(&key, &data, mc, mh).is_ok(), "encrypt({mc}, {mh})");
            assert!(decrypt(&key, &data, mc, mh).is_ok(), "decrypt({mc}, {mh})");
        }
    }

    /// The crash that `cargo fuzz run roundtrip` found in the old fuzz target
    /// (key || input, run with max_count = 1, max_hash = 1). It is not a bug
    /// in the library: the stealing block and the first block share a 1-byte
    /// truncated hash, so SCB cannot tell them apart. The old target asserted
    /// a lossless roundtrip unconditionally; the oracle classifies it correctly.
    #[test]
    fn test_fuzz_crash_is_an_expected_hash_collision() {
        let data: [u8; 33] = [
            0x5a, 0x5a, 0x5a, 0x5a, 0x3b, 0x9d, 0xa5, 0xf5, 0xa5, 0xf5, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0xf8, 0x25, 0xea, 0x04, 0x40, 0x00, 0x5a, 0x5a, 0x5a, 0x5a,
            0x5a,
        ];
        let key: [u8; 16] = data[..16].try_into().unwrap();
        let input = &data[16..];
        let roundtrip = |mh| decrypt(&key, &encrypt(&key, input, 1, mh).unwrap(), 1, mh).unwrap();
        assert_ne!(roundtrip(1), input);
        assert_eq!(crate::oracle::roundtrip_is_lossless(&key, input, 1, 1), Some(false));
        for mh in 2..=8 {
            assert_eq!(roundtrip(mh), input, "max_hash = {mh}");
            assert_eq!(crate::oracle::roundtrip_is_lossless(&key, input, 1, mh), Some(true));
        }
    }

    /// A stable-Rust stand-in for the fuzz target: random inputs built to hit
    /// repeats, hash collisions and blocks close to the key.
    ///
    /// When the oracle says lossless, the roundtrip must be exact (the
    /// guaranteed direction, the same check as the fuzz target). When it
    /// says lossy, the roundtrip must actually fail in nearly every case, so
    /// an oracle that always answers "lossy" can't pass.
    #[test]
    fn test_oracle_predicts_roundtrip() {
        use rand::{rngs::StdRng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x5cb);
        let (mut lossless, mut lossy, mut lucky) = (0, 0, 0);
        for _ in 0..20_000 {
            let key: [u8; 16] = rng.gen();
            let mc = rng.gen_range(0..=MAX_PARAM);
            let mh = if rng.gen_bool(0.7) { rng.gen_range(0..=2) } else { rng.gen_range(0..=MAX_PARAM) };
            let mut near_key = key;
            near_key[15] ^= rng.gen::<u8>();
            let pool: [[u8; 16]; 3] = [rng.gen(), rng.gen(), near_key];
            let mut input = Vec::new();
            for _ in 0..rng.gen_range(1..12) {
                let block = if rng.gen_bool(0.5) { pool[rng.gen_range(0..3)] } else { rng.gen() };
                input.extend_from_slice(&block);
            }
            for _ in 0..rng.gen_range(0..16) {
                input.push(rng.gen());
            }

            let enc = encrypt(&key, &input, mc, mh).unwrap();
            let actual = decrypt(&key, &enc, mc, mh).unwrap() == input;
            let predicted = crate::oracle::roundtrip_is_lossless(&key, &input, mc, mh).unwrap();
            if predicted {
                assert!(actual, "predicted lossless: mc={mc} mh={mh} key={key:02x?} input={input:02x?}");
                lossless += 1;
            } else {
                lossy += 1;
                if actual {
                    lucky += 1;
                }
            }
        }
        // Both predictions were exercised, and "lossy" was (nearly) always right.
        assert!(lossless > 1000 && lossy > 1000, "lossless={lossless} lossy={lossy}");
        assert!(lucky * 1000 <= lossy, "lossy predictions that still roundtripped: {lucky} of {lossy}");
    }

    /// Second crash found by `cargo fuzz run roundtrip` (fuzz input layout:
    /// `[max_count, max_hash, key, plaintext]`). The oracle used to claim it
    /// predicted the roundtrip exactly. Here it says "lossy" and is wrong, by
    /// a coincidence the fuzzer built on purpose:
    ///
    /// - `max_hash = 0`, so every block shares the same (empty) hash, and
    ///   the stealing block counts as a repeat of block 0 (failure mode 1).
    /// - The stealing block is exactly equal to the key. As a repeat with
    ///   counter 0 it is encrypted as the marker `key ^ 0`, which is the key.
    /// - The decryptor sees it before block 0, finds nothing to refer back
    ///   to, takes it as a new block and outputs the key: by chance, right.
    ///
    /// The stealing block contains 15 bytes of AES output, so matching the
    /// key needed AES inverted. libFuzzer found that by watching the harness
    /// compare decrypted bytes against the input. This is why the oracle
    /// only guarantees the "lossless" direction.
    #[test]
    fn test_fuzz_crash_lossy_prediction_can_still_roundtrip() {
        let data: [u8; 35] = [
            8, 255, 255, 0, 10, 0, 0, 1, 0, 255, 255, 255, 255, 255, 255, 255, 255, 148, 238, 163, 29, 114,
            244, 140, 226, 173, 173, 199, 239, 6, 51, 21, 11, 130, 255,
        ];
        let (max_count, max_hash) = ((data[0] % 17) as usize, (data[1] % 17) as usize);
        assert_eq!((max_count, max_hash), (8, 0));
        let key: [u8; 16] = data[2..18].try_into().unwrap();
        let input = &data[18..];

        let enc = encrypt(&key, input, max_count, max_hash).unwrap();
        assert_eq!(decrypt(&key, &enc, max_count, max_hash).unwrap(), input);
        assert_eq!(crate::oracle::roundtrip_is_lossless(&key, input, max_count, max_hash), Some(false));

        // The stealing block (input tail + tail of block 0's ciphertext) is the key.
        let block0_ctx = encrypt(&key, &input[..16], max_count, max_hash).unwrap();
        let mut stealing = [0u8; 16];
        stealing[0] = input[16];
        stealing[1..].copy_from_slice(&block0_ctx[1..]);
        assert_eq!(stealing, key);
    }
}
