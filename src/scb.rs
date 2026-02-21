use sha2::{Sha256, Digest};
use aes::Aes128;
use aes::cipher::{BlockEncrypt, BlockDecrypt, KeyInit, generic_array::GenericArray};
use std::collections::HashMap;

pub fn block_encode(key: &[u8], ptx: &[u8; 16], ctx: &mut [u8; 16]) {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = GenericArray::clone_from_slice(ptx);
    cipher.encrypt_block(&mut block);
    ctx.copy_from_slice(&block);
}

pub fn block_decode(key: &[u8], ctx: &[u8; 16], ptx: &mut [u8; 16]) {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = GenericArray::clone_from_slice(ctx);
    cipher.decrypt_block(&mut block);
    ptx.copy_from_slice(&block);
}

pub fn block_hash(in_block: &[u8; 16], out: &mut [u8; 16]) {
    let mut hasher = Sha256::new();
    hasher.update(in_block);
    let hash = hasher.finalize();
    out.copy_from_slice(&hash[..16]);
}

pub fn bytes_to_int(input: &[u8], max: usize) -> usize {
    let mut out = 0usize;
    for i in 0..max {
        out += (input[15 - i] as usize) << (8 * i);
    }
    out
}

pub fn block_xor(in0: &[u8; 16], in1: &[u8; 16], out: &mut [u8; 16]) {
    for i in 0..16 {
        out[i] = in0[i] ^ in1[i];
    }
}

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
        block_encode(key, ptx, ctx);
        mem.insert(hash, 0);
    } else {
        let mut hash_buf_mod = hash_buf;
        let c = count.unwrap();
        for j in 0..max_count {
            hash_buf_mod[15 - max_hash - j] = ((c >> (j * 8)) & 0xFF) as u8;
        }
        for j in 0..(16 - max_count - max_hash) {
            hash_buf_mod[j] = 0;
        }
        let mut xor_buf = [0u8; 16];
        block_xor(key, &hash_buf_mod, &mut xor_buf);
        block_encode(key, &xor_buf, ctx);
        mem.insert(hash, c + 1);
    }
}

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
    let mut rep = true;
    for j in 0..(16 - (max_count + max_hash)) {
        if xor_buf[j] != 0 {
            rep = false;
            break;
        }
    }
    let hash = bytes_to_int(&xor_buf, max_hash);
    if rep {
        if let Some(block) = mem.get(&hash) {
            *ptx = *block;
            return;
        }
    }
    let mut hash_buf = [0u8; 16];
    block_hash(ptx, &mut hash_buf);
    let hash2 = bytes_to_int(&hash_buf, max_hash);
    mem.insert(hash2, *ptx);
}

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
    if max_count + max_hash > 16 {
        return Err("max_count + max_hash must be <= 16");
    }
    let mut mem: HashMap<usize, usize> = HashMap::new();
    let l = (input.len() + 15) / 16;
    let mut output = vec![0u8; input.len()];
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
    if max_count + max_hash > 16 {
        return Err("max_count + max_hash must be <= 16");
    }
    let mut mem: HashMap<usize, [u8; 16]> = HashMap::new();
    let l = (input.len() + 15) / 16;
    let mut output = vec![0u8; input.len()];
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

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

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
}
