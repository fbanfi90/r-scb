//! A Rust port of the [SCB (Secure CodeBook) mode C implementation](https://github.com/fbanfi90/scb).
//!
//! SCB is a block cipher mode built on AES-128. It encrypts identical
//! plaintext blocks to *different* ciphertext blocks, without an IV or
//! chaining, and the ciphertext is exactly as long as the plaintext.
//!
//! - [`scb`]: the mode itself ([`encrypt`], [`decrypt`] and the per-block
//!   building blocks), with a description of how it works.
//! - [`oracle`]: [`roundtrip_is_lossless`], which predicts whether decryption
//!   will return the original. SCB is lossy when `max_hash` is small.
//!
//! # Example
//!
//! ```
//! use r_scb::{decrypt, encrypt, roundtrip_is_lossless};
//!
//! let key = [0x42; 16];
//! let message = b"Attack at dawn! Attack at dawn! Attack at dawn!!";
//! let (max_count, max_hash) = (4, 4);
//!
//! let ciphertext = encrypt(&key, message, max_count, max_hash).unwrap();
//! assert_eq!(ciphertext.len(), message.len());
//!
//! let decrypted = decrypt(&key, &ciphertext, max_count, max_hash).unwrap();
//! assert_eq!(roundtrip_is_lossless(&key, message, max_count, max_hash), Some(true));
//! assert_eq!(decrypted, message);
//! ```

#![warn(missing_docs)]

pub mod oracle;
pub mod scb;

pub use oracle::roundtrip_is_lossless;
pub use scb::{block_diff, decrypt, encrypt};
