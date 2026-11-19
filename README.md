# r-scb

This is a Rust port of SCB Mode [C implementation](https://github.com/fbanfi90/scb).

SCB (Secure CodeBook) is a block cipher mode built on AES-128. It encrypts
identical plaintext blocks to *different* ciphertext blocks, and it does so
without an IV or chaining. It spots repeated blocks by their SHA-256 hash,
truncated to `max_hash` bytes, and gives each repeat a counter of `max_count`
bytes. Inputs that aren't a multiple of 16 bytes use ciphertext stealing, so
the ciphertext is exactly as long as the plaintext.

## Requirements

- [Rust](https://rustup.rs) (stable), which gives you `cargo`.
- Only for fuzzing: the nightly toolchain and `cargo-fuzz`. Use Linux,
  macOS or WSL; see [Fuzzing](#fuzzing).

## Build

```sh
cargo build            # debug build:   target/debug/r-scb
cargo build --release  # release build: target/release/r-scb
```

## Run

```text
r-scb enc[+]|dec max_count max_hash key_path input_file [verbose]
```

| Argument     | Meaning                                                                 |
|--------------|-------------------------------------------------------------------------|
| `enc`        | Encrypt `input_file` and write `<input_file>.enc_<max_count>_<max_hash>` |
| `enc+`       | Like `enc`, but also decrypts in memory and prints how many blocks came back wrong, plus whether the input is small enough for the counter never to wrap |
| `dec`        | Decrypt `input_file` and write `<input_file>.dec`                       |
| `max_count`  | Counter size in bytes, `0..=8`                                          |
| `max_hash`   | Truncated hash size in bytes, `0..=8`                                   |
| `key_path`   | File whose first 16 bytes are the AES-128 key                           |
| `input_file` | At least 16 bytes                                                       |
| `verbose`    | Optional: any word starting with `verbose` prints progress for `enc`/`dec` |

Decryption needs the same `max_count` and `max_hash` used for encryption.
If a number can't be parsed, it is treated as `0`.

Example, through cargo:

```sh
head -c 16 /dev/urandom > key           # any 16-byte file works as a key
head -c 1000 /dev/urandom > data
cargo run --release -- enc+ 4 4 key data
# SCB encrypting...Done (SECURE: 1000 <= 4294967296; ERRORS: 0).
cargo run --release -- enc 4 4 key data      # writes data.enc_4_4
cargo run --release -- dec 4 4 key data.enc_4_4  # writes data.enc_4_4.dec, same as data
```

### Choosing parameters

- **Security:** once a single block repeats more than `256^max_count` times,
  the counter wraps and ciphertext blocks start repeating. `enc+` reports
  `SECURE` when the input is at most `256^max_count` bytes, which makes that
  impossible.
- **Correctness:** SCB is lossy when `max_hash` is small. Two different
  blocks can share a truncated hash, or a new block can look like a repeat
  marker. Then decryption returns the wrong block, and `enc+` shows it as
  `ERRORS`. `r_scb::roundtrip_is_lossless` tells you when decryption is guaranteed exact; see
  [src/oracle.rs](src/oracle.rs) for the failure conditions.
  By the birthday bound, collisions become likely once the input has around
  `2^(4 * max_hash)` distinct blocks. That is about 65,000 blocks (1 MB) for
  `max_hash = 4`, and about 4 billion for `max_hash = 8`.

## Test

```sh
cargo test                                   # unit tests + doc examples
cargo test --lib                             # unit tests only
cargo test --doc                             # doc examples only
cargo test test_oracle_predicts_roundtrip    # a single test
cargo test -- --nocapture                    # show println! output
```

The code examples in the documentation comments (`///` and `//!`) are
compiled and run as tests, so they can't go stale.

Among the unit tests, `test_oracle_predicts_roundtrip` is a seeded
randomized test that runs on stable Rust and on any OS. It checks that the
oracle and the real encrypt/decrypt agree on 20,000 inputs designed to
trigger repeats, hash collisions and blocks close to the key.

## Documentation

The API docs are generated from the code's doc comments with `rustdoc`:

```sh
cargo doc --no-deps --open                       # library docs, opened in the browser
cargo doc --no-deps --document-private-items     # also include private helpers
```

The output goes to `target/doc/r_scb/index.html`. `--no-deps` skips the
docs of dependencies (`aes`, `sha2`, `rand`); leave it out to include them.

The command-line tool's docs (`src/main.rs`) are skipped by default,
because the binary and the library share the crate name `r_scb`. To
generate them, run the following. It replaces the library docs in the same
folder, so regenerate those afterwards.

```sh
cargo doc --no-deps --bin r-scb --document-private-items --open
```

Comment conventions:

- `//!` at the top of a file documents the module (or the crate, in
  `lib.rs` and `main.rs`).
- `///` documents the item below it. Public functions follow the usual
  sections: a one-line summary, details, then `# Errors`, `# Panics` and
  `# Example` where relevant.
- `//` explains how the code works, inside function bodies. It doesn't
  appear in the docs.
- `lib.rs` has `#![warn(missing_docs)]`, so the build warns about any
  public item without documentation. To catch broken doc links as well,
  run `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` (in PowerShell, set
  `$env:RUSTDOCFLAGS="-D warnings"` first).

## Fuzzing

The [fuzz/](fuzz/) directory holds two [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
(libFuzzer) targets:

| Target      | What it checks                                                                 |
|-------------|--------------------------------------------------------------------------------|
| `roundtrip` | No panics for any parameters, invalid parameters are rejected, the length is preserved, and `decrypt(encrypt(x)) == x` whenever the oracle guarantees it |
| `decrypt`   | Decrypting arbitrary bytes never panics and preserves the length               |

Both read their input as `[max_count, max_hash, key (16 bytes), data...]`.

One-time setup (Linux, macOS or WSL):

```sh
rustup toolchain install nightly
cargo install cargo-fuzz
```

Run from the repository root:

```sh
cargo +nightly fuzz list                                 # list the targets
cargo +nightly fuzz run roundtrip                        # runs until Ctrl-C or a failure
cargo +nightly fuzz run decrypt -- -max_total_time=300   # stop after 5 minutes
```

When a target fails, cargo-fuzz saves the input to
`fuzz/artifacts/<target>/crash-<hash>` and prints how to replay it:

```sh
cargo +nightly fuzz run roundtrip fuzz/artifacts/roundtrip/crash-<hash>
cargo +nightly fuzz tmin roundtrip fuzz/artifacts/roundtrip/crash-<hash>  # shrink it
```

After fixing a crash, add it as a regression test in `src/scb.rs`, the way
`test_fuzz_crash_is_an_expected_hash_collision` does. The generated
folders (`fuzz/corpus`, `fuzz/artifacts`, `fuzz/target`, `fuzz/coverage`)
are ignored by the root `.gitignore`.

## Layout

```text
src/scb.rs      SCB mode: block helpers, encrypt, decrypt, tests
src/oracle.rs   roundtrip_is_lossless: tells when decryption is guaranteed exact
src/lib.rs      library crate `r_scb` (used by the CLI and the fuzz targets)
src/main.rs     command-line tool
fuzz/           cargo-fuzz targets
```
