//! Command-line tool for SCB encryption and decryption.
//!
//! ```text
//! r-scb enc[+]|dec max_count max_hash key_path input_file [verbose]
//! ```
//!
//! - `enc` encrypts `input_file` into `<input_file>.enc_<max_count>_<max_hash>`.
//! - `enc+` does the same, then decrypts in memory and reports how many
//!   blocks came back wrong, and whether the input is small enough for the
//!   repeat counter never to wrap (`SECURE`/`INSECURE`).
//! - `dec` decrypts `input_file` into `<input_file>.dec`.
//!
//! The key is the first 16 bytes of `key_path`. Numbers that can't be parsed
//! are treated as `0`. Errors are printed to stdout, and the exit status is
//! always 0.

use r_scb::scb;

use std::fs;

/// Parses the arguments, then runs the selected mode. See the
/// [crate docs](crate) for usage.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let verbose = args.len() == 7 && args[6].starts_with("verbose");
    if args.len() < 6 || args.len() > 7 {
        println!("Usage: r-scb enc[+]|dec max_count max_hash key_path input_file [verbose]");
        return;
    }
    let mode = &args[1];
    let max_count = args[2].parse::<usize>().unwrap_or(0);
    let max_hash = args[3].parse::<usize>().unwrap_or(0);
    let key_path = &args[4];
    let input_path = &args[5];

    let key_data = match fs::read(key_path) {
        Ok(d) => d,
        Err(_) => { println!("File \"{}\" not found.", key_path); return; }
    };
    if key_data.len() < 16 {
        println!("File \"{}\" must contain at least 16 bytes.", key_path);
        return;
    }
    let key: [u8; 16] = key_data[..16].try_into().unwrap();

    if mode == "enc+" {
        let data = match fs::read(input_path) {
            Ok(d) => d,
            Err(_) => { println!("File \"{}\" not found.", input_path); return; }
        };
            print!("SCB encrypting...");
        let enc = match scb::encrypt(&key, &data, max_count, max_hash) {
            Ok(e) => e,
            Err(e) => {
                println!("{}.", e);
                return;
            }
        };
        let dec = match scb::decrypt(&key, &enc, max_count, max_hash) {
            Ok(d) => d,
            Err(e) => {
                println!("{}.", e);
                return;
            }
        };
        let errors = scb::block_diff(&data, &dec, data.len());
        if (data.len() as u128) <= secure_limit(max_count) {
            println!("Done (SECURE: {} <= {}; ERRORS: {}).", data.len(), secure_limit(max_count), errors);
        } else {
            println!("Done (INSECURE: {} > {}; ERRORS: {}).", data.len(), secure_limit(max_count), errors);
        }
        let out_path = format!("{}.enc_{}_{}", input_path, max_count, max_hash);
        match fs::write(&out_path, &enc) {
            Ok(_) => {},
            Err(_) => { println!("Failed to write output file."); }
        }
    } else if mode == "enc" {
        let data = match fs::read(input_path) {
            Ok(d) => d,
            Err(_) => { println!("File \"{}\" not found.", input_path); return; }
        };
        if verbose {
                print!("SCB encrypting...");
        }
        let enc = match scb::encrypt(&key, &data, max_count, max_hash) {
            Ok(e) => e,
            Err(e) => {
                println!("{}.", e);
                return;
            }
        };
        if verbose {
            if (data.len() as u128) <= secure_limit(max_count) {
                println!("Done (SECURE: {} <= {}).", data.len(), secure_limit(max_count));
            } else {
                println!("Done (INSECURE: {} > {}).", data.len(), secure_limit(max_count));
            }
        }
        let out_path = format!("{}.enc_{}_{}", input_path, max_count, max_hash);
        match fs::write(&out_path, &enc) {
            Ok(_) => {},
            Err(_) => { println!("Failed to write output file."); }
        }
    } else if mode == "dec" {
        let data = match fs::read(input_path) {
            Ok(d) => d,
            Err(_) => { println!("File \"{}\" not found.", input_path); return; }
        };
        if verbose { println!("SCB decrypting ... "); }
        let dec = match scb::decrypt(&key, &data, max_count, max_hash) {
            Ok(d) => d,
            Err(e) => {
                println!("{}.", e);
                return;
            }
        };
        if verbose { println!("Done."); }
        let out_path = format!("{}.dec", input_path);
        match fs::write(&out_path, &dec) {
            Ok(_) => {},
            Err(_) => { println!("Failed to write output file."); }
        }
    } else {
        println!("Unknown mode: {}", mode);
    }
}

/// Largest input size, in bytes, for which the repeat counter cannot wrap:
/// `256^max_count`.
///
/// It returns `u128` because `max_count` can be 8, and `1 << 64` doesn't fit
/// in `usize`.
fn secure_limit(max_count: usize) -> u128 {
    1u128 << (max_count * 8)
}
