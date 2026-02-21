mod scb;

use std::fs;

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
            Err(_) => {
                println!("Input file must contain at least 16 bytes.");
                return;
            }
        };
        let dec = match scb::decrypt(&key, &enc, max_count, max_hash) {
            Ok(d) => d,
            Err(_) => {
                println!("Input file must contain at least 16 bytes.");
                return;
            }
        };
        let errors = scb::block_diff(&data, &dec, data.len());
        if data.len() <= (1 << (max_count * 8)) {
            println!("Done (SECURE: {} <= {}; ERRORS: {}).", data.len(), 1 << (max_count * 8), errors);
        } else {
            println!("Done (INSECURE: {} > {}; ERRORS: {}).", data.len(), 1 << (max_count * 8), errors);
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
            Err(_) => {
                println!("Input file must contain at least 16 bytes.");
                return;
            }
        };
        if verbose {
            if data.len() <= (1 << (max_count * 8)) {
                println!("Done (SECURE: {} <= {}).", data.len(), 1 << (max_count * 8));
            } else {
                println!("Done (INSECURE: {} > {}).", data.len(), 1 << (max_count * 8));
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
            Err(_) => {
                println!("Input file must contain at least 16 bytes.");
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
