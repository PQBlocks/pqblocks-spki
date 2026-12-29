//! Inspect a trusted local public fixture, or one bounded DER file supplied on the command line.
use std::{fs::File, io::Read};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut data = Vec::new();
    let der = if let Some(path) = std::env::args_os().nth(1) {
        File::open(path)?.take(4097).read_to_end(&mut data)?;
        if data.len() > 4096 {
            return Err("example limits DER inputs to 4096 bytes".into());
        }
        &data[..]
    } else {
        include_bytes!("../tests/fixtures/ML-DSA-65.der")
    };
    let key = pqblocks_spki::inspect(der)?;
    println!(
        "{} {:?} {}",
        key.profile.name,
        key.profile.role,
        key.bytes.len()
    );
    for byte in key.bytes {
        print!("{byte:02x}");
    }
    println!();
    Ok(())
}
