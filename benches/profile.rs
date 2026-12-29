//! Compare classification with and without an application-owned key copy.
use pqblocks_spki::inspect;
use std::{hint::black_box, time::Instant};

fn run(der: &[u8], copy: bool) {
    let key = inspect(black_box(der)).unwrap();
    black_box((key.oid, key.profile));
    if copy {
        black_box(key.bytes.to_vec());
    } else {
        black_box(key.bytes);
    }
}
fn main() {
    let inputs: &[&[u8]] = &[
        include_bytes!("../tests/fixtures/SLH-DSA-SHA2-128s.der"),
        include_bytes!("../tests/fixtures/ML-KEM-512.der"),
        include_bytes!("../tests/fixtures/ML-DSA-44.der"),
        include_bytes!("../tests/fixtures/ML-DSA-87.der"),
    ];
    println!("algorithm,key_bytes,round,method,iterations,elapsed_ns");
    for input in inputs {
        let key = inspect(input).unwrap();
        assert_eq!(key.bytes.to_vec().as_slice(), key.bytes);
        assert_eq!(key.bytes, &input[input.len() - key.profile.key_bytes..]);
        assert!(inspect(&input[1..]).is_err());
        for _ in 0..100 {
            run(input, false);
            run(input, true);
        }
        for round in 0..100 {
            for copy in [round % 2 == 0, round % 2 != 0] {
                let start = Instant::now();
                for _ in 0..1000 {
                    run(input, copy);
                }
                let elapsed = start.elapsed().as_nanos();
                println!(
                    "{},{},{round},{},1000,{elapsed}",
                    key.profile.name,
                    key.bytes.len(),
                    if copy { "copy" } else { "borrow" }
                );
            }
        }
    }
}
