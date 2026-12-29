# Test guide

From the crate root, use stable Rust with rustfmt and Clippy. The recorded run used Rust 1.97.1, Linux x86-64 and cargo-deny 0.22.3. Initial dependency resolution and advisory refresh need network access.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo test --locked --all-features --release
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo run --locked --example inspect
cargo run --locked --example inventory
cargo deny --locked check
cargo bench --locked --bench profile > timings.csv
```

The [integration suite](tests/verification.rs) checks every supported profile. It compares the exact borrowed slice for each stored public fixture and tries every proper prefix of those fixtures. Other tests exercise unknown and unsupported identifiers, both absent and present parameters, malformed lengths, extra bytes, alignment, size and error formatting.

## External interoperability

Run on Linux with Python 3 and OpenSSL with all three algorithm families. The optional oracle uses disposable key generation and stdin. Never pass real private keys. Run without Python optimization because the comparison script uses assertions.

```sh
cargo build --locked --examples
python3 tests/openssl.py
```

For the seven RFC examples, download the plain-text versions linked in [Sources](SOURCES.md) into a temporary directory as 9881.txt, 9909.txt and 9935.txt, then pass the directory to `python3 tests/openssl.py`. The script reads only PUBLIC KEY blocks. OpenSSL re-encodes each SPKI and provides the BIT STRING offset and length. The script checks identifier name, role and every key byte. It also extracts a subject SPKI from a synthetic mixed-algorithm certificate. This case deliberately uses a different signing key and tests extraction only.

The public fixtures were created using `python3 tests/openssl.py --generate` on OpenSSL 4.1.1. This command replaces the samples with random public keys. Use a disposable checkout and review the changes. The 12 prehashed variants use synthetic OID and length controls in Rust. They have no signature verification or OpenSSL compatibility claim.

## Source coverage

Install the matching llvm-tools-preview component. Run these Bash commands in the crate root.

```bash
tools="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
work=$(mktemp -d)
export CARGO_TARGET_DIR="$work/build" LLVM_PROFILE_FILE="$work/%m-%p.profraw"
RUSTFLAGS="-C instrument-coverage" cargo test --locked --test verification
"$tools/llvm-profdata" merge -sparse "$work"/*.profraw -o "$work/merged"
exe=$(find "$work/build/debug/deps" -type f -executable -name 'verification-*' | head -1)
"$tools/llvm-cov" report "$exe" -instr-profile="$work/merged" "$PWD/src/lib.rs"
```
