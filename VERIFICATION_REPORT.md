# Developer preview verification

30 December 2026 IST. Linux x86-64, Rust 1.97.1, OpenSSL 4.1.1. See [reproduction steps](TESTING.md).

| Check | Observed outcome |
| --- | --- |
| Integration suite | 31/31 twice in debug and once in release |
| Library doctest | 1/1 |
| Supported identifiers | 18 stored public fixtures and 12 synthetic prehashed profiles matched |
| OpenSSL comparison | 18 stored, 18 fresh and seven RFC SPKIs matched name, role and key bytes |
| Mixed certificate | Ed25519 issuer signature and ML-KEM-768 subject key distinguished |
| LLVM coverage of src/lib.rs | 37/37 instrumented lines, 58/58 regions and 3/3 functions |
| Examples, formatting, Clippy, rustdoc and cargo-deny | Succeeded locally |

These groups overlap. Do not add them to infer a distinct test count. Branch coverage was unavailable. Provider internals, remote systems, complete certificate validation and embedded targets were outside the run. These results convey no external audit, certification or compliance status.
