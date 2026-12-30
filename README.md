# PQBlocks SPKI

[![crates.io](https://img.shields.io/crates/v/pqblocks-spki.svg)](https://crates.io/crates/pqblocks-spki)
[![API docs](https://docs.rs/pqblocks-spki/badge.svg)](https://docs.rs/pqblocks-spki/)
[![Rust checks](https://github.com/PQBlocks/pqblocks-spki/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/PQBlocks/pqblocks-spki/actions/workflows/ci.yml)
[![License](https://img.shields.io/crates/l/pqblocks-spki.svg)](https://github.com/PQBlocks/pqblocks-spki/blob/main/LICENSE)
[![Developer preview](https://img.shields.io/badge/status-developer%20preview-475569)](https://github.com/PQBlocks/pqblocks-spki/blob/main/VERIFICATION_REPORT.md)

Maintained by [PQBlocks](https://pqblocks.org/).

Identify a certificate subject's public key from its DER SubjectPublicKeyInfo (SPKI). The library borrows the key octets and reports the observed OID, parameter set and algorithm role. It uses RustCrypto's SPKI decoder with no default features. The library uses `no_std` and forbids unsafe code in this crate.

**Preview 0.1.0.** Add this entry under `[dependencies]`.

```toml
pqblocks-spki = "0.1.0"
```

[Crate](https://crates.io/crates/pqblocks-spki) · [API documentation](https://docs.rs/pqblocks-spki) · [Source](https://github.com/PQBlocks/pqblocks-spki)

## Quickstart

The caller extracts the subject's SPKI from a certificate. Pass those DER bytes directly.

```rust
use pqblocks_spki::{inspect, Error, Role};

fn inventory(der: &[u8]) -> Result<(&'static str, Role, usize), Error> {
    let key = inspect(der)?;
    Ok((key.profile.name, key.profile.role, key.bytes.len()))
}
```

Run the examples in the crate directory. They use bundled public fixtures. The inspect example prints the full public key in hexadecimal.

```sh
cargo run --locked --example inventory
cargo run --locked --example inspect -- tests/fixtures/ML-KEM-768.der
```

## How classification works

```mermaid
flowchart LR
    C[Certificate parser] -->|Subject SPKI| D[DER decoder]
    D --> I[OID lookup]
    I --> P[Parameter and size checks]
    P --> B[Borrowed key and role]
    I --> U[Unknown or unsupported OID]
```

The issuer's signature can use Ed25519 while the subject key supports ML-KEM. Reading the issuer's algorithm would produce the wrong inventory record.

```mermaid
sequenceDiagram
    participant App as Inventory
    participant Parser as Certificate parser
    participant PQ as SPKI
    App->>Parser: Certificate
    Parser-->>App: Subject SPKI bytes
    App->>PQ: inspect(der)
    alt Profile matches
        PQ-->>App: OID, profile and borrowed key bytes
    else Failed check
        PQ-->>App: Typed error
    end
```

## API

| Entry | Meaning |
| --- | --- |
| `inspect(&[u8]) -> Result<PublicKey<'_>, Error>` | Decode one complete SPKI and check its profile |
| `PublicKey.oid`, `PublicKey.bytes` | Observed object identifier and borrowed key octets |
| `PublicKey.profile` | Name, role and expected key size in bytes |
| `Role::VerifySignature`, `Role::Encapsulate` | Algorithm operation, independent of certificate usage constraints |
| `Error::UnknownOid`, `Error::UnsupportedOid` | OID outside the inventory or a recognized excluded identifier |
| `MalformedDer`, `UnexpectedParameters`, `UnalignedKey`, `WrongLength` | Decoder or structural profile failures |

The 30 profiles cover ML-DSA-44/65/87, ML-KEM-512/768/1024, twelve pure SLH-DSA sets and twelve HashSLH-DSA variants. The recognized exclusions are Ed25519, rsaEncryption, id-ecPublicKey and the three HashML-DSA identifiers. Other identifiers remain unknown. Structural success leaves key validation, chain validation and trust to the caller.

[Use cases](USE_CASES.md) · [Security notes](SECURITY_NOTES.md) · [Test guide](TESTING.md) · [Results](VERIFICATION_REPORT.md) · [Measurements](BENCHMARKS.md) · [Sources](SOURCES.md) · [Disclosure](SECURITY.md)
