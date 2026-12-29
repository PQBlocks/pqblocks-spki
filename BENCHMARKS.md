# SPKI classification cost

Linux x86-64 on Intel Core Ultra 7 258V, Rust 1.97.1, 30 December 2026 IST. The [harness](benches/profile.rs) compares the same inspection with either borrowed bytes or a fresh application-owned vector. It checks equal bytes and rejects a truncated input before timing. This does not compare competing parsers.

Run `cargo bench --locked --bench profile > timings.csv` twice with different output names. Each method receives 100 warmups, followed by 100 batches of 1,000 operations in alternating order. The tables show median / nearest-rank p95 of batch averages, in ns per operation.

## First run

| Algorithm | Key bytes | Borrow | Copy |
| --- | ---: | ---: | ---: |
| SLH-DSA-SHA2-128s | 32 | 243.9 / 503.7 | 248.2 / 436.2 |
| ML-KEM-512 | 800 | 263.0 / 280.3 | 282.5 / 294.2 |
| ML-DSA-44 | 1312 | 257.8 / 269.8 | 274.4 / 287.9 |
| ML-DSA-87 | 2592 | 263.1 / 276.5 | 304.3 / 312.5 |

## Repeat

| Algorithm | Key bytes | Borrow | Copy |
| --- | ---: | ---: | ---: |
| SLH-DSA-SHA2-128s | 32 | 166.4 / 196.2 | 172.5 / 204.6 |
| ML-KEM-512 | 800 | 238.6 / 255.4 | 255.8 / 275.1 |
| ML-DSA-44 | 1312 | 241.9 / 253.9 | 260.0 / 275.1 |
| ML-DSA-87 | 2592 | 248.9 / 268.4 | 290.2 / 309.8 |

Borrowing had lower medians in these observations. Trial-to-trial variation exceeded some of the differences. These measurements do not predict a particular application's latency.

## Process memory

After `cargo build --release --examples --locked`, Linux wait4 reported peak resident memory of 2,176–2,192 KiB for inventory and 2,276–2,344 KiB for inspect across three runs each. To repeat, execute each example directly three times under GNU time with `-f %M`. These measurements include process startup and output. They do not isolate per-call allocation.
