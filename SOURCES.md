# Encoding sources

- [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) specifies ML-DSA identifiers and SPKI representation. Section 8.3 disallows HashML-DSA in this profile. [Plain text](https://www.rfc-editor.org/rfc/rfc9881.txt).
- [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.html) specifies pure and prehashed SLH-DSA identifiers and public-key representation. Appendix C.1 provides the pure SHA2-128s example. [Plain text](https://www.rfc-editor.org/rfc/rfc9909.txt).
- [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html) specifies ML-KEM identifiers and raw encapsulation key encoding. Appendix C.2 provides all three public examples. [Plain text](https://www.rfc-editor.org/rfc/rfc9935.txt).
- Key sizes follow [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) and [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
- [RustCrypto spki 0.8.1](https://docs.rs/spki/0.8.1/spki/) supplies the borrowed decoder. Its dependency graph includes der and const-oid. All three locked crates use Apache-2.0 OR MIT.
- [OpenSSL public key processing](https://docs.openssl.org/3.5/man1/openssl-pkey/) provides the independent encoding comparison. Public DER samples in tests/fixtures were generated for this project. No RFC documents or RFC examples are bundled.
