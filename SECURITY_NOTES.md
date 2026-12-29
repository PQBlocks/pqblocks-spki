# Trust and resource boundaries

The decoder accepts one complete DER SPKI. It rejects inputs the dependency cannot represent, including identifiers beyond its implementation limits. A decoding failure can therefore indicate an unsupported encoding limit. Unknown and excluded OIDs are returned before algorithm-specific parameter or length checks. These errors say nothing about validity under another profile.

A matching OID, absent parameters and a correctly sized key do not establish a valid mathematical key. An all-zero byte string of the expected length can pass. Enforce provider-specific key checks, chain and identity validation, key usage, expiry and revocation policy separately. Never grant access based on an inventory label.

The public API borrows input data, has no file or network I/O and operates on public information. It uses data-dependent branches and makes no constant-time guarantee. Bound transport and certificate sizes before decoding. Avoid logging complete certificates or key material unless authorized. The inspect example prints public key bytes for test comparison only.
