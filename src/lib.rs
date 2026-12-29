//! Structural inspection of a single DER SubjectPublicKeyInfo for certificate inventory.
//!
//! Extract the subject's SPKI first. The issuer's signature algorithm serves a different purpose.
//! The returned key bytes borrow the input. A successful inspection says nothing about trust,
//! key validity, certificate usage constraints or possession of a private key.
//!
//! ```
//! use pqblocks_spki::{inspect, Role};
//! let der = include_bytes!("../tests/fixtures/ML-KEM-768.der");
//! let key = inspect(der)?;
//! assert_eq!(key.profile.role, Role::Encapsulate);
//! assert_eq!(key.bytes.len(), 1184);
//! # Ok::<(), pqblocks_spki::Error>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
use core::fmt;
pub use spki::ObjectIdentifier;
use spki::{SubjectPublicKeyInfoRef, der::Decode};

/// Algorithm operation, independent of a certificate's keyUsage extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Verify signatures.
    VerifySignature,
    /// Encapsulate a shared secret.
    Encapsulate,
}

/// SPKI encoding requirements for a supported public-key identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// Parameter set and, for prehashed SLH-DSA, its hash.
    pub name: &'static str,
    /// Algorithm operation.
    pub role: Role,
    /// Expected octets excluding the BIT STRING header and unused-bit count.
    pub key_bytes: usize,
}

/// A recognized SPKI with absent parameters and a correctly sized octet-aligned key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey<'a> {
    /// Identifier observed in the input.
    pub oid: ObjectIdentifier,
    /// Requirements associated with the observed identifier.
    pub profile: Profile,
    /// Original key data, borrowed without ASN.1 framing.
    pub bytes: &'a [u8],
}

/// Structural and profile errors. Never treat an error as evidence of a recognized key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// SPKI decoding failed or the decoder could not represent the input.
    MalformedDer,
    /// OID outside the recognized inventory.
    UnknownOid(ObjectIdentifier),
    /// A specifically recognized identifier outside the supported profile set.
    UnsupportedOid(ObjectIdentifier),
    /// The supported profile requires absent parameters, including no NULL value.
    UnexpectedParameters,
    /// Nonzero BIT STRING unused-bit count.
    UnalignedKey,
    /// The octet count does not match the algorithm.
    WrongLength {
        /// Required key size.
        expected: usize,
        /// Observed key size.
        actual: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedDer => f.write_str("cannot decode DER SubjectPublicKeyInfo"),
            Self::UnknownOid(oid) => write!(f, "unknown public key OID {oid}"),
            Self::UnsupportedOid(oid) => write!(f, "unsupported public key OID {oid}"),
            Self::UnexpectedParameters => f.write_str("algorithm parameters must be absent"),
            Self::UnalignedKey => f.write_str("key must be octet-aligned"),
            Self::WrongLength { expected, actual } => {
                write!(f, "expected {expected} key octets, received {actual}")
            }
        }
    }
}
impl core::error::Error for Error {}

macro_rules! profiles {
    ($($arc:literal, $name:literal, $role:ident, $bytes:literal;)*) => {
      const PROFILES:&[(ObjectIdentifier, Profile)] = &[$((
         ObjectIdentifier::new_unwrap(concat!("2.16.840.1.101.3.4.",$arc)),
         Profile { name:$name, role:Role::$role, key_bytes:$bytes }
      )),*];
    }
}
profiles! {
 "3.17","ML-DSA-44",VerifySignature,1312;
 "3.18","ML-DSA-65",VerifySignature,1952;
 "3.19","ML-DSA-87",VerifySignature,2592;
 "4.1","ML-KEM-512",Encapsulate,800;
 "4.2","ML-KEM-768",Encapsulate,1184;
 "4.3","ML-KEM-1024",Encapsulate,1568;
 "3.20","SLH-DSA-SHA2-128s",VerifySignature,32;
 "3.21","SLH-DSA-SHA2-128f",VerifySignature,32;
 "3.22","SLH-DSA-SHA2-192s",VerifySignature,48;
 "3.23","SLH-DSA-SHA2-192f",VerifySignature,48;
 "3.24","SLH-DSA-SHA2-256s",VerifySignature,64;
 "3.25","SLH-DSA-SHA2-256f",VerifySignature,64;
 "3.26","SLH-DSA-SHAKE-128s",VerifySignature,32;
 "3.27","SLH-DSA-SHAKE-128f",VerifySignature,32;
 "3.28","SLH-DSA-SHAKE-192s",VerifySignature,48;
 "3.29","SLH-DSA-SHAKE-192f",VerifySignature,48;
 "3.30","SLH-DSA-SHAKE-256s",VerifySignature,64;
 "3.31","SLH-DSA-SHAKE-256f",VerifySignature,64;
 "3.35","HashSLH-DSA-SHA2-128s-with-SHA256",VerifySignature,32;
 "3.36","HashSLH-DSA-SHA2-128f-with-SHA256",VerifySignature,32;
 "3.37","HashSLH-DSA-SHA2-192s-with-SHA512",VerifySignature,48;
 "3.38","HashSLH-DSA-SHA2-192f-with-SHA512",VerifySignature,48;
 "3.39","HashSLH-DSA-SHA2-256s-with-SHA512",VerifySignature,64;
 "3.40","HashSLH-DSA-SHA2-256f-with-SHA512",VerifySignature,64;
 "3.41","HashSLH-DSA-SHAKE-128s-with-SHAKE128",VerifySignature,32;
 "3.42","HashSLH-DSA-SHAKE-128f-with-SHAKE128",VerifySignature,32;
 "3.43","HashSLH-DSA-SHAKE-192s-with-SHAKE256",VerifySignature,48;
 "3.44","HashSLH-DSA-SHAKE-192f-with-SHAKE256",VerifySignature,48;
 "3.45","HashSLH-DSA-SHAKE-256s-with-SHAKE256",VerifySignature,64;
 "3.46","HashSLH-DSA-SHAKE-256f-with-SHAKE256",VerifySignature,64;
}
const UNSUPPORTED: &[ObjectIdentifier] = &[
    ObjectIdentifier::new_unwrap("1.3.101.112"), // Ed25519
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"), // rsaEncryption
    ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"), // id-ecPublicKey
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.32"), // HashML-DSA identifiers
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.33"),
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.34"),
];

/// Inspect exactly one DER-encoded SPKI using the RFC 9881, 9909 and 9935 profiles.
///
/// # Errors
/// Decoding precedes identifier selection. Unknown and unsupported identifiers retain
/// the observed OID. Only supported profiles undergo parameter, alignment and length checks.
/// This function does not validate key contents or decode PEM and whole certificates.
pub fn inspect(der: &[u8]) -> Result<PublicKey<'_>, Error> {
    let decoded = SubjectPublicKeyInfoRef::from_der(der).map_err(|_| Error::MalformedDer)?;
    let oid = decoded.algorithm.oid;
    let Some(&(_, profile)) = PROFILES.iter().find(|(id, _)| *id == oid) else {
        return Err(if UNSUPPORTED.contains(&oid) {
            Error::UnsupportedOid(oid)
        } else {
            Error::UnknownOid(oid)
        });
    };
    if decoded.algorithm.parameters.is_some() {
        return Err(Error::UnexpectedParameters);
    }
    let bytes = decoded
        .subject_public_key
        .as_bytes()
        .ok_or(Error::UnalignedKey)?;
    if bytes.len() != profile.key_bytes {
        return Err(Error::WrongLength {
            expected: profile.key_bytes,
            actual: bytes.len(),
        });
    }
    Ok(PublicKey {
        oid,
        profile,
        bytes,
    })
}
