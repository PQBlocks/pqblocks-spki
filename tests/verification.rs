use pqblocks_spki::{Error, Role, inspect};
const SAMPLE: &[u8] = include_bytes!("fixtures/SLH-DSA-SHA2-128s.der");

macro_rules! case {
    ($test:ident,$name:literal,$role:ident,$size:literal,$arc:literal,$id:literal) => {
        #[test]
        fn $test() {
            let der = include_bytes!(concat!("fixtures/", $name, ".der"));
            let key = inspect(der).unwrap();
            assert_eq!(
                key.oid.to_string(),
                format!("2.16.840.1.101.3.4.{}.{}", $arc, $id)
            );
            assert_eq!(key.profile.role, Role::$role);
            assert_eq!(key.profile.name, $name);
            assert_eq!(key.profile.key_bytes, $size);
            assert!(std::ptr::eq(key.bytes, &der[der.len() - $size..]));
            for end in 0..der.len() {
                assert_eq!(inspect(&der[..end]), Err(Error::MalformedDer));
            }
        }
    };
}
case!(dsa44, "ML-DSA-44", VerifySignature, 1312, 3, 17);
case!(dsa65, "ML-DSA-65", VerifySignature, 1952, 3, 18);
case!(dsa87, "ML-DSA-87", VerifySignature, 2592, 3, 19);
case!(kem512, "ML-KEM-512", Encapsulate, 800, 4, 1);
case!(kem768, "ML-KEM-768", Encapsulate, 1184, 4, 2);
case!(kem1024, "ML-KEM-1024", Encapsulate, 1568, 4, 3);
case!(sha2_128s, "SLH-DSA-SHA2-128s", VerifySignature, 32, 3, 20);
case!(sha2_128f, "SLH-DSA-SHA2-128f", VerifySignature, 32, 3, 21);
case!(sha2_192s, "SLH-DSA-SHA2-192s", VerifySignature, 48, 3, 22);
case!(sha2_192f, "SLH-DSA-SHA2-192f", VerifySignature, 48, 3, 23);
case!(sha2_256s, "SLH-DSA-SHA2-256s", VerifySignature, 64, 3, 24);
case!(sha2_256f, "SLH-DSA-SHA2-256f", VerifySignature, 64, 3, 25);
case!(shake_128s, "SLH-DSA-SHAKE-128s", VerifySignature, 32, 3, 26);
case!(shake_128f, "SLH-DSA-SHAKE-128f", VerifySignature, 32, 3, 27);
case!(shake_192s, "SLH-DSA-SHAKE-192s", VerifySignature, 48, 3, 28);
case!(shake_192f, "SLH-DSA-SHAKE-192f", VerifySignature, 48, 3, 29);
case!(shake_256s, "SLH-DSA-SHAKE-256s", VerifySignature, 64, 3, 30);
case!(shake_256f, "SLH-DSA-SHAKE-256f", VerifySignature, 64, 3, 31);

#[test]
fn hash_slh_profiles() {
    for (id, bytes, expected) in [
        (35, 32, "HashSLH-DSA-SHA2-128s-with-SHA256"),
        (36, 32, "HashSLH-DSA-SHA2-128f-with-SHA256"),
        (37, 48, "HashSLH-DSA-SHA2-192s-with-SHA512"),
        (38, 48, "HashSLH-DSA-SHA2-192f-with-SHA512"),
        (39, 64, "HashSLH-DSA-SHA2-256s-with-SHA512"),
        (40, 64, "HashSLH-DSA-SHA2-256f-with-SHA512"),
        (41, 32, "HashSLH-DSA-SHAKE-128s-with-SHAKE128"),
        (42, 32, "HashSLH-DSA-SHAKE-128f-with-SHAKE128"),
        (43, 48, "HashSLH-DSA-SHAKE-192s-with-SHAKE256"),
        (44, 48, "HashSLH-DSA-SHAKE-192f-with-SHAKE256"),
        (45, 64, "HashSLH-DSA-SHAKE-256s-with-SHAKE256"),
        (46, 64, "HashSLH-DSA-SHAKE-256f-with-SHAKE256"),
    ] {
        let mut der = SAMPLE.to_vec();
        der[14] = id;
        der[1] = 16 + bytes;
        der[16] = 1 + bytes;
        der.resize(18 + usize::from(bytes), 0);
        let key = inspect(&der).unwrap();
        assert_eq!(key.profile.name, expected);
        assert_eq!(key.profile.role, Role::VerifySignature);
        assert_eq!(key.bytes.len(), bytes.into());
    }
}

#[test]
fn trailing_data() {
    let mut b = SAMPLE.to_vec();
    b.push(0);
    assert_eq!(inspect(&b), Err(Error::MalformedDer));
}
#[test]
fn indefinite_length() {
    let mut b = SAMPLE.to_vec();
    b[1] = 128;
    assert_eq!(inspect(&b), Err(Error::MalformedDer));
}
#[test]
fn nonminimal_length() {
    let mut b = SAMPLE.to_vec();
    b.insert(1, 129);
    assert_eq!(inspect(&b), Err(Error::MalformedDer));
}
#[test]
fn parameters_present() {
    for extra in [[5, 0], [4, 0]] {
        let mut b = SAMPLE.to_vec();
        b[1] += 2;
        b[3] += 2;
        b.splice(15..15, extra);
        assert_eq!(inspect(&b), Err(Error::UnexpectedParameters));
    }
}
#[test]
fn unused_bits() {
    let mut b = SAMPLE.to_vec();
    b[17] = 1;
    *b.last_mut().unwrap() &= 0xfe;
    assert_eq!(inspect(&b), Err(Error::UnalignedKey));
}
#[test]
fn bad_bit_count() {
    let mut b = SAMPLE.to_vec();
    b[17] = 8;
    assert_eq!(inspect(&b), Err(Error::MalformedDer));
}
#[test]
fn length_mismatch() {
    for actual in [0, 31, 33] {
        let mut b = SAMPLE.to_vec();
        b[1] = 16 + actual;
        b[16] = 1 + actual;
        b.resize(18 + usize::from(actual), 0);
        assert_eq!(
            inspect(&b),
            Err(Error::WrongLength {
                expected: 32,
                actual: actual.into()
            })
        );
    }
}
#[test]
fn unknown_preserves_oid() {
    let mut b = SAMPLE.to_vec();
    b[14] = 95;
    assert_eq!(
        inspect(&b),
        Err(Error::UnknownOid(
            "2.16.840.1.101.3.4.3.95".parse().unwrap()
        ))
    );
}
#[test]
fn unsupported_prehashed_ml_dsa() {
    for id in 32..=34 {
        let mut b = SAMPLE.to_vec();
        b[14] = id;
        assert_eq!(
            inspect(&b),
            Err(Error::UnsupportedOid(
                format!("2.16.840.1.101.3.4.3.{id}").parse().unwrap()
            ))
        );
    }
}
#[test]
fn ed25519_is_classical() {
    let mut b = vec![0x30, 42, 0x30, 5, 6, 3, 43, 101, 112, 3, 33, 0];
    b.extend_from_slice(&[0; 32]);
    let err = inspect(&b).unwrap_err();
    assert_eq!(err, Error::UnsupportedOid("1.3.101.112".parse().unwrap()));
    assert!(err.to_string().contains("1.3.101.112"));
}
#[test]
fn size_does_not_override_identifier() {
    let mut b = SAMPLE.to_vec();
    b[14] = 17;
    assert_eq!(
        inspect(&b),
        Err(Error::WrongLength {
            expected: 1312,
            actual: 32
        })
    );
}
#[test]
fn display_is_nonempty() {
    for err in [
        Error::MalformedDer,
        Error::UnknownOid("1.2.3".parse().unwrap()),
        Error::UnalignedKey,
        Error::UnexpectedParameters,
        Error::WrongLength {
            expected: 100,
            actual: 12,
        },
    ] {
        assert!(!err.to_string().is_empty())
    }
}
