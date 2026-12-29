//! Inventory three public fixtures and reject a truncated message.
use pqblocks_spki::{Error, inspect};
fn main() -> Result<(), Error> {
    let keys: &[&[u8]] = &[
        include_bytes!("../tests/fixtures/ML-DSA-44.der"),
        include_bytes!("../tests/fixtures/SLH-DSA-SHA2-128s.der"),
        include_bytes!("../tests/fixtures/ML-KEM-768.der"),
    ];
    for der in keys {
        let key = inspect(der)?;
        println!("{} {} {:?}", key.oid, key.profile.name, key.profile.role);
        assert_eq!(inspect(&der[..der.len() - 1]), Err(Error::MalformedDer));
    }
    Ok(())
}
