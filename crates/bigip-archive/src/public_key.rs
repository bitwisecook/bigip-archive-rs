// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The public key of a private key file and of a certificate, in one form, so
//! that a program can compare the two.
//!
//! The private key stays in this module: no value or error has a part of it.

use std::fmt;

use pkcs8::{
    ObjectIdentifier, PrivateKeyInfoRef, SecretDocument, SubjectPublicKeyInfoRef,
    der::{
        Decode, Encode,
        asn1::{AnyRef, BitStringRef},
    },
    spki::AlgorithmIdentifierRef,
};
use sha2::{Digest, Sha256};

const EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

/// A public key as a DER `SubjectPublicKeyInfo`. Two keys are equal only if they
/// are the same key.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// The DER bytes, as `openssl pkey -pubout -outform DER` writes them.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.0
    }

    /// The SHA-256 digest of the DER bytes.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublicKey(")?;
        for byte in self.sha256() {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str(")")
    }
}

/// The reason that a public key is not known.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A passphrase protects the private key.
    #[error("the key has a passphrase")]
    Encrypted,
    /// This library does not know the algorithm or the curve.
    #[error("the key algorithm {0} is not supported")]
    Algorithm(String),
    /// The file is not a private key in PEM form.
    #[error("the file is not a PEM private key")]
    Invalid,
}

fn invalid<E>(_: E) -> Error {
    Error::Invalid
}

/// The public key of a PEM private key: PKCS #8, PKCS #1 or SEC 1.
///
/// # Errors
/// A key with a passphrase, or a key that this library cannot read.
pub fn of_private_key(pem: &[u8]) -> Result<PublicKey, Error> {
    const END: &str = "PRIVATE KEY-----";
    let text = std::str::from_utf8(pem).map_err(invalid)?;
    // An EC key can have a block with its parameters before it.
    let first = text.find(END).ok_or(Error::Invalid)?;
    let start = text[..first].rfind("-----BEGIN ").ok_or(Error::Invalid)?;
    let label = text[start + "-----BEGIN ".len()..first].trim_end();
    let body = first + END.len();
    let end = text[body..].find(END).ok_or(Error::Invalid)? + body + END.len();
    let block = &text[start..end];
    if label == "ENCRYPTED" || block.contains("Proc-Type: 4,ENCRYPTED") {
        return Err(Error::Encrypted);
    }
    let (_, key) = SecretDocument::from_pem(block).map_err(invalid)?;
    match label {
        "" => pkcs8(&key.decode_msg().map_err(invalid)?),
        "RSA" => rsa(key.as_bytes()),
        "EC" => ec(key.as_bytes(), None),
        other => Err(Error::Algorithm(other.to_owned())),
    }
}

/// The public key of a certificate, from its DER `SubjectPublicKeyInfo`.
///
/// # Errors
/// Bytes that are not a public key, or a point that is not on its curve.
pub fn of_certificate(spki: &[u8]) -> Result<PublicKey, Error> {
    let info = SubjectPublicKeyInfoRef::from_der(spki).map_err(invalid)?;
    let key = info.subject_public_key.as_bytes().ok_or(Error::Invalid)?;
    match info.algorithm.oid {
        pkcs1::ALGORITHM_OID => rsa_public(key),
        EC => {
            let curve = info.algorithm.parameters_oid().map_err(invalid)?;
            ec_public(curve, &point(curve, key)?)
        }
        _ => Ok(PublicKey(spki.to_vec())),
    }
}

fn pkcs8(key: &PrivateKeyInfoRef<'_>) -> Result<PublicKey, Error> {
    match key.algorithm.oid {
        pkcs1::ALGORITHM_OID => rsa(key.private_key.as_bytes()),
        EC => {
            let curve = key.algorithm.parameters_oid().map_err(invalid)?;
            ec(key.private_key.as_bytes(), Some(curve))
        }
        other => Err(Error::Algorithm(other.to_string())),
    }
}

fn rsa(key: &[u8]) -> Result<PublicKey, Error> {
    let key = pkcs1::RsaPrivateKeyRef::from_der(key).map_err(invalid)?;
    rsa_public(&key.public_key().to_der().map_err(invalid)?)
}

fn rsa_public(key: &[u8]) -> Result<PublicKey, Error> {
    info(pkcs1::ALGORITHM_ID, key)
}

/// The key gives the number, and the point is calculated from it. The file can
/// also have the point, but nothing proves that one.
fn ec(key: &[u8], curve: Option<ObjectIdentifier>) -> Result<PublicKey, Error> {
    let key = sec1::EcPrivateKey::from_der(key).map_err(invalid)?;
    let named = key.parameters.and_then(sec1::EcParameters::named_curve);
    let curve = curve.or(named).ok_or(Error::Invalid)?;
    let number = key.private_key;
    let point = match curve {
        P256 => p256::SecretKey::from_slice(number)
            .map(|key| key.public_key().to_sec1_bytes())
            .map_err(invalid)?,
        P384 => p384::SecretKey::from_slice(number)
            .map(|key| key.public_key().to_sec1_bytes())
            .map_err(invalid)?,
        P521 => p521::SecretKey::from_slice(number)
            .map(|key| key.public_key().to_sec1_bytes())
            .map_err(invalid)?,
        other => return Err(Error::Algorithm(other.to_string())),
    };
    ec_public(curve, &point)
}

/// The point without compression. A curve that is not in the list keeps the bytes
/// of the certificate, because no private key of this module has that curve.
fn point(curve: ObjectIdentifier, key: &[u8]) -> Result<Box<[u8]>, Error> {
    Ok(match curve {
        P256 => p256::PublicKey::from_sec1_bytes(key)
            .map_err(invalid)?
            .to_sec1_bytes(),
        P384 => p384::PublicKey::from_sec1_bytes(key)
            .map_err(invalid)?
            .to_sec1_bytes(),
        P521 => p521::PublicKey::from_sec1_bytes(key)
            .map_err(invalid)?
            .to_sec1_bytes(),
        _ => key.into(),
    })
}

fn ec_public(curve: ObjectIdentifier, point: &[u8]) -> Result<PublicKey, Error> {
    let algorithm = AlgorithmIdentifierRef {
        oid: EC,
        parameters: Some(AnyRef::from(&curve)),
    };
    info(algorithm, point)
}

fn info(algorithm: AlgorithmIdentifierRef<'_>, key: &[u8]) -> Result<PublicKey, Error> {
    let info = SubjectPublicKeyInfoRef {
        algorithm,
        subject_public_key: BitStringRef::from_bytes(key).map_err(invalid)?,
    };
    info.to_der().map(PublicKey).map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! key {
        ($name:literal) => {
            include_bytes!(concat!("../tests/keys/", $name))
        };
    }

    #[test]
    fn a_private_key_gives_the_public_key_that_openssl_gives() {
        for (private, public) in [
            (&key!("rsa.key")[..], &key!("rsa.spki")[..]),
            (key!("rsa-pkcs1.key"), key!("rsa.spki")),
            (key!("p256.key"), key!("p256.spki")),
            (key!("p256-pkcs8.key"), key!("p256.spki")),
            (key!("p384.key"), key!("p384.spki")),
            (key!("p521.key"), key!("p521.spki")),
        ] {
            let found = of_private_key(private).unwrap();
            assert_eq!(found.der(), public);
            assert_eq!(found, of_certificate(public).unwrap());
        }
    }

    #[test]
    fn a_compressed_point_is_the_same_key_and_another_key_is_not() {
        let key = of_private_key(key!("p256.key")).unwrap();
        assert_eq!(key, of_certificate(key!("p256-compressed.spki")).unwrap());
        assert_ne!(key, of_private_key(key!("other.key")).unwrap());
    }

    #[test]
    fn a_key_that_cannot_be_read_gives_the_reason() {
        for encrypted in [&key!("encrypted.key")[..], key!("encrypted-pkcs1.key")] {
            assert_eq!(of_private_key(encrypted), Err(Error::Encrypted));
        }
        for broken in [&b"no key"[..], b"-----BEGIN PRIVATE KEY-----\n"] {
            assert_eq!(of_private_key(broken), Err(Error::Invalid));
        }
        let dsa = b"-----BEGIN DSA PRIVATE KEY-----\nMAA=\n-----END DSA PRIVATE KEY-----\n";
        assert_eq!(of_private_key(dsa), Err(Error::Algorithm("DSA".into())));
    }
}
