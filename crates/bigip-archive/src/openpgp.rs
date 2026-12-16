// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Passphrase-protected UCS decoding. The `OpenPGP` implementation handles
//! packet framing, armor, key derivation, decryption, and integrity checking.

use std::io::Read;

use glomar_pgp::composed::{
    DecryptionOptions, Edata, Esk, Message, TheRing, decrypt_session_key_with_password,
};
use glomar_pgp::crypto::sym::SymmetricKeyAlgorithm::{self, AES128, AES192, AES256};
use glomar_pgp::packet::{
    ProtectedDataConfig, SymEncryptedProtectedDataConfig, SymKeyEncryptedSessionKey,
};
use glomar_pgp::types::{Password, Seipdv1ReadMode, StringToKey};

/// The message is malformed, uses an unsupported format, or failed decryption.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct OpenPgpError(pub String);

/// Decrypt a passphrase-encrypted `OpenPGP` message and return its literal data.
///
/// BIG-IP uses a version 4 symmetric session key and integrity-protected
/// version 1 AES encryption. Authentication completes before extracting the
/// literal packet, including when it sits inside compressed packets.
pub fn decrypt_symmetric(data: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, OpenPgpError> {
    let message = if data.trim_ascii_start().starts_with(b"-----BEGIN PGP") {
        Message::from_armor(data.trim_ascii_start()).map(|(message, _)| message)
    } else {
        Message::from_bytes(data)
    }
    .map_err(|error| OpenPgpError(format!("malformed OpenPGP message: {error}")))?;

    let Message::Encrypted { esk, edata, .. } = &message else {
        return Err(OpenPgpError("expected an encrypted OpenPGP message".into()));
    };
    if !matches!(
        edata,
        Edata::SymEncryptedProtectedData { reader }
            if matches!(reader.config(), ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V1))
    ) {
        return Err(OpenPgpError(
            "encrypted UCS requires an integrity-protected OpenPGP v1 data packet".into(),
        ));
    }
    if esk
        .iter()
        .any(|key| matches!(key, Esk::PublicKeyEncryptedSessionKey(_)))
    {
        return Err(OpenPgpError(
            "public-key encrypted message cannot be decrypted with a passphrase".into(),
        ));
    }
    let Some(Esk::SymKeyEncryptedSessionKey(
        packet @ SymKeyEncryptedSessionKey::V4 {
            sym_algorithm,
            s2k:
                StringToKey::Simple { .. }
                | StringToKey::Salted { .. }
                | StringToKey::IteratedAndSalted { .. },
            ..
        },
    )) = esk.last()
    else {
        return Err(OpenPgpError(
            "missing or unsupported passphrase session key packet".into(),
        ));
    };
    if !is_aes(*sym_algorithm) {
        return Err(OpenPgpError(
            "encrypted UCS requires an AES session key".into(),
        ));
    }

    let decryption_error = || OpenPgpError("incorrect passphrase or corrupt encrypted UCS".into());
    let session_key = decrypt_session_key_with_password(packet, &Password::from(passphrase))
        .map_err(|_| decryption_error())?;
    if !session_key.sym_algorithm().is_some_and(is_aes) {
        return Err(decryption_error());
    }
    let ring = TheRing {
        session_keys: vec![session_key],
        // The ciphertext cannot be longer than the original binary or armored
        // input. Verify the complete MDC before reading any decrypted packets.
        decrypt_options: DecryptionOptions::new().set_seipdv1_read_mode(
            Seipdv1ReadMode::CheckFirst {
                max_message_size: data.len(),
            },
        ),
        ..TheRing::default()
    };
    let (message, _) = message
        .decrypt_the_ring(ring, true)
        .map_err(|_| decryption_error())?;
    extract_literal(message)
}

const fn is_aes(algorithm: SymmetricKeyAlgorithm) -> bool {
    matches!(algorithm, AES128 | AES192 | AES256)
}

fn extract_literal(mut message: Message<'_>) -> Result<Vec<u8>, OpenPgpError> {
    loop {
        message = match message {
            Message::Compressed { .. } => message
                .decompress()
                .map_err(|error| OpenPgpError(format!("OpenPGP decompression failed: {error}")))?,
            Message::Literal { mut reader, .. } => {
                let mut payload = Vec::new();
                reader.read_to_end(&mut payload).map_err(|error| {
                    OpenPgpError(format!("could not read OpenPGP literal data: {error}"))
                })?;
                return Ok(payload);
            }
            _ => {
                return Err(OpenPgpError(
                    "expected OpenPGP literal data after decryption".into(),
                ));
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested_packets(levels: usize) -> Vec<u8> {
        let mut packets = vec![0xcb, 11, b'b', 0, 0, 0, 0, 0];
        packets.extend_from_slice(b"hello");
        for _ in 0..levels {
            // New-format compressed packet, a one-byte length, and the
            // uncompressed algorithm marker. The test only needs small bodies.
            let mut outer = vec![0xc8, u8::try_from(packets.len() + 1).unwrap(), 0];
            outer.extend(packets);
            packets = outer;
        }
        packets
    }

    #[test]
    fn nested_compression_is_bounded() {
        let allowed = nested_packets(3);
        assert_eq!(
            extract_literal(Message::from_bytes(allowed.as_slice()).unwrap()).unwrap(),
            b"hello",
        );
        let excessive = nested_packets(32);
        assert!(extract_literal(Message::from_bytes(excessive.as_slice()).unwrap()).is_err());
    }
}
