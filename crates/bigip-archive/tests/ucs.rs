// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Differential tests for UCS handling against the captured reference.
//!
//! Fixtures are captured once (a plain UCS, an encrypted UCS produced by
//! `gpg --symmetric`, and the golden SCF text from `ucs_to_scf`). The tests
//! themselves are self-contained — no external reference, no gpg —
//! so they run under plain `cargo test`.

use std::path::PathBuf;

use bigip_archive::decrypt_symmetric;
use bigip_archive::ucs::{is_pgp_bytes, is_ucs_bytes, ucs_archive_to_scf, ucs_to_scf};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(fixtures().join(name)).expect("read fixture")
}

fn read_text(name: &str) -> String {
    String::from_utf8(read(name)).expect("utf-8 fixture")
}

fn passphrase() -> String {
    read_text("sample.passphrase")
}

#[test]
fn detects_plain_and_encrypted_magic() {
    let plain = read("sample.ucs");
    let enc = read("sample-encrypted.ucs");
    assert!(is_ucs_bytes(&plain) && !is_pgp_bytes(&plain));
    assert!(is_pgp_bytes(&enc) && !is_ucs_bytes(&enc));
    // F5 encrypted UCS starts with a SKESK packet (tag 3 → 0x8C).
    assert_eq!(enc[0], 0x8C);
}

#[test]
fn plain_ucs_to_scf() {
    let plain = read("sample.ucs");
    assert_eq!(
        ucs_to_scf(&plain, false).unwrap(),
        read_text("sample.scf.golden")
    );
    assert_eq!(
        ucs_to_scf(&plain, true).unwrap(),
        read_text("sample.extras.scf.golden")
    );
}

#[test]
fn pure_rust_decrypt_round_trips_gpg_output() {
    // The Rust OpenPGP decryptor reproduces the gpg-produced ciphertext's
    // plaintext exactly — same bytes as the committed plain UCS.
    let enc = read("sample-encrypted.ucs");
    let plain = read("sample.ucs");
    let got = decrypt_symmetric(&enc, passphrase().as_bytes()).expect("decrypt");
    assert_eq!(got, plain, "decrypted bytes differ from the plain UCS");
}

#[test]
fn encrypted_ucs_to_scf() {
    let enc = read("sample-encrypted.ucs");
    let provider = || Ok(passphrase());
    let scf = ucs_archive_to_scf(&enc, &provider, false, "sample-encrypted.ucs").unwrap();
    assert_eq!(scf, read_text("sample.scf.golden"));
}

#[test]
fn pure_rust_decrypt_handles_aes256_uncompressed() {
    // AES-256 session key (32 bytes) + no inner compression (algo 0) — the
    // other ends of the cipher / decompress dispatch.
    let enc = read("sample-aes256.ucs");
    let plain = read("sample.ucs");
    let got = decrypt_symmetric(&enc, passphrase().as_bytes()).expect("decrypt aes256");
    assert_eq!(got, plain);
}

#[test]
fn wrong_passphrase_is_rejected() {
    let enc = read("sample-encrypted.ucs");
    let err = decrypt_symmetric(&enc, b"not the passphrase").unwrap_err();
    // The quick-check or MDC catches a bad passphrase before any plaintext.
    let msg = err.to_string();
    assert!(
        msg.contains("passphrase") || msg.contains("integrity"),
        "unexpected error: {msg}"
    );
}

#[test]
fn armored_openpgp_extracts_the_same_archive() {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

    let encrypted = read("sample-encrypted.ucs");
    let passphrase = passphrase();
    for engine in [STANDARD, STANDARD_NO_PAD] {
        let payload = engine.encode(&encrypted);
        let armored =
            format!("-----BEGIN PGP MESSAGE-----\n\n{payload}\n-----END PGP MESSAGE-----\n");
        assert_eq!(
            decrypt_symmetric(armored.as_bytes(), passphrase.as_bytes()).unwrap(),
            read("sample.ucs")
        );
    }
}

#[test]
fn encrypted_archive_rejects_an_invalid_integrity_trailer() {
    let mut encrypted = read("sample-encrypted.ucs");
    *encrypted.last_mut().expect("encrypted fixture") ^= 1;
    assert!(decrypt_symmetric(&encrypted, passphrase().as_bytes()).is_err());
}

fn original_member_archive(members: &[(&str, &[u8])]) -> Vec<u8> {
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut archive = tar::Builder::new(gzip);
    for (name, bytes) in members {
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(bytes.len()).unwrap());
        header.set_mode(0o644);
        header.set_cksum();
        archive.append_data(&mut header, name, *bytes).unwrap();
    }
    archive.into_inner().unwrap().finish().unwrap()
}

#[test]
fn original_selected_archive_members_control_source_fidelity() {
    use bigip_archive::ucs_to_scf_source;
    let invalid = b"ltm pool /Common/\xff { }\n";
    let replacement = "ltm pool /Common/\u{fffd} { }\n".as_bytes();
    let source = ucs_to_scf_source(
        &original_member_archive(&[("config/bigip.conf", invalid)]),
        false,
    )
    .unwrap();
    assert!(source.text().contains('\u{fffd}'));
    assert!(
        source
            .require_faithful()
            .unwrap_err()
            .to_string()
            .contains("config/bigip.conf")
    );
    let literal = ucs_to_scf_source(
        &original_member_archive(&[("config/bigip.conf", replacement)]),
        false,
    )
    .unwrap();
    assert_eq!(source.text(), literal.text());
    literal.require_faithful().unwrap();
    let selected = original_member_archive(&[
        ("config/bigip.conf", invalid),
        ("config/bigip.conf", replacement),
        ("config/unselected.conf", invalid),
    ]);
    ucs_to_scf_source(&selected, false)
        .unwrap()
        .require_faithful()
        .unwrap();
    assert!(
        ucs_to_scf_source(&selected, true)
            .unwrap()
            .require_faithful()
            .is_err()
    );
}

#[test]
fn archive_path_preview_collisions_cannot_certify_source_selection() {
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut archive = tar::Builder::new(gzip);
    let bytes = b"ltm pool /Common/p { }\n";
    for name in [
        b"config/partitions/\xff/bigip.conf".as_slice(),
        "config/partitions/\u{fffd}/bigip.conf".as_bytes(),
    ] {
        let mut header = tar::Header::new_gnu();
        header.as_mut_bytes()[..name.len()].copy_from_slice(name);
        header.set_size(u64::try_from(bytes.len()).unwrap());
        header.set_mode(0o644);
        header.set_cksum();
        archive.append(&header, bytes.as_slice()).unwrap();
    }
    let archive = archive.into_inner().unwrap().finish().unwrap();
    let source = bigip_archive::ucs_to_scf_source(&archive, false).unwrap();
    assert!(source.text().contains("/Common/p"));
    assert!(
        source
            .require_faithful()
            .unwrap_err()
            .to_string()
            .contains("member path")
    );
}

#[test]
fn selected_member_sources_keep_first_match_bytes_and_completed_absence_separate() {
    use bigip_archive::{find_ucs_member_source, read_ucs_member_source};
    let archive =
        original_member_archive(&[("etc/donor", b"\xff"), ("etc/donor", "\u{fffd}".as_bytes())]);
    let source =
        read_ucs_member_source(&archive, "etc/donor", &|| Ok(String::new()), "fixture").unwrap();
    assert_eq!(source.path(), "etc/donor");
    assert_eq!(source.bytes(), b"\xff");
    assert!(source.require_faithful().is_err());
    assert!(
        find_ucs_member_source(&archive, "absent", &|| Ok(String::new()), "fixture")
            .unwrap()
            .is_none()
    );
    assert!(
        find_ucs_member_source(
            b"invalid archive",
            "absent",
            &|| Ok(String::new()),
            "fixture"
        )
        .is_err()
    );
    let archive =
        original_member_archive(&[("etc/donor", "\u{fffd}".as_bytes()), ("etc/donor", b"\xff")]);
    read_ucs_member_source(&archive, "etc/donor", &|| Ok(String::new()), "fixture")
        .unwrap()
        .require_faithful()
        .unwrap();
}

#[test]
fn archive_inventory_reporting_labels_cannot_replace_original_path_owners() {
    use bigip_archive::{MemberScope, list_ucs_members};
    let archive = original_member_archive(&[("etc/donor", b"content")]);
    let mut entries = list_ucs_members(
        &archive,
        &|| Ok(String::new()),
        "fixture",
        MemberScope::FullTree,
    )
    .unwrap();
    entries[0].require_faithful_path().unwrap();
    entries[0].path = "etc/other".to_owned();
    assert!(entries[0].require_faithful_path().is_err());
}
