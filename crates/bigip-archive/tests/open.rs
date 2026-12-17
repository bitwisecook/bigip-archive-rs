// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! `open` on the captured fixtures: a plain UCS, and the same UCS encrypted
//! two ways.

use std::path::PathBuf;

use bigip_archive::{
    UcsError,
    open::{Format, Options, Scope, open},
};

fn read(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    std::fs::read(path.join(name)).expect("read fixture")
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the provider of a passphrase can fail"
)]
fn passphrase() -> Result<String, UcsError> {
    Ok(String::from_utf8(read("sample.passphrase")).expect("utf-8 passphrase"))
}

#[test]
fn the_text_of_a_ucs_is_the_golden_scf() {
    let set = open(&read("sample.ucs"), &Options::default()).unwrap();
    assert!(!set.encrypted);
    assert_eq!(
        set.text(),
        String::from_utf8(read("sample.scf.golden")).unwrap()
    );
    let scopes: Vec<_> = set.files.iter().map(|file| file.scope).collect();
    assert_eq!(scopes, [Scope::Base, Scope::Partition, Scope::User]);
}

#[test]
fn an_encrypted_ucs_opens_to_the_same_files() {
    let plain = open(&read("sample.ucs"), &Options::default()).unwrap();
    for name in ["sample-encrypted.ucs", "sample-aes256.ucs"] {
        let options = Options {
            format: Some(Format::Ucs),
            passphrase: Some(&passphrase),
            ..Options::default()
        };
        let set = open(&read(name), &options).unwrap();
        assert!(set.encrypted, "{name}");
        assert_eq!(set.format, Format::Ucs);
        assert_eq!(set.files, plain.files, "{name}");
        assert_ne!(set.sha256, plain.sha256);
    }
}

#[test]
fn a_wrong_passphrase_is_a_decrypt_error() {
    let wrong = || Ok("not the passphrase".to_owned());
    let options = Options {
        passphrase: Some(&wrong),
        ..Options::default()
    };
    let error = open(&read("sample-encrypted.ucs"), &options).unwrap_err();
    assert!(
        matches!(error, bigip_archive::open::Error::Decrypt(_)),
        "{error}"
    );
}
