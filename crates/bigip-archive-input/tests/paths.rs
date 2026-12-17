// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::path::PathBuf;

use bigip_archive_input::{PassphraseOptions, read_path, resolve_passphrase};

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

fn no_passphrase() -> PassphraseOptions {
    PassphraseOptions {
        explicit: None,
        env_var: String::new(),
        allow_prompt: false,
        ..PassphraseOptions::default()
    }
}

fn with_passphrase() -> PassphraseOptions {
    PassphraseOptions {
        explicit: Some(passphrase()),
        ..PassphraseOptions::default()
    }
}

#[test]
fn read_path_extracts_plain_ucs_file() {
    let path = fixtures().join("sample.ucs");
    let (_uri, source) = read_path(path.to_str().unwrap(), false, &no_passphrase()).unwrap();
    assert_eq!(source, read_text("sample.scf.golden"));
}

#[test]
fn read_path_extracts_encrypted_ucs_file() {
    let path = fixtures().join("sample-encrypted.ucs");
    let (_uri, source) = read_path(path.to_str().unwrap(), false, &with_passphrase()).unwrap();
    assert_eq!(source, read_text("sample.scf.golden"));
}

// Passphrase resolution order (explicit → env → prompt → error)

// The `Result` is required to match the `PassphraseOptions::prompt` fn-pointer
// type, so the always-`Ok` wrap is intentional.
#[allow(clippy::unnecessary_wraps)]
fn prompt_sentinel() -> Result<String, String> {
    Ok("FROM_PROMPT".to_owned())
}

#[test]
fn env_var_takes_precedence_over_prompt() {
    // Even with a TTY-style prompt wired in, a set env var wins and the prompt
    // is never consulted. `temp_env` scopes the env mutation (and serialises it
    // against other env-touching tests) so the crate stays unsafe-free.
    temp_env::with_var("F5_UCS_PRECEDENCE_TEST", Some("FROM_ENV"), || {
        let opts = PassphraseOptions {
            explicit: None,
            env_var: "F5_UCS_PRECEDENCE_TEST".to_owned(),
            allow_prompt: true,
            prompt: Some(prompt_sentinel),
        };
        assert_eq!(
            resolve_passphrase(&opts).expect("env passphrase"),
            "FROM_ENV"
        );
    });
}

#[test]
fn prompt_used_only_when_env_absent() {
    let opts = PassphraseOptions {
        explicit: None,
        env_var: "F5_UCS_UNSET_FOR_PROMPT_TEST".to_owned(),
        allow_prompt: true,
        prompt: Some(prompt_sentinel),
    };
    assert_eq!(
        resolve_passphrase(&opts).expect("prompt passphrase"),
        "FROM_PROMPT"
    );
}

#[test]
fn prompt_skipped_when_disabled() {
    let opts = PassphraseOptions {
        explicit: None,
        env_var: "F5_UCS_UNSET_FOR_DISABLED_TEST".to_owned(),
        allow_prompt: false,
        prompt: Some(prompt_sentinel),
    };
    assert!(resolve_passphrase(&opts).is_err());
}

#[test]
fn debug_does_not_show_the_passphrase() {
    let options = PassphraseOptions {
        explicit: Some("sentinel-passphrase".to_owned()),
        ..PassphraseOptions::default()
    };
    let text = format!("{options:?}");
    assert!(!text.contains("sentinel"), "{text}");
    assert!(text.contains("hidden"), "{text}");
}
