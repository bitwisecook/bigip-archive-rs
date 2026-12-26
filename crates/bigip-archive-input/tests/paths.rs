// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::path::PathBuf;

use bigip_archive_input::{
    PassphraseOptions, PathError, read_path, read_source, resolve_passphrase,
};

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
fn strict_archive_path_reads_validate_selected_member_bytes() {
    let dir = std::env::temp_dir().join(format!("f5-ucs-fidelity-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("invalid.ucs");
    std::fs::write(
        &path,
        original_member_archive(&[("config/bigip.conf", b"ltm pool /Common/\xff { }\n")]),
    )
    .unwrap();
    assert!(read_path(path.to_str().unwrap(), false, &no_passphrase()).is_ok());
    assert!(read_path(path.to_str().unwrap(), true, &no_passphrase()).is_err());
    let input = read_source(&path, false, &no_passphrase()).unwrap();
    assert!(input.source.contains('\u{fffd}'));
    assert!(input.require_faithful().is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn native_path_loader_refuses_opaque_name_instead_of_selecting_replacement_sibling() {
    use std::os::unix::ffi::OsStringExt as _;

    let dir =
        std::env::temp_dir().join(format!("bigip-archive-opaque-path-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("create isolated fixture directory");
    let opaque = dir.join(std::ffi::OsString::from_vec(b"report-\xff.conf".to_vec()));
    let replacement = dir.join("report-\u{fffd}.conf");
    let symlink = dir.join("unicode-link.conf");
    std::fs::write(&opaque, "opaque source\n").expect("write opaque path fixture");
    std::fs::write(&replacement, "replacement sibling\n").expect("write Unicode sibling");
    std::os::unix::fs::symlink(&opaque, &symlink).expect("link Unicode name to opaque target");

    let opts = no_passphrase();
    assert!(matches!(
        read_path(&opaque, false, &opts),
        Err(PathError::NonUnicodePath(_))
    ));
    assert_eq!(
        read_path(&replacement, false, &opts).unwrap().1,
        "replacement sibling\n"
    );
    assert!(matches!(
        read_path(&symlink, false, &opts),
        Err(PathError::NonUnicodePath(_))
    ));

    std::fs::remove_dir_all(&dir).expect("remove isolated fixture directory");
}
