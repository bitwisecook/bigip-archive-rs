// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::io::Write as _;

use super::*;

/// A gzip-tar file with the given files.
fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, bytes) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, path, *bytes).unwrap();
    }
    let tar = builder.into_inner().unwrap();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&tar).unwrap();
    gzip.finish().unwrap()
}

const UCS: &[(&str, &[u8])] = &[
    ("config/ucs_version", b"21.1.0.4\n"),
    ("config/bigip_script.conf", b"cli script /Common/s { }\n"),
    ("config/bigip_user.conf", b"auth user admin { }\n"),
    ("config/bigip.conf", b"ltm pool /Common/p { }\n"),
    ("config/bigip_base.conf", b"net vlan /Common/v { }\n"),
    (
        "config/profile_base.conf",
        b"ltm profile tcp /Common/tcp { }\n",
    ),
    (
        "config/partitions/Tenant/bigip.conf",
        b"ltm pool /Tenant/q { }\n",
    ),
    (
        "config/partitions/Tenant/bigip_base.conf",
        b"net self /Tenant/s { }\n",
    ),
    (
        "config/partitions/Tenant/extra.conf",
        b"ltm node /Tenant/n { }\n",
    ),
    ("config/ntp.conf", b"server 192.0.2.1\n"),
    ("config/notconfig.txt", b"not configuration\n"),
    (
        "var/tmp/filestore_temp/files_d/Common_d/certificate_d/:Common:www.crt_1_1",
        b"-----BEGIN CERTIFICATE-----\n",
    ),
    (
        "var/tmp/filestore_temp/files_d/Tenant_d/certificate_key_d/:Tenant:www.key_2_1",
        b"-----BEGIN PRIVATE KEY-----\n",
    ),
    ("._config/bigip.conf", b"\0\0"),
];

#[test]
fn a_saved_configuration_is_one_file_of_common() {
    let set = open(b"ltm pool /Common/p { }\n", &Options::default()).unwrap();
    assert_eq!(set.format, Format::Scf);
    assert!(!set.encrypted);
    assert_eq!(set.sha256.len(), 64);
    assert_eq!(set.text(), "ltm pool /Common/p { }\n");
    let [file] = set.files.as_slice() else {
        panic!()
    };
    assert_eq!(
        (file.scope, file.partition.as_str()),
        (Scope::Partition, "Common")
    );
    assert_eq!(file.sha256, set.sha256);
}

#[test]
fn each_file_of_a_ucs_keeps_its_scope_in_load_order() {
    let set = open(&archive(UCS), &Options::default()).unwrap();
    assert_eq!(set.format, Format::Ucs);
    let found: Vec<_> = set
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.scope, file.partition.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("config/profile_base.conf", Scope::Definitions, "Common"),
            ("config/bigip_base.conf", Scope::Base, "Common"),
            ("config/bigip.conf", Scope::Partition, "Common"),
            ("config/bigip_user.conf", Scope::User, "Common"),
            (
                "config/partitions/Tenant/bigip_base.conf",
                Scope::Base,
                "Tenant"
            ),
            (
                "config/partitions/Tenant/bigip.conf",
                Scope::Partition,
                "Tenant"
            ),
            (
                "config/partitions/Tenant/extra.conf",
                Scope::Partition,
                "Tenant"
            ),
            ("config/bigip_script.conf", Scope::Scripts, "Common"),
            (
                "var/tmp/filestore_temp/files_d/Common_d/certificate_d/:Common:www.crt_1_1",
                Scope::Certificate,
                "Common"
            ),
            (
                "var/tmp/filestore_temp/files_d/Tenant_d/certificate_key_d/:Tenant:www.key_2_1",
                Scope::Key,
                "Tenant"
            ),
        ]
    );
}

#[test]
fn the_text_is_the_scf_of_the_older_function() {
    let bytes = archive(UCS);
    let set = open(&bytes, &Options::default()).unwrap();
    assert_eq!(set.text(), crate::ucs::ucs_to_scf(&bytes, false).unwrap());
}

#[test]
fn a_key_file_gives_its_digest_and_never_its_bytes() {
    let set = open(&archive(UCS), &Options::default()).unwrap();
    let key = set.scope(Scope::Key).next().unwrap();
    assert_eq!(key.bytes(), None);
    assert_eq!(key.text(), None);
    assert_eq!(key.size, 28);
    assert_eq!(key.sha256, digest(b"-----BEGIN PRIVATE KEY-----\n"));
    let certificate = set.scope(Scope::Certificate).next().unwrap();
    assert_eq!(
        certificate.bytes(),
        Some(&b"-----BEGIN CERTIFICATE-----\n"[..])
    );
    assert!(!set.text().contains("BEGIN"));
    assert!(!format!("{set:?}").contains("ltm pool"));
}

#[test]
fn an_archive_without_a_ucs_version_is_a_qkview() {
    let set = open(&archive(&UCS[1..]), &Options::default()).unwrap();
    assert_eq!(set.format, Format::Qkview);
    let hinted = Options {
        format: Some(Format::Ucs),
        ..Options::default()
    };
    assert_eq!(
        open(&archive(&UCS[1..]), &hinted).unwrap().format,
        Format::Ucs
    );
}

#[test]
fn a_format_that_does_not_agree_is_refused() {
    let expect = |format| Options {
        format: Some(format),
        ..Options::default()
    };
    assert!(matches!(
        open(&archive(UCS), &expect(Format::Scf)),
        Err(Error::Format(Format::Scf))
    ));
    assert!(matches!(
        open(b"ltm pool /Common/p { }\n", &expect(Format::Ucs)),
        Err(Error::Format(Format::Ucs))
    ));
}

#[test]
fn each_limit_refuses_an_archive_over_it() {
    let bytes = archive(UCS);
    let limited = |limits: Limits| {
        open(
            &bytes,
            &Options {
                limits,
                ..Options::default()
            },
        )
        .unwrap_err()
        .to_string()
    };
    let limits = Limits::default();
    let input = limited(Limits {
        input: 10,
        ..limits
    });
    assert_eq!(input, "the archive is over its input limit");
    let config = limited(Limits {
        config: 40,
        ..limits
    });
    assert_eq!(config, "the archive is over its configuration limit");
    let file = limited(Limits { file: 10, ..limits });
    assert_eq!(file, "the archive is over its file limit");
    let expanded = limited(Limits {
        expanded: 1024,
        ..limits
    });
    assert!(
        expanded.contains("limit") || expanded.contains("not valid"),
        "{expanded}"
    );
    let scf = open(
        b"ltm pool /Common/p { }\n",
        &Options {
            limits: Limits { scf: 4, ..limits },
            ..Options::default()
        },
    );
    assert!(matches!(scf, Err(Error::Limit("configuration"))));
}

#[test]
fn the_limit_after_decompression_follows_the_size_of_the_archive() {
    let limits = Limits::default();
    let mib = 1024 * 1024;
    assert!(limits.input > 274 * mib);
    assert_eq!(limits.expanded_for(1024), 512 * mib);
    assert_eq!(limits.expanded_for(274 << 20), 274 * 32 * mib);
    assert_eq!(limits.expanded_for(2 << 30), limits.expanded);
    let low = Limits {
        expanded: 1024,
        ..limits
    };
    assert_eq!(low.expanded_for(274 << 20), 1024);
}

#[test]
fn a_small_archive_that_grows_too_much_is_refused() {
    let mut bytes = archive(UCS);
    let zeros = vec![0; 1 << 20];
    let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut packed, &zeros).unwrap();
    let packed = packed.finish().unwrap();
    for _ in 0..512 {
        bytes.extend_from_slice(&packed);
    }
    let refused = open(&bytes, &Options::default()).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the archive is over its expanded limit"
    );
}

#[test]
fn an_archive_that_is_not_complete_or_clear_is_refused() {
    let duplicate = archive(&[
        ("config/bigip.conf", b"a\n"),
        ("./config/bigip.conf", b"b\n"),
    ]);
    assert!(matches!(
        open(&duplicate, &Options::default()),
        Err(Error::Duplicate(path)) if path == "config/bigip.conf"
    ));
    let latin = archive(&[("config/bigip.conf", b"ltm pool /Common/caf\xe9 { }\n")]);
    assert!(matches!(
        open(&latin, &Options::default()),
        Err(Error::Encoding(_))
    ));
    let empty = archive(&[("config/ntp.conf", b"server 192.0.2.1\n")]);
    assert!(matches!(
        open(&empty, &Options::default()),
        Err(Error::Empty)
    ));
    let truncated = archive(UCS);
    let truncated = &truncated[..truncated.len() / 2];
    assert!(matches!(
        open(truncated, &Options::default()),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        open(b"\xff\xfe", &Options::default()),
        Err(Error::Encoding(_))
    ));
}

#[test]
fn an_encrypted_archive_needs_a_passphrase() {
    let bytes = [0x8C, 0x0D, 0x04, 0x09];
    assert!(matches!(
        open(&bytes, &Options::default()),
        Err(Error::Encrypted)
    ));
    let refuse = || Err(crate::UcsError("no passphrase here".into()));
    let options = Options {
        passphrase: Some(&refuse),
        ..Options::default()
    };
    assert!(matches!(open(&bytes, &options), Err(Error::Decrypt(_))));
}

#[cfg(feature = "keys")]
#[test]
fn a_key_file_gives_its_public_key_and_never_its_bytes() {
    let path = "var/tmp/filestore_temp/files_d/Common_d/certificate_key_d/:Common:www.key_1_1";
    let key = include_bytes!("../../tests/keys/p256.key");
    let files = [UCS, &[(path, key)]].concat();
    let set = open(&archive(&files), &Options::default()).unwrap();
    let file = set.files.iter().find(|file| file.path == path).unwrap();
    let public = file.public_key().unwrap().unwrap();
    assert_eq!(public.der(), include_bytes!("../../tests/keys/p256.spki"));
    assert_eq!(file.bytes(), None);
    let config = set.scope(Scope::Partition).next().unwrap();
    assert!(config.public_key().is_none());
}

#[test]
fn the_database_variables_are_not_configuration_text() {
    let mut files = UCS.to_vec();
    files.extend([
        ("config/BigDB.dat", &b"[Lab.Mode]\nvalue=hunter2\n"[..]),
        ("config/.diffVersions/config/BigDB.dat/BigDB.dat", b"old"),
        ("defaults/BigDB.dat.virtual", b"# About it.\n[Lab.Mode]\n"),
    ]);
    let set = open(&archive(&files), &Options::default()).unwrap();
    let bytes = |scope| {
        let found: Vec<_> = set.scope(scope).map(|file| file.bytes().unwrap()).collect();
        found.concat()
    };
    assert_eq!(bytes(Scope::Variables), b"[Lab.Mode]\nvalue=hunter2\n");
    let defaults = bytes(Scope::VariableDefaults);
    assert_eq!(defaults, b"# About it.\n[Lab.Mode]\n");
    assert!(!set.text().contains("Lab.Mode"));
    assert!(!format!("{set:?}").contains("hunter2"));
}
