// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Read BIG-IP configuration members and extract SCF text from archive bytes.
//!
//! [`open()`] opens every format, and gives each file with its scope.

#![forbid(unsafe_code)]

pub mod open;
pub mod openpgp;
#[cfg(feature = "keys")]
pub mod public_key;
pub mod ucs;

pub use open::{ConfigSet, open};
pub use openpgp::{OpenPgpError, decrypt_symmetric};
pub use ucs::{
    ConfigMember, MemberScope, PassphraseProvider, UcsError, UcsFileEntry, UcsMemberSource,
    UcsScfSource, config_members, decrypt_if_encrypted, find_exact_ucs_member_source,
    find_ucs_member_source, is_pgp_bytes, is_ucs_bytes, list_ucs_members, read_ucs_member,
    read_ucs_member_source, ucs_archive_to_scf, ucs_archive_to_scf_source, ucs_to_scf,
    ucs_to_scf_source,
};
