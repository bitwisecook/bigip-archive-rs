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
    ConfigMember, MemberScope, PassphraseProvider, UcsError, UcsFileEntry, config_members,
    decrypt_if_encrypted, is_pgp_bytes, is_ucs_bytes, list_ucs_members, read_ucs_member,
    ucs_archive_to_scf, ucs_to_scf,
};
