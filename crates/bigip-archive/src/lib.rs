// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Read BIG-IP configuration members and extract SCF text from archive bytes.

#![forbid(unsafe_code)]

mod aes_cfb;
pub mod openpgp;
pub mod ucs;

pub use openpgp::{OpenPgpError, decrypt_symmetric};
pub use ucs::{
    ConfigMember, MemberScope, PassphraseProvider, UcsError, UcsFileEntry, config_members,
    decrypt_if_encrypted, is_pgp_bytes, is_ucs_bytes, list_ucs_members, read_ucs_member,
    ucs_archive_to_scf, ucs_to_scf,
};
