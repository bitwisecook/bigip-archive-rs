// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! One function that opens every archive format.
//!
//! [`open`] accepts the bytes of a UCS, an encrypted UCS, a `QKView` or a saved
//! configuration file (SCF). It finds the format, applies the limits, decrypts,
//! and gives each configuration file with its scope. It also gives the
//! certificate files, and the digest of each key file. It never gives the bytes
//! of a key. With the feature `keys`, it gives the public key of each key file.
//!
//! All the work is in memory. No decrypted byte goes to a file.

use std::{collections::BTreeMap, fmt, fmt::Write as _, io::Read};

use sha2::{Digest, Sha256};
use tar::Archive;

use crate::{
    openpgp::decrypt_symmetric,
    ucs::{PassphraseProvider, is_pgp_bytes, is_ucs_bytes},
};

/// The format of an archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum Format {
    /// A saved configuration file: text.
    Scf,
    /// A UCS backup: a gzip-tar file, which can be encrypted.
    Ucs,
    /// A `QKView`: a gzip-tar file of diagnostics.
    Qkview,
}

impl Format {
    /// The name of the format: `scf`, `ucs` or `qkview`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Scf => "scf",
            Self::Ucs => "ucs",
            Self::Qkview => "qkview",
        }
    }
}

/// The scope of a file: what part of the configuration it holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum Scope {
    /// The BIG-IP definitions that user objects refer to, such as
    /// `/Common/tcp`: `profile_base.conf` and `low_profile_base.conf`.
    Definitions,
    /// The network and system configuration: `bigip_base.conf`.
    Base,
    /// The traffic objects of a partition: `bigip.conf`, `bigip_gtm.conf`,
    /// and the other `.conf` files in the folder of a partition.
    Partition,
    /// The users: `bigip_user.conf`.
    User,
    /// The CLI scripts and iApp templates: `bigip_script.conf`.
    Scripts,
    /// A certificate file in the file store.
    Certificate,
    /// A key file in the file store. The set has only its size and digest.
    Key,
    /// The database variables of the device: `config/BigDB.dat`. Some values
    /// can be secrets.
    Variables,
    /// The database variables as the version supplies them, with a comment
    /// about each: a `BigDB.dat` file in `defaults/`, which only a `QKView` has.
    VariableDefaults,
}

const GIB: u64 = 1024 * 1024 * 1024;

/// The limits on an archive. An archive over a limit is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// The bytes of an archive as it is given.
    pub input: u64,
    /// The bytes of a saved configuration file.
    pub scf: u64,
    /// The bytes of all configuration files together.
    pub config: u64,
    /// The most bytes of an archive after decompression. A small archive has a
    /// lower limit: 512 MiB, or 32 times its size if that is more.
    pub expanded: u64,
    /// The bytes of one certificate or key file.
    pub file: u64,
}

impl Limits {
    /// The limit after decompression for an archive of `size` bytes. A good
    /// archive grows with its size, and a small file that grows to many
    /// gibibytes is not one.
    fn expanded_for(&self, size: usize) -> u64 {
        let usual = (size as u64).saturating_mul(32).max(GIB / 2);
        self.expanded.min(usual)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            input: 2 * GIB,
            scf: 32 * 1024 * 1024,
            config: 32 * 1024 * 1024,
            expanded: 16 * GIB,
            file: 16 * 1024 * 1024,
        }
    }
}

/// How to open an archive.
#[derive(Clone, Copy, Default)]
pub struct Options<'a> {
    /// The format that the caller expects. Without it, [`open`] finds the
    /// format: a gzip-tar file with `config/ucs_version` is a UCS, and other
    /// gzip-tar files are `QKView`s.
    pub format: Option<Format>,
    /// Gives the passphrase of an encrypted UCS. It is called only for an
    /// encrypted archive.
    pub passphrase: Option<&'a PassphraseProvider<'a>>,
    pub limits: Limits,
}

impl fmt::Debug for Options<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Options")
            .field("format", &self.format)
            .field("passphrase", &self.passphrase.is_some())
            .field("limits", &self.limits)
            .finish()
    }
}

/// The reason that an archive did not open.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The archive is over one of its [`Limits`].
    #[error("the archive is over its {0} limit")]
    Limit(&'static str),
    /// The archive is encrypted, and the options have no passphrase.
    #[error("the archive is encrypted, and no passphrase was given")]
    Encrypted,
    /// The decryption failed, or its result is not an archive.
    #[error("cannot decrypt the archive: {0}")]
    Decrypt(String),
    /// The bytes are not of the expected format.
    #[error("the bytes are not a {} archive", .0.name())]
    Format(Format),
    /// The archive is not a valid gzip-tar file.
    #[error("the archive is not valid: {0}")]
    Invalid(String),
    /// A configuration file of traffic objects is not UTF-8.
    #[error("the configuration file {0} is not UTF-8")]
    Encoding(String),
    /// The archive has a file two times.
    #[error("the archive has the file {0} two times")]
    Duplicate(String),
    /// The archive has no configuration file.
    #[error("the archive has no configuration file")]
    Empty,
}

/// One file of an archive.
#[derive(Clone, Eq, PartialEq)]
pub struct File {
    /// The path in the archive, without a `./` or `/` at the start.
    pub path: String,
    pub scope: Scope,
    /// The partition of the file. A file outside a partition folder is in
    /// `Common`.
    pub partition: String,
    /// The number of bytes in the file.
    pub size: u64,
    /// The SHA-256 digest of the bytes of the file, in lower-case hexadecimal.
    pub sha256: String,
    content: Content,
    #[cfg(feature = "keys")]
    public_key: Option<Result<crate::public_key::PublicKey, crate::public_key::Error>>,
}

#[derive(Clone, Eq, PartialEq)]
enum Content {
    Text(String),
    Bytes(Vec<u8>),
    None,
}

impl File {
    /// The text of a configuration file.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        match &self.content {
            Content::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The bytes of a file, such as a certificate or the database variables. A
    /// key file has no bytes.
    #[must_use]
    pub fn bytes(&self) -> Option<&[u8]> {
        match &self.content {
            Content::Text(text) => Some(text.as_bytes()),
            Content::Bytes(bytes) => Some(bytes),
            Content::None => None,
        }
    }

    /// The public key of a key file, or the reason that it is not known. Only a
    /// key file has one.
    #[cfg(feature = "keys")]
    #[must_use]
    pub fn public_key(
        &self,
    ) -> Option<Result<&crate::public_key::PublicKey, &crate::public_key::Error>> {
        self.public_key.as_ref().map(Result::as_ref)
    }
}

/// A configuration file can contain secrets, so its text is not in the output.
impl fmt::Debug for File {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("File")
            .field("path", &self.path)
            .field("scope", &self.scope)
            .field("partition", &self.partition)
            .field("size", &self.size)
            .field("sha256", &self.sha256)
            .finish_non_exhaustive()
    }
}

/// The files of one archive, and where they came from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigSet {
    pub format: Format,
    /// The archive was encrypted.
    pub encrypted: bool,
    /// The SHA-256 digest of the bytes as they were given, in lower-case
    /// hexadecimal.
    pub sha256: String,
    /// The configuration files in the order that BIG-IP loads them, then the
    /// other files in the order of their paths.
    pub files: Vec<File>,
}

impl ConfigSet {
    /// The configuration files, in the order that BIG-IP loads them.
    pub fn config(&self) -> impl Iterator<Item = &File> {
        self.files.iter().filter(|file| file.text().is_some())
    }

    /// The files of one scope.
    pub fn scope(&self, scope: Scope) -> impl Iterator<Item = &File> {
        self.files.iter().filter(move |file| file.scope == scope)
    }

    /// All the configuration text as one SCF.
    ///
    /// The text of a saved configuration file is the file as it is. For an
    /// archive, each file has a comment with its path, and the files come in
    /// load order: the definitions, the `Common` files, each partition, and the
    /// scripts last, because a script can contain text that stops a parser.
    #[must_use]
    pub fn text(&self) -> String {
        if self.format == Format::Scf {
            return self.config().filter_map(File::text).collect();
        }
        self.config()
            .filter_map(|file| {
                let text = file.text()?.trim_end();
                Some(format!("#\n# {}\n#\n{text}\n", file.path))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Opens an archive of any format.
///
/// # Errors
/// Returns an error if the archive is over a limit, is encrypted without a
/// passphrase, is not of the expected format, is not valid, or has no
/// configuration file.
pub fn open(bytes: &[u8], options: &Options<'_>) -> Result<ConfigSet, Error> {
    let limits = &options.limits;
    if bytes.len() as u64 > limits.input {
        return Err(Error::Limit("input"));
    }
    let sha256 = digest(bytes);
    let encrypted = is_pgp_bytes(bytes);
    if !encrypted && !is_ucs_bytes(bytes) {
        return scf(bytes, options, sha256);
    }
    if options.format == Some(Format::Scf) {
        return Err(Error::Format(Format::Scf));
    }
    if encrypted && options.format == Some(Format::Qkview) {
        return Err(Error::Format(Format::Qkview));
    }
    let decrypted;
    let archive = if encrypted {
        let provider = options.passphrase.ok_or(Error::Encrypted)?;
        let passphrase = provider().map_err(|error| Error::Decrypt(error.0))?;
        decrypted = decrypt_symmetric(bytes, passphrase.as_bytes())
            .map_err(|error| Error::Decrypt(error.to_string()))?;
        if !is_ucs_bytes(&decrypted) {
            return Err(Error::Decrypt(
                "the result is not a gzip-tar file; the passphrase can be wrong".into(),
            ));
        }
        decrypted.as_slice()
    } else {
        bytes
    };
    let found = members(archive, limits)?;
    let format = options.format.unwrap_or(if found.ucs_version {
        Format::Ucs
    } else {
        Format::Qkview
    });
    Ok(ConfigSet {
        format,
        encrypted,
        sha256,
        files: found.ordered()?,
    })
}

fn scf(bytes: &[u8], options: &Options<'_>, sha256: String) -> Result<ConfigSet, Error> {
    if matches!(options.format, Some(format) if format != Format::Scf) {
        return Err(Error::Format(options.format.unwrap_or(Format::Scf)));
    }
    if bytes.len() as u64 > options.limits.scf {
        return Err(Error::Limit("configuration"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Encoding("snapshot.scf".into()))?;
    Ok(ConfigSet {
        format: Format::Scf,
        encrypted: false,
        sha256: sha256.clone(),
        files: vec![File {
            path: "snapshot.scf".into(),
            scope: Scope::Partition,
            partition: "Common".into(),
            size: bytes.len() as u64,
            sha256,
            content: Content::Text(text.to_owned()),
            #[cfg(feature = "keys")]
            public_key: None,
        }],
    })
}

fn digest(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The files of a gzip-tar archive, before they are put in order.
#[derive(Default)]
struct Found {
    ucs_version: bool,
    files: BTreeMap<String, File>,
}

impl Found {
    /// Puts the files in load order. This is the order of the SCF that
    /// [`crate::ucs::ucs_to_scf`] makes.
    fn ordered(self) -> Result<Vec<File>, Error> {
        let mut files: Vec<File> = self.files.into_values().collect();
        if !files.iter().any(|file| file.text().is_some()) {
            return Err(Error::Empty);
        }
        files.sort_by_key(order);
        Ok(files)
    }
}

/// The position of a file in load order.
fn order(file: &File) -> (u8, String, u8, String) {
    let name = file.path.rsplit('/').next().unwrap_or_default();
    let rank = match name {
        "low_profile_base.conf" => 0,
        "profile_base.conf" => 1,
        "bigip_base.conf" => 2,
        "bigip.conf" => 3,
        "bigip_gtm.conf" => 4,
        "bigip_user.conf" => 5,
        _ => 6,
    };
    let group = match (file.scope, file.partition_folder()) {
        (Scope::Definitions, _) => 0,
        (Scope::Scripts, _) => 3,
        (Scope::Certificate | Scope::Key | Scope::Variables | Scope::VariableDefaults, _) => 4,
        (_, false) => 1,
        (_, true) => 2,
    };
    let partition = if group == 2 {
        file.partition.clone()
    } else {
        String::new()
    };
    (group, partition, rank, file.path.clone())
}

impl File {
    fn partition_folder(&self) -> bool {
        self.path.starts_with("config/partitions/")
    }
}

/// The scope and partition of a configuration file, from its path. BIG-IP
/// writes `.conf` in lower case, and loads no other spelling.
#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "BIG-IP loads only the lower-case extension"
)]
fn config_scope(path: &str) -> Option<(Scope, &str)> {
    let file = path.strip_prefix("config/")?;
    let (partition, name, in_folder) = match file.strip_prefix("partitions/") {
        Some(rest) => {
            let (partition, name) = rest.split_once('/')?;
            if partition.is_empty() || matches!(partition, "." | "..") || name.contains('/') {
                return None;
            }
            (partition, name, true)
        }
        None if !file.contains('/') => ("Common", file, false),
        None => return None,
    };
    let scope = match name {
        "bigip.conf" | "bigip_gtm.conf" => Scope::Partition,
        "bigip_base.conf" => Scope::Base,
        "bigip_user.conf" => Scope::User,
        "bigip_script.conf" => Scope::Scripts,
        "profile_base.conf" | "low_profile_base.conf" if !in_folder => Scope::Definitions,
        other if in_folder && other.ends_with(".conf") => Scope::Partition,
        _ => return None,
    };
    Some((scope, partition))
}

/// The scope and partition of a certificate or key file, from its path.
///
/// The file store names a file `:<partition>:<name>_<id>_<version>`, in a
/// folder such as `certificate_d`. An older device keeps it in `ssl.crt` or
/// `ssl.key`.
fn store_scope(path: &str) -> Option<(Scope, String)> {
    let (folders, name) = path.rsplit_once('/')?;
    let folder = folders.rsplit('/').next()?;
    let scope = match folder {
        "certificate_d" | "ssl.crt" => Scope::Certificate,
        "certificate_key_d" | "ssl.key" => Scope::Key,
        _ => return None,
    };
    let partition = name
        .strip_prefix(':')
        .and_then(|rest| rest.split_once(':'))
        .map_or("Common", |(partition, _)| partition);
    Some((scope, partition.to_owned()))
}

/// The scope of a file of database variables, from its path. A `QKView` also has
/// copies of these files in other folders.
fn variables_scope(path: &str) -> Option<Scope> {
    match path {
        "config/BigDB.dat" => Some(Scope::Variables),
        "defaults/BigDB.dat" | "defaults/BigDB.dat.hardware" | "defaults/BigDB.dat.virtual" => {
            Some(Scope::VariableDefaults)
        }
        _ => None,
    }
}

/// macOS adds these files when a person copies an archive.
fn is_macos_cruft(path: &str) -> bool {
    path.starts_with("__MACOSX/")
        || path
            .rsplit('/')
            .next()
            .is_some_and(|name| name.starts_with("._") || name == ".DS_Store")
}

fn members(archive: &[u8], limits: &Limits) -> Result<Found, Error> {
    let invalid = |error: std::io::Error| Error::Invalid(error.to_string());
    let expanded =
        flate2::read::MultiGzDecoder::new(archive).take(limits.expanded_for(archive.len()));
    let mut tar = Archive::new(expanded);
    let mut found = Found::default();
    let mut config_left = limits.config;
    for entry in tar.entries().map_err(invalid)? {
        let mut entry = entry.map_err(invalid)?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path().map_err(invalid)?;
        let Some(path) = path.to_str() else { continue };
        let path = path.trim_start_matches("./").trim_start_matches('/');
        if is_macos_cruft(path) {
            continue;
        }
        if path == "config/ucs_version" {
            found.ucs_version = true;
            continue;
        }
        let path = path.to_owned();
        let size = entry.size();
        let config =
            config_scope(&path).or_else(|| variables_scope(&path).map(|scope| (scope, "Common")));
        let (scope, partition) = if let Some((scope, partition)) = config {
            config_left = config_left
                .checked_sub(size)
                .ok_or(Error::Limit("configuration"))?;
            (scope, partition.to_owned())
        } else if let Some(found) = store_scope(&path) {
            if size > limits.file {
                return Err(Error::Limit("file"));
            }
            found
        } else {
            continue;
        };
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).map_err(invalid)?;
        let sha256 = digest(&bytes);
        #[cfg(feature = "keys")]
        let public_key = (scope == Scope::Key).then(|| {
            let bytes = pkcs8::der::zeroize::Zeroizing::new(std::mem::take(&mut bytes));
            crate::public_key::of_private_key(&bytes)
        });
        let content = match scope {
            Scope::Key => Content::None,
            Scope::Certificate | Scope::Variables | Scope::VariableDefaults => {
                Content::Bytes(bytes)
            }
            // The parser needs the traffic objects exactly. The other files
            // are only for display, so a byte that is not UTF-8 becomes a
            // replacement character.
            Scope::Partition => {
                Content::Text(String::from_utf8(bytes).map_err(|_| Error::Encoding(path.clone()))?)
            }
            _ => Content::Text(String::from_utf8_lossy(&bytes).into_owned()),
        };
        let file = File {
            path: path.clone(),
            scope,
            partition,
            size,
            sha256,
            content,
            #[cfg(feature = "keys")]
            public_key,
        };
        if found.files.insert(path.clone(), file).is_some() {
            return Err(Error::Duplicate(path));
        }
    }
    let mut rest = tar.into_inner();
    std::io::copy(&mut rest, &mut std::io::sink()).map_err(invalid)?;
    if rest.limit() == 0 {
        return Err(Error::Limit("expanded"));
    }
    Ok(found)
}

#[cfg(test)]
mod tests;
