// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Shared file-input helpers for f5 verbs.
//!
//! `.ucs` archives — plain *or* encrypted (`OpenPGP`), and gzipped / `OpenPGP`
//! streams from stdin — are transparently extracted to SCF, so every verb that
//! reads via [`read_path`] accepts a UCS the same way it accepts `.scf` /
//! `.conf`. This is the I/O shell over the pure [`bigip_archive::ucs`] core: the only
//! place in the crate that touches the filesystem / stdin.

use std::io::Read;
use std::path::Path;

use bigip_archive::{
    UcsError, UcsScfSource, is_pgp_bytes, is_ucs_bytes, ucs_archive_to_scf_source,
};

/// The default environment variable for a UCS passphrase.
pub const DEFAULT_PASSPHRASE_ENV: &str = "F5_UCS_PASSPHRASE";

/// An error resolving a path input. Rendered as `error: {msg}` (exit 2) by the
/// binary, mirroring `(OSError, ValueError, FileNotFoundError)`
/// handling.
#[derive(Debug, thiserror::Error)]
pub enum PathError {
    /// Missing file: matches `FileNotFoundError(f"not a file: {path}")`.
    #[error("not a file: {0}")]
    NotAFile(String),
    /// A path that a `file://` URI cannot hold, because it is not Unicode.
    #[error("input path is not representable as Unicode: {0:?}")]
    NonUnicodePath(std::path::PathBuf),
    /// An I/O failure reading the file or stdin.
    #[error("{0}")]
    Io(String),
    /// A UCS / decode failure (invalid archive, wrong passphrase, …).
    #[error("{0}")]
    Ucs(String),
}

impl From<UcsError> for PathError {
    fn from(e: UcsError) -> Self {
        PathError::Ucs(e.0)
    }
}

/// How to resolve a UCS decryption passphrase (the `add_passphrase_args` /
/// `provider_from_args` shape. `Debug` does not show the explicit passphrase.
#[derive(Clone)]
pub struct PassphraseOptions {
    /// An explicit passphrase (highest priority).
    pub explicit: Option<String>,
    /// Environment variable consulted when no explicit value is given.
    pub env_var: String,
    /// Whether interactive prompting is permitted.
    pub allow_prompt: bool,
    /// Interactive-prompt callback, supplied by a binary. The pure library
    /// performs no I/O itself; when `allow_prompt` is set and neither
    /// `explicit` nor the env var resolved a value, this is invoked as the last
    /// resort (a binary wires a secure TTY prompt here). `Err`/empty falls
    /// through to the standard "set the env var" error — e.g. when there is no
    /// controlling terminal — matching the provider's TTY fallback.
    pub prompt: Option<fn() -> Result<String, String>>,
}

impl std::fmt::Debug for PassphraseOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PassphraseOptions")
            .field("explicit", &self.explicit.as_ref().map(|_| "hidden"))
            .field("env_var", &self.env_var)
            .field("allow_prompt", &self.allow_prompt)
            .field("prompt", &self.prompt.is_some())
            .finish()
    }
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        PassphraseOptions {
            explicit: None,
            env_var: DEFAULT_PASSPHRASE_ENV.to_owned(),
            allow_prompt: true,
            prompt: None,
        }
    }
}

/// Resolve a passphrase: explicit → `$env_var` → interactive prompt → error.
///
/// Mirrors `resolve_passphrase`'s resolution order and its
/// `UcsPassphraseError` message. The pure library never performs I/O itself; the
/// interactive step calls [`PassphraseOptions::prompt`] (a binary-supplied
/// secure TTY prompt) only when [`PassphraseOptions::allow_prompt`] is set and
/// nothing earlier resolved a value.
pub fn resolve_passphrase(opts: &PassphraseOptions) -> Result<String, UcsError> {
    if let Some(p) = &opts.explicit
        && !p.is_empty()
    {
        return Ok(p.clone());
    }
    if !opts.env_var.is_empty()
        && let Ok(v) = std::env::var(&opts.env_var)
        && !v.is_empty()
    {
        return Ok(v);
    }
    if opts.allow_prompt
        && let Some(prompt) = opts.prompt
        && let Ok(p) = prompt()
        && !p.is_empty()
    {
        return Ok(p);
    }
    Err(UcsError(format!(
        "this UCS archive is encrypted and requires a passphrase; set the {} \
         environment variable or pass it explicitly",
        opts.env_var
    )))
}

/// File extensions for configuration archives.
fn is_archive_suffix(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("ucs") || e.eq_ignore_ascii_case("qkview"))
}

/// Whether `raw` should be extracted/decrypted as a UCS archive (mirrors
/// `_looks_like_ucs`): `OpenPGP` magic is unambiguous, so an encrypted UCS is
/// recognised regardless of extension; plain gzip magic is only treated as a
/// configuration archive for `.ucs` or `.qkview` paths or stdin.
fn looks_like_ucs(raw: &[u8], has_archive_suffix: bool, is_stdin: bool) -> bool {
    if is_pgp_bytes(raw) {
        return true;
    }
    if is_ucs_bytes(raw) {
        return is_stdin || has_archive_suffix;
    }
    false
}

/// Return `(uri, source)` for a path. `-` reads stdin.
///
/// UCS and gzip-tar `QKView` configuration archives, as well as gzip or
/// `OpenPGP` streams from stdin, are extracted to SCF via
/// [`ucs_archive_to_scf_source`]. Other inputs are decoded UTF-8 with lossy
/// replacement (invalid bytes → U+FFFD); `strict` makes an undecodable byte an
/// error instead.
pub fn read_path(
    path: impl AsRef<Path>,
    strict: bool,
    opts: &PassphraseOptions,
) -> Result<(String, String), PathError> {
    let input = read_source(path, strict, opts)?;
    Ok((input.uri, input.source))
}

/// Source text and provenance for a configuration input.
#[derive(Debug, Clone)]
pub struct ConfigSource {
    /// Canonical file URI or the stdin origin.
    pub uri: String,
    /// Configuration text, including an SCF view of an archive.
    pub source: String,
    /// Whether the source was extracted from an archive.
    pub extracted_from_ucs: bool,
    original: Original,
}

/// What the text was decoded from.
#[derive(Debug, Clone)]
enum Original {
    Text(Vec<u8>),
    Archive(UcsScfSource),
}

impl ConfigSource {
    fn text(uri: String, bytes: Vec<u8>) -> Self {
        ConfigSource {
            uri,
            source: String::from_utf8_lossy(&bytes).into_owned(),
            extracted_from_ucs: false,
            original: Original::Text(bytes),
        }
    }

    fn archive(uri: String, source: UcsScfSource) -> Self {
        ConfigSource {
            uri,
            source: source.text().to_owned(),
            extracted_from_ucs: true,
            original: Original::Archive(source),
        }
    }

    /// Check that the text holds every original byte, so that an edit of it
    /// can be written back.
    pub fn require_faithful(&self) -> Result<(), PathError> {
        match &self.original {
            Original::Text(bytes) => std::str::from_utf8(bytes)
                .map(|_| ())
                .map_err(|e| PathError::Io(format!("invalid UTF-8 in input: {e}"))),
            Original::Archive(source) => source.require_faithful().map_err(Into::into),
        }
    }
}

/// Read text or extract an archive while retaining input provenance.
pub fn read_source(
    path: impl AsRef<Path>,
    strict: bool,
    opts: &PassphraseOptions,
) -> Result<ConfigSource, PathError> {
    let input = read_original(path.as_ref(), opts)?;
    if strict {
        input.require_faithful()?;
    }
    Ok(input)
}

fn read_original(path: &Path, opts: &PassphraseOptions) -> Result<ConfigSource, PathError> {
    let provider = move || resolve_passphrase(opts);

    if path.as_os_str() == "-" {
        let uri = "stdin://input".to_owned();
        let mut raw = Vec::new();
        std::io::stdin()
            .read_to_end(&mut raw)
            .map_err(|e| PathError::Io(format!("failed to read stdin: {e}")))?;
        if looks_like_ucs(&raw, false, true) {
            let scf = ucs_archive_to_scf_source(&raw, &provider, false, "stdin")?;
            return Ok(ConfigSource::archive(uri, scf));
        }
        return Ok(ConfigSource::text(uri, raw));
    }

    let shown = path
        .to_str()
        .ok_or_else(|| PathError::NonUnicodePath(path.to_path_buf()))?;
    let abs = std::fs::canonicalize(path).map_err(|_| PathError::NotAFile(shown.to_owned()))?;
    if !abs.is_file() {
        return Err(PathError::NotAFile(shown.to_owned()));
    }
    if abs.to_str().is_none() {
        return Err(PathError::NonUnicodePath(abs));
    }
    let raw =
        std::fs::read(&abs).map_err(|e| PathError::Io(format!("failed to read {shown}: {e}")))?;
    if looks_like_ucs(&raw, is_archive_suffix(path), false) {
        let scf = ucs_archive_to_scf_source(&raw, &provider, false, shown)?;
        return Ok(ConfigSource::archive(file_uri(&abs), scf));
    }
    if is_archive_suffix(path) {
        return Err(PathError::Ucs(format!(
            "{shown}: not a valid configuration archive"
        )));
    }
    Ok(ConfigSource::text(file_uri(&abs), raw))
}

/// The bytes of a path that a `file://` URI keeps: ASCII alphanumerics,
/// `/` and `_.-~`.
const PATH: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'/')
    .remove(b'_')
    .remove(b'.')
    .remove(b'-')
    .remove(b'~');

/// Build a `file://` URI from an absolute path. Each other byte of the path is
/// percent-encoded.
fn file_uri(abs: &Path) -> String {
    let path = abs.to_string_lossy();
    format!(
        "file://{}",
        percent_encoding::utf8_percent_encode(&path, PATH)
    )
}

#[cfg(test)]
mod tests {
    use super::{Path, is_archive_suffix, looks_like_ucs};

    #[test]
    fn a_file_uri_encodes_each_byte_that_is_not_safe() {
        assert_eq!(
            super::file_uri(Path::new("/tmp/a b/é~x_y-z.ucs")),
            "file:///tmp/a%20b/%C3%A9~x_y-z.ucs"
        );
    }

    #[test]
    fn reads_qkview_with_gzip_magic_as_configuration_archive() {
        let data = include_bytes!("../../../fixtures/sample.ucs");
        assert!(looks_like_ucs(
            data,
            is_archive_suffix(Path::new("support.QKVIEW")),
            false,
        ));
        assert!(!looks_like_ucs(
            data,
            is_archive_suffix(Path::new("bigip.conf")),
            false,
        ));
    }
}
