//! Credential files: write private keys readable only by their owner (and
//! the OS / administrators), and refuse to load keys other users can read.
//!
//! * Unix: file mode `0600`.
//! * Windows: explicit DACL (no inheritance) for `SYSTEM`, `Administrators`
//!   and the current user, applied with `icacls` and verified by reading the
//!   SDDL back (`icacls /save`). SIDs are used throughout so it works on
//!   localized systems.

mod sddl;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::path::Path;

use crate::error::TransportError;

#[cfg(unix)]
use unix as imp;
#[cfg(windows)]
use windows as imp;

/// Shell command that fixes a key's permissions on this platform.
#[must_use]
pub fn fix_hint(path: &Path) -> String {
    imp::fix_hint(path)
}

/// Writes a private key so that only its owner (and the OS) can read it.
/// Overwrites an existing file.
///
/// # Errors
/// Fails if the file cannot be written or its permissions cannot be set.
pub fn write_secret(path: &Path, contents: &[u8]) -> Result<(), TransportError> {
    imp::write_secret(path, contents).map_err(|source| TransportError::ReadFile {
        path: path.to_path_buf(),
        source,
    })
}

/// Writes a public file (certificate). Overwrites an existing file.
///
/// # Errors
/// Fails if the file cannot be written.
pub fn write_public(path: &Path, contents: &[u8]) -> Result<(), TransportError> {
    std::fs::write(path, contents).map_err(|source| TransportError::ReadFile {
        path: path.to_path_buf(),
        source,
    })
}

/// Fails if users other than the owner / OS / administrators can access the
/// key at `path`.
///
/// # Errors
/// [`TransportError::KeyPermissions`] if the key is too open, or
/// [`TransportError::PermissionCheck`] if the permissions cannot be read.
pub fn check_secret(path: &Path) -> Result<(), TransportError> {
    imp::check_secret(path)
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::path::Path;

    use crate::error::TransportError;

    pub(super) fn fix_hint(_path: &Path) -> String {
        String::from("restrict the file to its owner")
    }

    pub(super) fn write_secret(path: &Path, contents: &[u8]) -> std::io::Result<()> {
        std::fs::write(path, contents)
    }

    pub(super) fn check_secret(_path: &Path) -> Result<(), TransportError> {
        Ok(())
    }
}
