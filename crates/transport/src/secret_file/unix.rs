//! Unix: owner-only file mode.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::error::TransportError;

pub(super) fn fix_hint(path: &Path) -> String {
    format!("chmod 600 {}", path.display())
}

pub(super) fn write_secret(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // `mode` only applies on creation; tighten pre-existing files too.
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(contents)
}

pub(super) fn check_secret(path: &Path) -> Result<(), TransportError> {
    let meta = std::fs::metadata(path).map_err(|source| TransportError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(TransportError::KeyPermissions {
            path: path.to_path_buf(),
            fix: fix_hint(path),
        });
    }
    Ok(())
}
