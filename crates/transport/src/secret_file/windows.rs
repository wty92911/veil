//! Windows: explicit DACL via `icacls`, verified via `Get-Acl` SDDL.

use std::path::Path;
use std::process::{Command, Stdio};

use super::sddl::grants_broad_access;
use crate::error::TransportError;

const SYSTEM: &str = "*S-1-5-18:F";
const ADMINISTRATORS: &str = "*S-1-5-32-544:F";

pub(super) fn fix_hint(path: &Path) -> String {
    format!(
        "icacls \"{}\" /inheritance:r /grant:r {SYSTEM} {ADMINISTRATORS}",
        path.display()
    )
}

/// `DOMAIN\user` of the interactive user, if not running as a machine account.
fn current_user() -> Option<String> {
    let user = std::env::var("USERNAME").ok()?;
    if user.is_empty() || user.ends_with('$') {
        return None;
    }
    Some(match std::env::var("USERDOMAIN") {
        Ok(domain) if !domain.is_empty() => format!("{domain}\\{user}:F"),
        _ => format!("{user}:F"),
    })
}

fn restrict(path: &Path) -> std::io::Result<()> {
    let mut cmd = Command::new("icacls");
    cmd.arg(path)
        .args(["/inheritance:r", "/grant:r", SYSTEM, ADMINISTRATORS]);
    if let Some(user) = current_user() {
        cmd.arg(user);
    }
    let status = cmd.stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("icacls failed to restrict key file"))
    }
}

pub(super) fn write_secret(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, contents)?;
    restrict(path)
}

pub(super) fn check_secret(path: &Path) -> Result<(), TransportError> {
    let failed = |detail: String| TransportError::PermissionCheck {
        path: path.to_path_buf(),
        detail,
    };
    if !path.is_file() {
        return Err(TransportError::ReadFile {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        });
    }
    // The path travels via the environment, never through the command text.
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-Acl -LiteralPath $env:VEIL_SECRET_PATH).Sddl",
        ])
        .env("VEIL_SECRET_PATH", path)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| failed(e.to_string()))?;
    if !out.status.success() {
        return Err(failed(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ));
    }
    let sddl = String::from_utf8_lossy(&out.stdout);
    if grants_broad_access(sddl.trim()) {
        return Err(TransportError::KeyPermissions {
            path: path.to_path_buf(),
            fix: fix_hint(path),
        });
    }
    Ok(())
}
