//! Windows: explicit DACL via `icacls`, verified by reading the SDDL back
//! with `icacls /save` (locale-independent; no PowerShell dependency).

use std::path::Path;
use std::process::{Command, Stdio};

use super::sddl::grants_broad_access;
use crate::error::TransportError;

const SYSTEM: &str = "*S-1-5-18:F";
const ADMINISTRATORS: &str = "*S-1-5-32-544:F";

pub(super) fn fix_hint(path: &Path) -> String {
    let p = path.display();
    format!(
        "icacls \"{p}\" /reset && icacls \"{p}\" /inheritance:r /grant:r {SYSTEM} {ADMINISTRATORS}"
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

fn icacls_ok(cmd: &mut Command) -> std::io::Result<()> {
    let status = cmd.stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("icacls failed to restrict key file"))
    }
}

/// Replaces the whole DACL: `/reset` drops every explicit ACE (e.g. an
/// earlier grant to Users), then inheritance is removed and only SYSTEM,
/// Administrators and the current user are granted access.
fn restrict(path: &Path) -> std::io::Result<()> {
    icacls_ok(Command::new("icacls").arg(path).arg("/reset"))?;
    let mut cmd = Command::new("icacls");
    cmd.arg(path)
        .args(["/inheritance:r", "/grant:r", SYSTEM, ADMINISTRATORS]);
    if let Some(user) = current_user() {
        cmd.arg(user);
    }
    icacls_ok(&mut cmd)
}

pub(super) fn write_secret(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, contents)?;
    restrict(path)
}

/// Reads the DACL of `path` as SDDL via `icacls <path> /save <tmp>`.
/// The save file is UTF-16LE: a line with the file name, then the SDDL.
fn read_sddl(path: &Path) -> Result<String, String> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let save = std::env::temp_dir().join(format!("veil-acl-{}-{nonce}.txt", std::process::id()));
    let status = Command::new("icacls")
        .arg(path)
        .arg("/save")
        .arg(&save)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| e.to_string())?;
    let bytes = std::fs::read(&save);
    let _ = std::fs::remove_file(&save);
    if !status.success() {
        return Err(format!("icacls /save failed ({status})"));
    }
    let bytes = bytes.map_err(|e| e.to_string())?;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .filter_map(|c| <[u8; 2]>::try_from(c).ok())
        .map(u16::from_le_bytes)
        .collect();
    let text = String::from_utf16_lossy(&units);
    text.lines()
        .map(|l| l.trim_start_matches('\u{feff}').trim())
        .find(|l| l.starts_with("D:") || l.starts_with("O:"))
        .map(str::to_owned)
        .ok_or_else(|| "no SDDL in icacls output".to_owned())
}

pub(super) fn check_secret(path: &Path) -> Result<(), TransportError> {
    if !path.is_file() {
        return Err(TransportError::ReadFile {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        });
    }
    let sddl = read_sddl(path).map_err(|detail| TransportError::PermissionCheck {
        path: path.to_path_buf(),
        detail,
    })?;
    if grants_broad_access(&sddl) {
        return Err(TransportError::KeyPermissions {
            path: path.to_path_buf(),
            fix: fix_hint(path),
        });
    }
    Ok(())
}
