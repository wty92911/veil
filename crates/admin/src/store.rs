//! Persists the peer table into the server config file.
//!
//! Only the `[[peers]]` array is rewritten (via `toml_edit`): other sections,
//! comments and formatting stay as the user wrote them. Each existing peer
//! table keeps its own comments.
//!
//! The file is rewritten in place (not replaced by rename) so its owner, mode
//! and Windows ACL — which may protect the admin token — are kept as-is. The
//! content is a few hundred bytes written with a single call and fsynced.

use std::path::{Path, PathBuf};

use thiserror::Error;
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};
use veil_proto::config::PeerConfig;

/// Persistence failure; the running server is left unchanged.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Reading or writing the file failed.
    #[error("{path}: {source}")]
    Io {
        /// Config file.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// The file on disk no longer parses as TOML.
    #[error("{path}: {source}")]
    Parse {
        /// Config file.
        path: PathBuf,
        /// Cause.
        source: toml_edit::TomlError,
    },
}

/// The server config file that edits are written to.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    /// Edits will be written to `path` (normally the `-c` config file).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Config file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn io(&self, source: std::io::Error) -> StoreError {
        StoreError::Io {
            path: self.path.clone(),
            source,
        }
    }

    /// Rewrites `[[peers]]` to exactly `peers` (in order).
    ///
    /// # Errors
    /// See [`StoreError`]. On error the file is untouched.
    pub fn save_peers(&self, peers: &[PeerConfig]) -> Result<(), StoreError> {
        let text = std::fs::read_to_string(&self.path).map_err(|e| self.io(e))?;
        let mut doc: DocumentMut = text.parse().map_err(|source| StoreError::Parse {
            path: self.path.clone(),
            source,
        })?;
        let old = doc
            .get("peers")
            .and_then(Item::as_array_of_tables)
            .cloned()
            .unwrap_or_default();
        doc.insert("peers", Item::ArrayOfTables(render(&old, peers)));
        self.write_in_place(doc.to_string().as_bytes())
    }

    fn write_in_place(&self, bytes: &[u8]) -> Result<(), StoreError> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&self.path)
            .map_err(|e| self.io(e))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| self.io(e))
    }
}

fn render(old: &ArrayOfTables, peers: &[PeerConfig]) -> ArrayOfTables {
    let mut out = ArrayOfTables::new();
    for p in peers {
        let existing = old
            .iter()
            .find(|t| t.get("device_id").and_then(Item::as_str) == Some(p.device_id.as_str()));
        let mut table = existing.cloned().unwrap_or_else(|| {
            let mut t = Table::new();
            t.insert("device_id", value(p.device_id.as_str()));
            t
        });
        table.insert("address", value(p.address.to_string()));
        match &p.name {
            Some(name) => {
                table.insert("name", value(name.as_str()));
            }
            None => {
                table.remove("name");
            }
        }
        out.push(table);
    }
    out
}

#[cfg(test)]
mod tests;
