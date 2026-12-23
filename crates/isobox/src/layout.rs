use std::fmt;
use std::path::{Path, PathBuf};

use crate::id::BoxId;

/// On-disk layout of the box store rooted at a configurable directory.
#[derive(Debug, Clone)]
pub struct Layout {
    root: PathBuf,
}

impl Layout {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Layout { root: root.into() }
    }

    /// Default box store root: `%LOCALAPPDATA%\isobox`.
    pub fn default_root() -> Option<PathBuf> {
        std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).join("isobox"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn boxes_dir(&self) -> PathBuf {
        self.root.join("boxes")
    }

    pub fn box_dir(&self, id: &BoxId) -> PathBuf {
        self.boxes_dir().join(id.as_str())
    }

    pub fn policy_path(&self, id: &BoxId) -> PathBuf {
        self.box_dir(id).join("policy.toml")
    }

    pub fn lock_path(&self, id: &BoxId) -> PathBuf {
        self.box_dir(id).join("session.lock")
    }

    pub fn meta_path(&self, id: &BoxId) -> PathBuf {
        self.box_dir(id).join("meta.json")
    }

    pub fn grants_path(&self, id: &BoxId) -> PathBuf {
        self.box_dir(id).join("grants.json")
    }

    pub fn registry_grants_path(&self, id: &BoxId) -> PathBuf {
        self.box_dir(id).join("registry_grants.json")
    }

    pub fn virtualization_state_path(&self, id: &BoxId) -> PathBuf {
        self.box_dir(id).join("virtualization.json")
    }

    pub fn profile_dir(&self, id: &BoxId) -> PathBuf {
        self.box_dir(id).join("profile")
    }

    pub fn virtual_dir(&self, id: &BoxId) -> PathBuf {
        self.box_dir(id).join("virtual")
    }

    pub fn snapshots_dir(&self, id: &BoxId) -> PathBuf {
        self.box_dir(id).join("snapshots")
    }

    pub fn snapshot_dir(&self, id: &BoxId, name: &str) -> Result<PathBuf, SnapshotNameError> {
        validate_snapshot_name(name)?;
        Ok(self.snapshots_dir(id).join(name))
    }

    /// Companion directory storing the file-virtualization layer for a
    /// snapshot. The suffix is not a valid snapshot name, so snapshot listing
    /// ignores it.
    pub fn snapshot_virtual_dir(
        &self,
        id: &BoxId,
        name: &str,
    ) -> Result<PathBuf, SnapshotNameError> {
        validate_snapshot_name(name)?;
        Ok(self.snapshots_dir(id).join(format!("{name}.virtual")))
    }
}

fn validate_snapshot_name(name: &str) -> Result<(), SnapshotNameError> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(SnapshotNameError)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotNameError;

impl fmt::Display for SnapshotNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("snapshot name must be 1..=64 chars of [A-Za-z0-9_-]")
    }
}

impl std::error::Error for SnapshotNameError {}
