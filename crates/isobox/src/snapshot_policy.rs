//! Per-box automatic snapshot and retention policy.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::layout::Layout;
use crate::persistence::MetadataStoreError;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnapshotPolicy {
    pub snapshot_on_session_start: bool,
    pub snapshot_on_session_end: bool,
    /// Minimum delay between scheduled `run_snapshot_policy` captures.
    pub auto_snapshot_interval_secs: Option<u64>,
    /// Keep at most this many automatic (`auto`) snapshots.
    pub max_auto_snapshots: Option<u32>,
    /// Keep automatic snapshots within this total byte budget.
    pub max_auto_bytes: Option<u64>,
}

impl SnapshotPolicy {
    pub fn is_empty(&self) -> bool {
        !self.snapshot_on_session_start
            && !self.snapshot_on_session_end
            && self.auto_snapshot_interval_secs.is_none()
            && self.max_auto_snapshots.is_none()
            && self.max_auto_bytes.is_none()
    }

    pub fn validate(&self) -> Result<(), SnapshotPolicyError> {
        if self.auto_snapshot_interval_secs == Some(0) {
            return Err(SnapshotPolicyError::InvalidPolicy(
                "auto_snapshot_interval_secs must be >= 1".to_string(),
            ));
        }
        if self.max_auto_snapshots == Some(0) {
            return Err(SnapshotPolicyError::InvalidPolicy(
                "max_auto_snapshots must be >= 1".to_string(),
            ));
        }
        if self.max_auto_bytes == Some(0) {
            return Err(SnapshotPolicyError::InvalidPolicy(
                "max_auto_bytes must be >= 1".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum SnapshotPolicyError {
    InvalidPolicy(String),
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for SnapshotPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnapshotPolicyError::InvalidPolicy(msg) => {
                write!(f, "invalid snapshot policy: {msg}")
            }
            SnapshotPolicyError::Io(e) => write!(f, "snapshot policy i/o: {e}"),
            SnapshotPolicyError::Json(e) => write!(f, "snapshot policy json: {e}"),
        }
    }
}

impl std::error::Error for SnapshotPolicyError {}

impl From<io::Error> for SnapshotPolicyError {
    fn from(e: io::Error) -> Self {
        SnapshotPolicyError::Io(e)
    }
}

impl From<serde_json::Error> for SnapshotPolicyError {
    fn from(e: serde_json::Error) -> Self {
        SnapshotPolicyError::Json(e)
    }
}

impl From<SnapshotPolicyError> for MetadataStoreError {
    fn from(e: SnapshotPolicyError) -> Self {
        match e {
            SnapshotPolicyError::Io(e) => e.into(),
            SnapshotPolicyError::Json(e) => e.into(),
            other => MetadataStoreError::Backend(other.to_string()),
        }
    }
}

/// Application-provided persistence for per-box automatic snapshot policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionOutcome {
    pub deleted: Vec<String>,
    pub freed_bytes: u64,
}

pub trait SnapshotPolicyStore: Send + Sync {
    fn get(&self, box_id: &BoxId) -> Result<Option<SnapshotPolicy>, MetadataStoreError>;
    fn put(
        &self,
        box_id: &BoxId,
        policy: &SnapshotPolicy,
    ) -> Result<(), MetadataStoreError>;
    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError>;
}

/// Default standalone store writing `<box_dir>/snapshot_policy.json`.
pub struct FileSnapshotPolicyStore {
    root: PathBuf,
}

impl FileSnapshotPolicyStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FileSnapshotPolicyStore { root: root.into() }
    }

    fn path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("snapshot_policy.json")
    }
}

impl SnapshotPolicyStore for FileSnapshotPolicyStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<SnapshotPolicy>, MetadataStoreError> {
        match fs::read_to_string(self.path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put(
        &self,
        box_id: &BoxId,
        policy: &SnapshotPolicy,
    ) -> Result<(), MetadataStoreError> {
        let path = self.path(box_id);
        if policy.is_empty() {
            return match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.into()),
            };
        }
        write_policy_file(&path, policy)
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        match fs::remove_file(self.path(box_id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

fn write_policy_file(path: &Path, policy: &SnapshotPolicy) -> Result<(), MetadataStoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(policy)?;
    let tmp = path.with_file_name(format!(
        ".snapshot_policy.tmp-{}",
        BoxId::generate().as_str()
    ));
    fs::write(&tmp, &bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}
