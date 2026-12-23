//! Per-box automatic cleanup policy executed when a session ends.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::layout::Layout;
use crate::persistence::MetadataStoreError;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CleanupPolicy {
    /// Remove `<box_dir>/virtual` (the file virtualization difference layer).
    pub clear_virtual_layer: bool,
    /// Clear `<profile>/AppData/Local/Temp` contents.
    pub clear_temp_files: bool,
}

impl CleanupPolicy {
    pub fn is_empty(&self) -> bool {
        !self.clear_virtual_layer && !self.clear_temp_files
    }
}

/// Application-provided persistence for per-box session-end cleanup policy.
pub trait CleanupPolicyStore: Send + Sync {
    fn get(&self, box_id: &BoxId) -> Result<Option<CleanupPolicy>, MetadataStoreError>;
    fn put(&self, box_id: &BoxId, policy: &CleanupPolicy) -> Result<(), MetadataStoreError>;
    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError>;
}

/// Default standalone store writing `<box_dir>/cleanup_policy.json`.
pub struct FileCleanupPolicyStore {
    root: PathBuf,
}

impl FileCleanupPolicyStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FileCleanupPolicyStore { root: root.into() }
    }

    fn path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("cleanup_policy.json")
    }
}

impl CleanupPolicyStore for FileCleanupPolicyStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<CleanupPolicy>, MetadataStoreError> {
        match fs::read_to_string(self.path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put(&self, box_id: &BoxId, policy: &CleanupPolicy) -> Result<(), MetadataStoreError> {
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

fn write_policy_file(path: &Path, policy: &CleanupPolicy) -> Result<(), MetadataStoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(policy)?;
    let tmp = path.with_file_name(format!(
        ".cleanup_policy.tmp-{}",
        BoxId::generate().as_str()
    ));
    fs::write(&tmp, &bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Execute session-end cleanup while the caller still owns the box lock.
pub(crate) fn apply_session_end_cleanup(
    layout: &Layout,
    id: &BoxId,
    policy: &CleanupPolicy,
) -> Result<(), String> {
    if policy.is_empty() {
        return Ok(());
    }
    let mut errors = Vec::new();
    if policy.clear_virtual_layer {
        if let Err(e) = crate::snapshot::clear_virtual_layer(layout, id) {
            errors.push(format!("clear virtual layer: {e}"));
        }
    }
    if policy.clear_temp_files {
        if let Err(e) = crate::snapshot::clear_profile_temp(layout, id) {
            errors.push(format!("clear temp files: {e}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}
