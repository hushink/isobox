//! Pluggable persistence contracts for UI-facing metadata.
//!
//! Applications may supply their own implementation (for example a SQLite,
//! registry or remote database backend) through [`SnapshotMetaStore`]; the
//! library provides a default file-backed store for standalone hosts.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::layout::Layout;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub name: String,
    pub created_at_ms: u64,
    pub kind: SnapshotKind,
    pub size_bytes: u64,
    pub file_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SnapshotKind {
    Manual,
    Auto,
    PreRestore,
}

#[derive(Debug)]
pub enum SnapshotMetaError {
    Backend(String),
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for SnapshotMetaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnapshotMetaError::Backend(msg) => write!(f, "snapshot metadata backend: {msg}"),
            SnapshotMetaError::Io(e) => write!(f, "snapshot metadata i/o: {e}"),
            SnapshotMetaError::Json(e) => write!(f, "snapshot metadata json: {e}"),
        }
    }
}

impl std::error::Error for SnapshotMetaError {}

impl From<io::Error> for SnapshotMetaError {
    fn from(e: io::Error) -> Self {
        SnapshotMetaError::Io(e)
    }
}

impl From<serde_json::Error> for SnapshotMetaError {
    fn from(e: serde_json::Error) -> Self {
        SnapshotMetaError::Json(e)
    }
}

/// Application-provided persistence for snapshot metadata. Implementations
/// must be thread-safe; content blobs remain managed by the library while this
/// store owns the durable index/catalog.
pub trait SnapshotMetaStore: Send + Sync {
    fn list(&self, box_id: &BoxId) -> Result<Vec<SnapshotInfo>, SnapshotMetaError>;
    fn get(&self, box_id: &BoxId, name: &str) -> Result<Option<SnapshotInfo>, SnapshotMetaError>;
    fn put(&self, box_id: &BoxId, info: &SnapshotInfo) -> Result<(), SnapshotMetaError>;
    fn remove(&self, box_id: &BoxId, name: &str) -> Result<(), SnapshotMetaError>;
    fn remove_box(&self, box_id: &BoxId) -> Result<(), SnapshotMetaError>;
}

/// Default standalone implementation persisting metadata inside each box
/// directory. Applications can replace it with [`Isobox::with_snapshot_store`].
pub struct FileSnapshotMetaStore {
    root: PathBuf,
}

impl FileSnapshotMetaStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FileSnapshotMetaStore { root: root.into() }
    }

    fn path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("snapshot-meta.json")
    }

    fn load_map(&self, id: &BoxId) -> Result<BTreeMap<String, SnapshotInfo>, SnapshotMetaError> {
        let path = self.path(id);
        match fs::read_to_string(&path) {
            Ok(text) => Ok(serde_json::from_str(&text)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(e.into()),
        }
    }

    fn save_map(
        &self,
        id: &BoxId,
        map: &BTreeMap<String, SnapshotInfo>,
    ) -> Result<(), SnapshotMetaError> {
        let path = self.path(id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(map)?;
        let tmp = path.with_file_name(format!(".snapshot-meta.tmp-{}", BoxId::generate().as_str()));
        fs::write(&tmp, &bytes)?;
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }
}

impl SnapshotMetaStore for FileSnapshotMetaStore {
    fn list(&self, box_id: &BoxId) -> Result<Vec<SnapshotInfo>, SnapshotMetaError> {
        let mut items: Vec<SnapshotInfo> = self.load_map(box_id)?.into_values().collect();
        items.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(items)
    }

    fn get(&self, box_id: &BoxId, name: &str) -> Result<Option<SnapshotInfo>, SnapshotMetaError> {
        Ok(self.load_map(box_id)?.get(name).cloned())
    }

    fn put(&self, box_id: &BoxId, info: &SnapshotInfo) -> Result<(), SnapshotMetaError> {
        let mut map = self.load_map(box_id)?;
        map.insert(info.name.clone(), info.clone());
        self.save_map(box_id, &map)
    }

    fn remove(&self, box_id: &BoxId, name: &str) -> Result<(), SnapshotMetaError> {
        let mut map = self.load_map(box_id)?;
        if map.remove(name).is_some() {
            self.save_map(box_id, &map)?;
        }
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), SnapshotMetaError> {
        match fs::remove_file(self.path(box_id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

pub type MetadataStoreError = SnapshotMetaError;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BoxMetadata {
    pub archived: bool,
    pub archived_at_ms: Option<u64>,
    pub template_id: Option<String>,
    pub template_version: Option<String>,
}

/// Application-provided persistence for box lifecycle/template metadata.
pub trait BoxMetaStore: Send + Sync {
    fn get(&self, box_id: &BoxId) -> Result<Option<BoxMetadata>, MetadataStoreError>;
    fn put(&self, box_id: &BoxId, metadata: &BoxMetadata) -> Result<(), MetadataStoreError>;
    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError>;
}

/// Default standalone implementation persisting box metadata beside box files.
pub struct FileBoxMetaStore {
    root: PathBuf,
}

impl FileBoxMetaStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FileBoxMetaStore { root: root.into() }
    }

    fn path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("box-meta.json")
    }
}

impl BoxMetaStore for FileBoxMetaStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<BoxMetadata>, MetadataStoreError> {
        match fs::read_to_string(self.path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put(&self, box_id: &BoxId, metadata: &BoxMetadata) -> Result<(), MetadataStoreError> {
        let path = self.path(box_id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(metadata)?;
        let tmp = path.with_file_name(format!(".box-meta.tmp-{}", BoxId::generate().as_str()));
        fs::write(&tmp, &bytes)?;
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        match fs::remove_file(self.path(box_id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Pluggable persistence set for an [`Isobox`] instance. Applications may
/// provide their own backends for either field; `file_backed` supplies the
/// standalone defaults.
pub struct IsoboxStores {
    pub snapshot_meta: Arc<dyn SnapshotMetaStore>,
    pub box_meta: Arc<dyn BoxMetaStore>,
}

impl IsoboxStores {
    pub fn file_backed(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        IsoboxStores {
            snapshot_meta: Arc::new(FileSnapshotMetaStore::new(root.clone())),
            box_meta: Arc::new(FileBoxMetaStore::new(root)),
        }
    }
}
