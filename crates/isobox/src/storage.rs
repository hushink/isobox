//! Box storage accounting and safe space reclamation.

use std::fmt;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows::core::PCWSTR;

use crate::id::BoxId;
use crate::layout::Layout;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxStorageInfo {
    pub box_id: BoxId,
    pub profile_bytes: u64,
    pub virtual_bytes: u64,
    pub snapshot_bytes: u64,
    pub temp_bytes: u64,
    /// Bytes a default reclaim can free without deleting snapshots
    /// (virtual layer + profile temp).
    pub reclaimable_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageReport {
    pub root: PathBuf,
    pub boxes: Vec<BoxStorageInfo>,
    pub total_bytes: u64,
    pub volume_free_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReclaimOptions {
    pub clear_temp_files: bool,
    pub clear_virtual_layer: bool,
    pub apply_snapshot_retention: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimOutcome {
    pub freed_bytes: u64,
    pub cleared_temp_files: bool,
    pub cleared_virtual_layer: bool,
    pub deleted_snapshots: Vec<String>,
}

#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::Io(e) => write!(f, "storage i/o: {e}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<io::Error> for StorageError {
    fn from(e: io::Error) -> Self {
        StorageError::Io(e)
    }
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn dir_bytes(root: &Path) -> Result<u64, StorageError> {
    let meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    if is_reparse(&meta) {
        return Ok(0);
    }
    if meta.is_file() {
        return Ok(meta.len());
    }
    if !meta.is_dir() {
        return Ok(0);
    }
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let entry = entry?;
            let meta = match fs::symlink_metadata(entry.path()) {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if is_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

pub(crate) fn box_storage_info(
    layout: &Layout,
    id: &BoxId,
) -> Result<BoxStorageInfo, StorageError> {
    let profile = layout.profile_dir(id);
    let profile_bytes = dir_bytes(&profile)?;
    let virtual_bytes = dir_bytes(&layout.virtual_dir(id))?;
    let snapshot_bytes = dir_bytes(&layout.snapshots_dir(id))?;
    let temp_bytes = dir_bytes(&profile.join("AppData").join("Local").join("Temp"))?;
    Ok(BoxStorageInfo {
        box_id: id.clone(),
        profile_bytes,
        virtual_bytes,
        snapshot_bytes,
        temp_bytes,
        reclaimable_bytes: temp_bytes.saturating_add(virtual_bytes),
        total_bytes: profile_bytes
            .saturating_add(virtual_bytes)
            .saturating_add(snapshot_bytes),
    })
}

pub(crate) fn volume_free_bytes(root: &Path) -> Option<u64> {
    let wide: Vec<u16> = root
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut available = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            Some(&mut available),
            Some(&mut total),
            Some(&mut free),
        )
    }
    .ok()?;
    Some(available)
}
