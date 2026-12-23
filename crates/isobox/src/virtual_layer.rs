//! Enumerate the file virtualization difference layer.

use std::fmt;
use std::fs;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::layout::Layout;
use crate::snapshot::DiffChange;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
pub const VIRTUAL_LAYER_DEFAULT_LIMIT: u32 = 500;
pub const VIRTUAL_LAYER_MAX_LIMIT: u32 = 5000;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VirtualLayerQuery {
    pub change: Option<DiffChange>,
    pub path_contains: Option<String>,
    pub is_tombstone: Option<bool>,
    pub offset: u32,
    /// 0 means [`VIRTUAL_LAYER_DEFAULT_LIMIT`]; otherwise 1..=5000.
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualLayerRecord {
    pub host_path: String,
    pub virtual_path: PathBuf,
    pub change: DiffChange,
    pub is_tombstone: bool,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualLayerPage {
    pub entries: Vec<VirtualLayerRecord>,
    pub total: u64,
    pub offset: u32,
    pub has_more: bool,
}

#[derive(Debug)]
pub enum VirtualLayerError {
    InvalidQuery(String),
    Io(io::Error),
}

impl fmt::Display for VirtualLayerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VirtualLayerError::InvalidQuery(msg) => {
                write!(f, "invalid virtual layer query: {msg}")
            }
            VirtualLayerError::Io(e) => write!(f, "virtual layer i/o: {e}"),
        }
    }
}

impl std::error::Error for VirtualLayerError {}

impl From<io::Error> for VirtualLayerError {
    fn from(e: io::Error) -> Self {
        VirtualLayerError::Io(e)
    }
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn host_path_for(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = rel
        .components()
        .map(|component| component.as_os_str().to_str().map(|part| part.to_string()));
    let drive = parts.next()??;
    if drive.len() != 1 || !drive.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let mut out = String::new();
    out.push(drive.as_bytes()[0].to_ascii_uppercase() as char);
    out.push(':');
    out.push('\\');
    let mut first = true;
    for part in parts {
        let part = part?;
        if !first {
            out.push('\\');
        }
        out.push_str(&part);
        first = false;
    }
    if first {
        return None;
    }
    Some(out)
}

fn scan_virtual(
    root: &Path,
    dir: &Path,
    out: &mut Vec<VirtualLayerRecord>,
) -> Result<(), VirtualLayerError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if dir == root
            && entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case(".tombstones")
        {
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if is_reparse(&meta) {
            continue;
        }
        if meta.is_dir() {
            scan_virtual(root, &path, out)?;
        } else if meta.is_file() {
            let Some(host_path) = host_path_for(root, &path) else {
                continue;
            };
            let host_exists = fs::metadata(&host_path)
                .map(|host_meta| host_meta.is_file())
                .unwrap_or(false);
            out.push(VirtualLayerRecord {
                host_path,
                virtual_path: path,
                change: if host_exists {
                    DiffChange::Modified
                } else {
                    DiffChange::Added
                },
                is_tombstone: false,
                size_bytes: meta.len(),
            });
        }
    }
    Ok(())
}

fn scan_tombstones(
    root: &Path,
    dir: &Path,
    out: &mut Vec<VirtualLayerRecord>,
) -> Result<(), VirtualLayerError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if is_reparse(&meta) {
            continue;
        }
        if meta.is_dir() {
            scan_tombstones(root, &path, out)?;
        } else if meta.is_file() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.contains(':') {
                continue;
            }
            let Some(host_path) = host_path_for(root, &path) else {
                continue;
            };
            out.push(VirtualLayerRecord {
                host_path,
                virtual_path: path,
                change: DiffChange::Removed,
                is_tombstone: true,
                size_bytes: 0,
            });
        }
    }
    Ok(())
}

pub(crate) fn list(
    layout: &Layout,
    id: &BoxId,
    query: &VirtualLayerQuery,
) -> Result<VirtualLayerPage, VirtualLayerError> {
    if query.limit > VIRTUAL_LAYER_MAX_LIMIT {
        return Err(VirtualLayerError::InvalidQuery(format!(
            "limit must be 0 or 1..={VIRTUAL_LAYER_MAX_LIMIT}"
        )));
    }
    let root = layout.virtual_dir(id);
    let mut records = Vec::new();
    match fs::symlink_metadata(&root) {
        Ok(meta) if !is_reparse(&meta) && meta.is_dir() => {
            scan_virtual(&root, &root, &mut records)?;
            let tombstones = root.join(".tombstones");
            scan_tombstones(&tombstones, &tombstones, &mut records)?;
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    records.retain(|record| {
        if let Some(change) = query.change {
            if record.change != change {
                return false;
            }
        }
        if let Some(tombstone) = query.is_tombstone {
            if record.is_tombstone != tombstone {
                return false;
            }
        }
        if let Some(needle) = &query.path_contains {
            if !record
                .host_path
                .to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase())
            {
                return false;
            }
        }
        true
    });
    records.sort_by(|a, b| {
        a.host_path
            .to_ascii_lowercase()
            .cmp(&b.host_path.to_ascii_lowercase())
            .then_with(|| a.virtual_path.cmp(&b.virtual_path))
    });
    let total = records.len() as u64;
    let offset = query.offset as usize;
    let limit = if query.limit == 0 {
        VIRTUAL_LAYER_DEFAULT_LIMIT as usize
    } else {
        query.limit as usize
    };
    let entries: Vec<VirtualLayerRecord> = records.into_iter().skip(offset).take(limit).collect();
    let has_more = (offset as u64).saturating_add(entries.len() as u64) < total;
    Ok(VirtualLayerPage {
        entries,
        total,
        offset: query.offset,
        has_more,
    })
}
