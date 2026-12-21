//! File-level box data lifecycle: snapshots, restore, reset and export.
//! Callers must ensure the box has no active session before mutating data.

use std::fmt;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::id::BoxId;
use crate::layout::{Layout, SnapshotNameError};
use crate::mapping::validate_host_path;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Copy the box data directory into a new named snapshot.
pub fn create(layout: &Layout, id: &BoxId, name: &str) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    let dest = layout.snapshot_dir(id, name)?;
    if dest.exists() {
        return Err(SnapshotError::AlreadyExists(dest));
    }
    let source = layout.profile_dir(id);
    if !source.exists() {
        // Box has never run: its profile directory is created on first logon.
        return Ok(fs::create_dir_all(&dest)?);
    }
    let result = copy_dir_all(&source, &dest);
    if result.is_err() {
        let _ = fs::remove_dir_all(&dest);
    }
    result
}

pub fn list(layout: &Layout, id: &BoxId) -> Result<Vec<String>, SnapshotError> {
    ensure_box(layout, id)?;
    let dir = layout.snapshots_dir(id);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if layout.snapshot_dir(id, name).is_ok() {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

pub fn delete(layout: &Layout, id: &BoxId, name: &str) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    let dir = layout.snapshot_dir(id, name)?;
    if !dir.is_dir() {
        return Err(SnapshotError::NotFound(dir));
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

/// Discard current box data and restore the named snapshot.
pub fn restore(layout: &Layout, id: &BoxId, name: &str) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    let snap = layout.snapshot_dir(id, name)?;
    if !snap.is_dir() {
        return Err(SnapshotError::NotFound(snap));
    }
    let profile = layout.profile_dir(id);
    clear_dir(&profile)?;
    // shortcut: non-atomic restore; upgrade if crash consistency of restore matters.
    copy_dir_all(&snap, &profile)
}

/// Discard current box data, returning the box to its initial empty state.
pub fn reset(layout: &Layout, id: &BoxId) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    clear_dir(&layout.profile_dir(id))
}

/// Copy a file or directory (relative to the box data directory) to an
/// explicit host path. Read-write mappings are not involved.
pub fn export(
    layout: &Layout,
    id: &BoxId,
    rel_path: &Path,
    host_dest: &Path,
) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    validate_rel_path(rel_path)?;
    validate_host_path(host_dest)
        .map_err(|_| SnapshotError::InvalidExportPath(host_dest.to_path_buf()))?;
    let source = layout.profile_dir(id).join(rel_path);
    let meta = match fs::symlink_metadata(&source) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(SnapshotError::NotFound(source));
        }
        Err(e) => return Err(e.into()),
    };
    if is_reparse(&meta) {
        return Err(SnapshotError::ReparsePointNotAllowed(source));
    }
    if host_dest.exists() {
        return Err(SnapshotError::AlreadyExists(host_dest.to_path_buf()));
    }
    if let Some(parent) = host_dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let is_dir = meta.is_dir();
    let result = if is_dir {
        copy_dir_all(&source, host_dest)
    } else {
        fs::copy(&source, host_dest)
            .map(|_| ())
            .map_err(SnapshotError::from)
    };
    if result.is_err() {
        let _ = if is_dir {
            fs::remove_dir_all(host_dest)
        } else {
            fs::remove_file(host_dest)
        };
    }
    result
}

fn ensure_box(layout: &Layout, id: &BoxId) -> Result<(), SnapshotError> {
    if layout.meta_path(id).is_file() {
        Ok(())
    } else {
        Err(SnapshotError::NotFound(layout.box_dir(id)))
    }
}

fn validate_rel_path(rel: &Path) -> Result<(), SnapshotError> {
    if rel.is_absolute() {
        return Err(SnapshotError::InvalidExportPath(rel.to_path_buf()));
    }
    let mut has_normal = false;
    for component in rel.components() {
        match component {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            _ => return Err(SnapshotError::InvalidExportPath(rel.to_path_buf())),
        }
    }
    if !has_normal {
        return Err(SnapshotError::InvalidExportPath(rel.to_path_buf()));
    }
    Ok(())
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), SnapshotError> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        let target = dst.join(entry.file_name());
        if is_reparse(&meta) {
            return Err(SnapshotError::ReparsePointNotAllowed(entry.path()));
        }
        if meta.is_dir() {
            copy_dir_all(&entry.path(), &target)?;
        } else if meta.is_file() {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn clear_dir(dir: &Path) -> Result<(), SnapshotError> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_dir() {
            if is_reparse(&meta) {
                fs::remove_dir(entry.path())?;
            } else {
                fs::remove_dir_all(entry.path())?;
            }
        } else {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[derive(Debug)]
pub enum SnapshotError {
    NotFound(PathBuf),
    AlreadyExists(PathBuf),
    InvalidName(SnapshotNameError),
    InvalidExportPath(PathBuf),
    ReparsePointNotAllowed(PathBuf),
    Io(std::io::Error),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnapshotError::NotFound(p) => write!(f, "not found: {}", p.display()),
            SnapshotError::AlreadyExists(p) => write!(f, "already exists: {}", p.display()),
            SnapshotError::InvalidName(e) => write!(f, "invalid snapshot name: {e}"),
            SnapshotError::InvalidExportPath(p) => {
                write!(f, "invalid export path: {}", p.display())
            }
            SnapshotError::ReparsePointNotAllowed(p) => {
                write!(f, "reparse points are not followed: {}", p.display())
            }
            SnapshotError::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for SnapshotError {}

impl From<std::io::Error> for SnapshotError {
    fn from(e: std::io::Error) -> Self {
        SnapshotError::Io(e)
    }
}

impl From<SnapshotNameError> for SnapshotError {
    fn from(e: SnapshotNameError) -> Self {
        SnapshotError::InvalidName(e)
    }
}
