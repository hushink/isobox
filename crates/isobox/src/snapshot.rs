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
    let root = canonical_or_self(&source);
    let result = copy_dir_all(&source, &dest, &root);
    if result.is_err() {
        let _ = remove_entry(&dest);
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
    remove_entry(&dir)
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
    let root = canonical_or_self(&snap);
    copy_dir_all(&snap, &profile, &root)
}

/// Discard current box data, returning the box to its initial empty state.
pub fn reset(layout: &Layout, id: &BoxId) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    clear_dir(&layout.profile_dir(id))
}

/// A reset or empty-snapshot restore leaves the profile directory without
/// `NTUSER.DAT`; logging on in that state makes Windows discard the
/// ProfileList entry and use a temporary profile. Seed the profile from
/// Windows' default user template so the next logon loads a valid profile
/// inside the box again. Callers hold the box lock.
pub(crate) fn ensure_profile_seeded(profile_dir: &Path) -> Result<bool, SnapshotError> {
    if profile_dir.join("NTUSER.DAT").is_file() {
        return Ok(false);
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let template = PathBuf::from(format!(r"{drive}\Users\Default"));
    if !template.join("NTUSER.DAT").is_file() {
        return Err(SnapshotError::NotFound(template));
    }
    let root = canonical_or_self(&template);
    copy_dir_all(&template, profile_dir, &root)?;
    Ok(true)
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
    let profile = layout.profile_dir(id);
    ensure_no_reparse_components(&profile, rel_path)?;
    let source = profile.join(rel_path);
    let meta = match fs::symlink_metadata(&source) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(SnapshotError::NotFound(source));
        }
        Err(e) => return Err(e.into()),
    };
    if host_dest.exists() {
        return Err(SnapshotError::AlreadyExists(host_dest.to_path_buf()));
    }
    if let Some(parent) = host_dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let is_dir = meta.is_dir();
    let result = if is_dir {
        let root = canonical_or_self(&source);
        copy_dir_all(&source, host_dest, &root)
    } else {
        fs::copy(&source, host_dest)
            .map(|_| ())
            .map_err(SnapshotError::from)
    };
    if result.is_err() {
        let _ = remove_entry(host_dest);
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

/// Export must not follow a reparse point in any component of the relative
/// path, not just the final entry: a junction inside the profile could
/// otherwise expose files outside the box.
fn ensure_no_reparse_components(root: &Path, rel: &Path) -> Result<(), SnapshotError> {
    let mut current = root.to_path_buf();
    for component in rel.components() {
        let Component::Normal(part) = component else {
            continue;
        };
        current.push(part);
        let meta = match fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io_at(&current, e)),
        };
        if is_reparse(&meta) {
            return Err(SnapshotError::ReparsePointNotAllowed(current));
        }
    }
    Ok(())
}

fn canonical_or_self(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Whether a reparse point can safely be skipped while copying: links that
/// resolve inside `root` (Windows legacy profile junctions) or that are
/// dangling (junctions left pointing at the original C:\Users path after the
/// profile was moved) hold no data to leak. Links resolving outside the root
/// are rejected.
fn reparse_is_safe_to_skip(link: &Path, root: &Path) -> bool {
    match fs::canonicalize(link) {
        Ok(target) => target.starts_with(root),
        Err(_) => true,
    }
}

fn io_at(path: &Path, e: std::io::Error) -> SnapshotError {
    SnapshotError::IoAt(path.to_path_buf(), e)
}

fn copy_dir_all(src: &Path, dst: &Path, root: &Path) -> Result<(), SnapshotError> {
    fs::create_dir_all(dst).map_err(|e| io_at(dst, e))?;
    let entries = fs::read_dir(src).map_err(|e| io_at(src, e))?;
    for entry in entries {
        let entry = entry.map_err(|e| io_at(src, e))?;
        let entry_path = entry.path();
        let meta = entry.metadata().map_err(|e| io_at(&entry_path, e))?;
        let target = dst.join(entry.file_name());
        if is_reparse(&meta) {
            if reparse_is_safe_to_skip(&entry_path, root) {
                continue;
            }
            return Err(SnapshotError::ReparsePointNotAllowed(entry_path));
        }
        if meta.is_dir() {
            copy_dir_all(&entry_path, &target, root)?;
        } else if meta.is_file() {
            fs::copy(&entry_path, &target).map_err(|e| io_at(&entry_path, e))?;
        }
    }
    Ok(())
}

fn clear_dir(dir: &Path) -> Result<(), SnapshotError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_at(dir, e)),
    };
    if !meta.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|e| io_at(dir, e))? {
        let entry = entry.map_err(|e| io_at(dir, e))?;
        remove_entry(&entry.path())?;
    }
    Ok(())
}

/// Recursively delete an entry, clearing read-only attributes and never
/// following reparse points (Windows profiles contain dangling legacy
/// junctions; links are removed best-effort without touching targets).
fn remove_entry(path: &Path) -> Result<(), SnapshotError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_at(path, e)),
    };
    if is_reparse(&meta) {
        let _ = fs::remove_dir(path).or_else(|_| fs::remove_file(path));
        return Ok(());
    }
    clear_readonly(path, &meta);
    if meta.is_dir() {
        for entry in fs::read_dir(path).map_err(|e| io_at(path, e))? {
            let entry = entry.map_err(|e| io_at(path, e))?;
            remove_entry(&entry.path())?;
        }
        fs::remove_dir(path).map_err(|e| io_at(path, e))
    } else {
        fs::remove_file(path).map_err(|e| io_at(path, e))
    }
}

#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly(path: &Path, meta: &fs::Metadata) {
    if meta.permissions().readonly() {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }
}

#[derive(Debug)]
pub enum SnapshotError {
    NotFound(PathBuf),
    AlreadyExists(PathBuf),
    InvalidName(SnapshotNameError),
    InvalidExportPath(PathBuf),
    ReparsePointNotAllowed(PathBuf),
    Io(std::io::Error),
    IoAt(PathBuf, std::io::Error),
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
            SnapshotError::IoAt(p, e) => write!(f, "i/o error at {}: {e}", p.display()),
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
