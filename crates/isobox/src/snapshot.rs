//! File-level box data lifecycle: snapshots, restore, reset and export.
//! Callers must ensure the box has no active session before mutating data.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::io::Read;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf};
use std::ptr;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows::Win32::Security::{ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows::Win32::Storage::FileSystem::{FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW};
use windows::core::PCWSTR;

use crate::id::BoxId;
use crate::layout::{Layout, SnapshotNameError};
use crate::mapping::validate_host_path;
use crate::persistence::{SnapshotInfo, SnapshotKind};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Copy the box data directory into a new named snapshot.
pub fn create(layout: &Layout, id: &BoxId, name: &str) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    let dest = layout.snapshot_dir(id, name)?;
    let virtual_dest = layout.snapshot_virtual_dir(id, name)?;
    if dest.exists() || virtual_dest.exists() {
        return Err(SnapshotError::AlreadyExists(dest));
    }
    fs::create_dir_all(&dest).map_err(|e| io_at(&dest, e))?;
    let result = (|| -> Result<(), SnapshotError> {
        let source = layout.profile_dir(id);
        if source.exists() {
            let root = canonical_or_self(&source);
            copy_dir_all(&source, &dest, &root)?;
        }
        let virtual_source = layout.virtual_dir(id);
        if virtual_source.exists() {
            let meta =
                fs::symlink_metadata(&virtual_source).map_err(|e| io_at(&virtual_source, e))?;
            if is_reparse(&meta) || !meta.is_dir() {
                return Err(SnapshotError::ReparsePointNotAllowed(virtual_source));
            }
            let root = canonical_or_self(&virtual_source);
            copy_dir_all(&virtual_source, &virtual_dest, &root)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = remove_entry(&dest);
        let _ = remove_entry(&virtual_dest);
    }
    result
}

/// Compute snapshot metadata by walking the stored profile and virtual layers.
pub fn inspect(layout: &Layout, id: &BoxId, name: &str) -> Result<SnapshotInfo, SnapshotError> {
    ensure_box(layout, id)?;
    let snap = layout.snapshot_dir(id, name)?;
    if !snap.is_dir() {
        return Err(SnapshotError::NotFound(snap));
    }
    let mut size_bytes = 0u64;
    let mut file_count = 0u64;
    collect_stats(&snap, &mut size_bytes, &mut file_count)?;
    let virtual_snap = layout.snapshot_virtual_dir(id, name)?;
    if virtual_snap.is_dir() {
        collect_stats(&virtual_snap, &mut size_bytes, &mut file_count)?;
    }
    let created_at_ms = fs::metadata(&snap)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_else(crate::runtime::now_ms);
    Ok(SnapshotInfo {
        name: name.to_owned(),
        created_at_ms,
        kind: SnapshotKind::Manual,
        size_bytes,
        file_count,
    })
}

fn collect_stats(
    dir: &Path,
    size_bytes: &mut u64,
    file_count: &mut u64,
) -> Result<(), SnapshotError> {
    for entry in fs::read_dir(dir).map_err(|e| io_at(dir, e))? {
        let entry = entry.map_err(|e| io_at(dir, e))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| io_at(&path, e))?;
        if is_reparse(&meta) {
            continue;
        }
        if meta.is_dir() {
            collect_stats(&path, size_bytes, file_count)?;
        } else if meta.is_file() {
            *file_count = file_count.saturating_add(1);
            *size_bytes = size_bytes.saturating_add(meta.len());
        }
    }
    Ok(())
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
    remove_entry(&dir)?;
    let virtual_dir = layout.snapshot_virtual_dir(id, name)?;
    remove_entry(&virtual_dir)
}

/// Discard current box data and restore the named snapshot. The profile and
/// file-virtualization layer are staged into sibling directories and swapped
/// in so a failed restore leaves the existing box data untouched.
pub fn restore(layout: &Layout, id: &BoxId, name: &str) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    let snap = layout.snapshot_dir(id, name)?;
    if !snap.is_dir() {
        return Err(SnapshotError::NotFound(snap));
    }
    let snap_virtual = layout.snapshot_virtual_dir(id, name)?;
    let profile = layout.profile_dir(id);
    let virtual_dir = layout.virtual_dir(id);
    let box_dir = layout.box_dir(id);
    // Clean up staging directories left by a crash of an earlier restore.
    if let Ok(entries) = fs::read_dir(&box_dir) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(".restore-") {
                let _ = remove_entry(&entry.path());
            }
        }
    }
    let nonce = BoxId::generate();
    let stage_profile = box_dir.join(format!(".restore-stage-profile-{}", nonce.as_str()));
    let backup_profile = box_dir.join(format!(".restore-backup-profile-{}", nonce.as_str()));
    let stage_virtual = box_dir.join(format!(".restore-stage-virtual-{}", nonce.as_str()));
    let backup_virtual = box_dir.join(format!(".restore-backup-virtual-{}", nonce.as_str()));
    let root = canonical_or_self(&snap);
    if let Err(e) = copy_dir_all(&snap, &stage_profile, &root) {
        let _ = remove_entry(&stage_profile);
        return Err(e);
    }
    let has_snapshot_virtual = match fs::symlink_metadata(&snap_virtual) {
        Ok(meta) => {
            if is_reparse(&meta) || !meta.is_dir() {
                let _ = remove_entry(&stage_profile);
                return Err(SnapshotError::ReparsePointNotAllowed(snap_virtual));
            }
            let virtual_root = canonical_or_self(&snap_virtual);
            if let Err(e) = copy_dir_all(&snap_virtual, &stage_virtual, &virtual_root) {
                let _ = remove_entry(&stage_profile);
                let _ = remove_entry(&stage_virtual);
                return Err(e);
            }
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => {
            let _ = remove_entry(&stage_profile);
            return Err(io_at(&snap_virtual, e));
        }
    };
    let had_profile = profile.is_dir();
    if had_profile && let Err(e) = copy_dacl(&profile, &stage_profile) {
        let _ = remove_entry(&stage_profile);
        let _ = remove_entry(&stage_virtual);
        return Err(io_at(&profile, e));
    }
    let had_virtual = match fs::symlink_metadata(&virtual_dir) {
        Ok(meta) => {
            if is_reparse(&meta) {
                let _ = remove_entry(&stage_profile);
                let _ = remove_entry(&stage_virtual);
                return Err(SnapshotError::ReparsePointNotAllowed(virtual_dir));
            }
            if !meta.is_dir() {
                let _ = remove_entry(&stage_profile);
                let _ = remove_entry(&stage_virtual);
                return Err(io_at(
                    &virtual_dir,
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "virtual store is not a directory",
                    ),
                ));
            }
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => {
            let _ = remove_entry(&stage_profile);
            let _ = remove_entry(&stage_virtual);
            return Err(io_at(&virtual_dir, e));
        }
    };
    if had_virtual
        && has_snapshot_virtual
        && let Err(e) = copy_dacl(&virtual_dir, &stage_virtual)
    {
        let _ = remove_entry(&stage_profile);
        let _ = remove_entry(&stage_virtual);
        return Err(io_at(&virtual_dir, e));
    }
    if had_profile && let Err(e) = fs::rename(&profile, &backup_profile) {
        let _ = remove_entry(&stage_profile);
        let _ = remove_entry(&stage_virtual);
        return Err(io_at(&profile, e));
    }
    if had_virtual && let Err(e) = fs::rename(&virtual_dir, &backup_virtual) {
        if had_profile {
            let _ = fs::rename(&backup_profile, &profile);
        }
        let _ = remove_entry(&stage_profile);
        let _ = remove_entry(&stage_virtual);
        return Err(io_at(&virtual_dir, e));
    }
    if let Err(e) = fs::rename(&stage_profile, &profile) {
        if had_profile {
            let _ = fs::rename(&backup_profile, &profile);
        }
        if had_virtual {
            let _ = fs::rename(&backup_virtual, &virtual_dir);
        }
        let _ = remove_entry(&stage_profile);
        let _ = remove_entry(&stage_virtual);
        return Err(io_at(&profile, e));
    }
    if has_snapshot_virtual && let Err(e) = fs::rename(&stage_virtual, &virtual_dir) {
        let _ = fs::rename(&profile, &stage_profile);
        if had_profile {
            let _ = fs::rename(&backup_profile, &profile);
        }
        if had_virtual {
            let _ = fs::rename(&backup_virtual, &virtual_dir);
        }
        let _ = remove_entry(&stage_profile);
        let _ = remove_entry(&stage_virtual);
        return Err(io_at(&virtual_dir, e));
    }
    if had_profile {
        let _ = remove_entry(&backup_profile);
    }
    if had_virtual {
        let _ = remove_entry(&backup_virtual);
    }
    if !has_snapshot_virtual {
        let _ = remove_entry(&stage_virtual);
    }
    Ok(())
}

/// Give a staged restore directory the same DACL as the existing profile
/// (host full control plus sandbox account full control).
fn copy_dacl(src: &Path, dst: &Path) -> io::Result<()> {
    let src_w = to_wide(src);
    let dst_w = to_wide(dst);
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        let err = GetNamedSecurityInfoW(
            PCWSTR(src_w.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        );
        if err.is_err() {
            return Err(io::Error::from_raw_os_error(err.0 as i32));
        }
        let set = SetNamedSecurityInfoW(
            PCWSTR(dst_w.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        );
        LocalFree(Some(HLOCAL(sd.0)));
        if set.is_err() {
            return Err(io::Error::from_raw_os_error(set.0 as i32));
        }
    }
    Ok(())
}

fn to_wide(path: &Path) -> Vec<u16> {
    path.to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect()
}

/// Discard current box data, returning the box to its initial empty state.
pub fn reset(layout: &Layout, id: &BoxId) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    clear_dir(&layout.profile_dir(id))?;
    remove_entry(&layout.virtual_dir(id))
}

pub(crate) fn clear_virtual_layer(layout: &Layout, id: &BoxId) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    let path = layout.virtual_dir(id);
    match fs::symlink_metadata(&path) {
        Ok(meta) if is_reparse(&meta) => Err(SnapshotError::ReparsePointNotAllowed(path)),
        Ok(meta) if meta.is_dir() => remove_entry(&path),
        Ok(_) => Err(io_at(
            &path,
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "virtual store is not a directory",
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_at(&path, e)),
    }
}

pub(crate) fn clear_profile_temp(layout: &Layout, id: &BoxId) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    let path = layout
        .profile_dir(id)
        .join("AppData")
        .join("Local")
        .join("Temp");
    match fs::symlink_metadata(&path) {
        Ok(meta) if is_reparse(&meta) => Err(SnapshotError::ReparsePointNotAllowed(path)),
        Ok(meta) if meta.is_dir() => clear_dir(&path),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_at(&path, e)),
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ExportArea {
    Profile,
    Virtual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum DiffLayer {
    Profile,
    Virtual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum DiffChange {
    Added,
    Modified,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    pub layer: DiffLayer,
    pub path: PathBuf,
    pub change: DiffChange,
    pub old_size_bytes: Option<u64>,
    pub new_size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSummary {
    pub added_files: u64,
    pub modified_files: u64,
    pub removed_files: u64,
    pub total_changes: u64,
    pub added_bytes: u64,
    pub modified_bytes: u64,
    pub removed_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDiff {
    pub from_snapshot: Option<String>,
    pub to_snapshot: Option<String>,
    pub entries: Vec<DiffEntry>,
    pub summary: DiffSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePlan {
    pub snapshot: String,
    pub entries: Vec<DiffEntry>,
    pub summary: DiffSummary,
    pub bytes_to_reclaim: u64,
    pub bytes_to_restore: u64,
}

/// Options for executing a restore while handling the current box state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RestoreOptions {
    /// Capture current profile/virtual data as a `pre-restore` snapshot first.
    pub preserve_current_snapshot: bool,
    /// Terminate an active session owned by this library before restoring.
    pub terminate_active_session: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreOutcome {
    pub restored_snapshot: String,
    pub pre_restore_snapshot: Option<String>,
    pub terminated_session_id: Option<u64>,
}

struct FileEntry {
    path: PathBuf,
    full_path: PathBuf,
    size: u64,
}

struct LayerRoots {
    profile: PathBuf,
    virtual_dir: PathBuf,
}

/// Compare a snapshot to the current box state (snapshot -> current).
pub fn diff_snapshot_to_current(
    layout: &Layout,
    id: &BoxId,
    name: &str,
) -> Result<SnapshotDiff, SnapshotError> {
    let snapshot = snapshot_roots(layout, id, name)?;
    let current = current_roots(layout, id);
    let entries = diff_roots(&snapshot, &current)?;
    let summary = summarize(&entries);
    Ok(SnapshotDiff {
        from_snapshot: Some(name.to_owned()),
        to_snapshot: None,
        entries,
        summary,
    })
}

/// Compare two stored snapshots (from -> to).
pub fn diff_snapshots(
    layout: &Layout,
    id: &BoxId,
    from: &str,
    to: &str,
) -> Result<SnapshotDiff, SnapshotError> {
    let from_roots = snapshot_roots(layout, id, from)?;
    let to_roots = snapshot_roots(layout, id, to)?;
    let entries = diff_roots(&from_roots, &to_roots)?;
    let summary = summarize(&entries);
    Ok(SnapshotDiff {
        from_snapshot: Some(from.to_owned()),
        to_snapshot: Some(to.to_owned()),
        entries,
        summary,
    })
}

/// Preview restoring a snapshot: changes are expressed as current -> snapshot.
pub fn plan_restore(layout: &Layout, id: &BoxId, name: &str) -> Result<RestorePlan, SnapshotError> {
    let current = current_roots(layout, id);
    let snapshot = snapshot_roots(layout, id, name)?;
    let entries = diff_roots(&current, &snapshot)?;
    let summary = summarize(&entries);
    let bytes_to_reclaim = summary.removed_bytes;
    let bytes_to_restore = summary.added_bytes.saturating_add(summary.modified_bytes);
    Ok(RestorePlan {
        snapshot: name.to_owned(),
        entries,
        summary,
        bytes_to_reclaim,
        bytes_to_restore,
    })
}

fn snapshot_roots(layout: &Layout, id: &BoxId, name: &str) -> Result<LayerRoots, SnapshotError> {
    ensure_box(layout, id)?;
    let snap = layout.snapshot_dir(id, name)?;
    if !snap.is_dir() {
        return Err(SnapshotError::NotFound(snap));
    }
    Ok(LayerRoots {
        profile: snap,
        virtual_dir: layout.snapshot_virtual_dir(id, name)?,
    })
}

fn current_roots(layout: &Layout, id: &BoxId) -> LayerRoots {
    LayerRoots {
        profile: layout.profile_dir(id),
        virtual_dir: layout.virtual_dir(id),
    }
}

fn diff_roots(from: &LayerRoots, to: &LayerRoots) -> Result<Vec<DiffEntry>, SnapshotError> {
    let mut entries = Vec::new();
    diff_layer(DiffLayer::Profile, &from.profile, &to.profile, &mut entries)?;
    diff_layer(
        DiffLayer::Virtual,
        &from.virtual_dir,
        &to.virtual_dir,
        &mut entries,
    )?;
    Ok(entries)
}

fn diff_layer(
    layer: DiffLayer,
    from_root: &Path,
    to_root: &Path,
    out: &mut Vec<DiffEntry>,
) -> Result<(), SnapshotError> {
    let from = scan_layer(from_root)?;
    let to = scan_layer(to_root)?;
    let mut keys: BTreeSet<String> = BTreeSet::new();
    keys.extend(from.keys().cloned());
    keys.extend(to.keys().cloned());
    for key in keys {
        match (from.get(&key), to.get(&key)) {
            (Some(old), None) => out.push(DiffEntry {
                layer,
                path: old.path.clone(),
                change: DiffChange::Removed,
                old_size_bytes: Some(old.size),
                new_size_bytes: None,
            }),
            (None, Some(new)) => out.push(DiffEntry {
                layer,
                path: new.path.clone(),
                change: DiffChange::Added,
                old_size_bytes: None,
                new_size_bytes: Some(new.size),
            }),
            (Some(old), Some(new)) => {
                if !files_equal(old, new)? {
                    out.push(DiffEntry {
                        layer,
                        path: new.path.clone(),
                        change: DiffChange::Modified,
                        old_size_bytes: Some(old.size),
                        new_size_bytes: Some(new.size),
                    });
                }
            }
            (None, None) => {}
        }
    }
    Ok(())
}

fn summarize(entries: &[DiffEntry]) -> DiffSummary {
    let mut summary = DiffSummary::default();
    for entry in entries {
        summary.total_changes = summary.total_changes.saturating_add(1);
        match entry.change {
            DiffChange::Added => {
                summary.added_files = summary.added_files.saturating_add(1);
                summary.added_bytes = summary
                    .added_bytes
                    .saturating_add(entry.new_size_bytes.unwrap_or(0));
            }
            DiffChange::Modified => {
                summary.modified_files = summary.modified_files.saturating_add(1);
                summary.modified_bytes = summary
                    .modified_bytes
                    .saturating_add(entry.new_size_bytes.unwrap_or(0));
            }
            DiffChange::Removed => {
                summary.removed_files = summary.removed_files.saturating_add(1);
                summary.removed_bytes = summary
                    .removed_bytes
                    .saturating_add(entry.old_size_bytes.unwrap_or(0));
            }
        }
    }
    summary
}

fn scan_layer(root: &Path) -> Result<std::collections::BTreeMap<String, FileEntry>, SnapshotError> {
    let mut out = std::collections::BTreeMap::new();
    let meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(io_at(root, e)),
    };
    if is_reparse(&meta) {
        return Err(SnapshotError::ReparsePointNotAllowed(root.to_path_buf()));
    }
    if !meta.is_dir() {
        return Ok(out);
    }
    scan_dir(root, root, &mut out)?;
    Ok(out)
}

fn scan_dir(
    root: &Path,
    dir: &Path,
    out: &mut std::collections::BTreeMap<String, FileEntry>,
) -> Result<(), SnapshotError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_at(dir, e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| io_at(dir, e))?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_at(&path, e)),
        };
        if is_reparse(&meta) {
            continue;
        }
        if meta.is_dir() {
            scan_dir(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map(Path::to_path_buf)
                .unwrap_or_else(|_| path.clone());
            let key = rel.to_string_lossy().to_lowercase();
            out.insert(
                key,
                FileEntry {
                    path: rel,
                    full_path: path,
                    size: meta.len(),
                },
            );
        }
    }
    Ok(())
}

fn files_equal(old: &FileEntry, new: &FileEntry) -> Result<bool, SnapshotError> {
    if old.size != new.size {
        return Ok(false);
    }
    let open = |entry: &FileEntry| match fs::File::open(&entry.full_path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_at(&entry.full_path, e)),
    };
    let (Some(mut old_file), Some(mut new_file)) = (open(old)?, open(new)?) else {
        return Ok(false);
    };
    let mut old_buf = vec![0u8; 64 * 1024];
    let mut new_buf = vec![0u8; 64 * 1024];
    loop {
        let old_len =
            read_full(&mut old_file, &mut old_buf).map_err(|e| io_at(&old.full_path, e))?;
        let new_len =
            read_full(&mut new_file, &mut new_buf).map_err(|e| io_at(&new.full_path, e))?;
        if old_len != new_len || old_buf[..old_len] != new_buf[..new_len] {
            return Ok(false);
        }
        if old_len == 0 {
            return Ok(true);
        }
    }
}

fn read_full(file: &mut fs::File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..])? {
            0 => break,
            n => total += n,
        }
    }
    Ok(total)
}

/// Copy a file or directory from the box profile to an explicit host path.
pub fn export(
    layout: &Layout,
    id: &BoxId,
    rel_path: &Path,
    host_dest: &Path,
) -> Result<(), SnapshotError> {
    export_area(layout, id, ExportArea::Profile, rel_path, host_dest)
}

/// Copy a file or directory (relative to the selected box layer) to an
/// explicit host path. Read-write mappings are not involved. Export is
/// allowed during an active session: every component is opened without
/// following reparse points and the opened handle's final path is verified to
/// stay inside the selected layer root, so a concurrent junction swap by the
/// sandbox cannot read files outside the layer.
pub fn export_area(
    layout: &Layout,
    id: &BoxId,
    area: ExportArea,
    rel_path: &Path,
    host_dest: &Path,
) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    validate_rel_path(rel_path)?;
    validate_host_path(host_dest)
        .map_err(|_| SnapshotError::InvalidExportPath(host_dest.to_path_buf()))?;
    let layer_root = match area {
        ExportArea::Profile => layout.profile_dir(id),
        ExportArea::Virtual => layout.virtual_dir(id),
    };
    ensure_no_reparse_components(&layer_root, rel_path)?;
    let source = layer_root.join(rel_path);
    if host_dest.exists() {
        return Err(SnapshotError::AlreadyExists(host_dest.to_path_buf()));
    }
    let root = match open_no_follow(&layer_root) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(SnapshotError::NotFound(layer_root));
        }
        Err(e) => return Err(io_at(&layer_root, e)),
    };
    let root_meta = root.metadata().map_err(|e| io_at(&layer_root, e))?;
    if is_reparse(&root_meta) || !root_meta.is_dir() {
        return Err(SnapshotError::ReparsePointNotAllowed(layer_root));
    }
    let root_final = final_path(&root).map_err(|e| io_at(&layer_root, e))?;
    let opened = open_verified(&root_final, &source)?;
    if let Some(parent) = host_dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let meta = opened.metadata().map_err(|e| io_at(&source, e))?;
    let result = if meta.is_dir() {
        copy_dir_verified(&root_final, &source, host_dest)
    } else {
        copy_opened_file(opened, host_dest)
    };
    if result.is_err() {
        let _ = remove_entry(host_dest);
    }
    result
}

fn open_no_follow(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn final_path(file: &fs::File) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 512];
    loop {
        let len = unsafe {
            GetFinalPathNameByHandleW(HANDLE(file.as_raw_handle()), &mut buf, FILE_NAME_NORMALIZED)
        };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let len = len as usize;
        if len >= buf.len() {
            buf.resize(len + 1, 0);
            continue;
        }
        return Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len])));
    }
}

fn path_within(path: &Path, root: &Path) -> bool {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_lowercase()
    };
    let p = norm(path);
    let r = norm(root);
    let r = r.trim_end_matches('\\');
    p == r || p.strip_prefix(r).is_some_and(|rest| rest.starts_with('\\'))
}

fn open_verified(root_final: &Path, path: &Path) -> Result<fs::File, SnapshotError> {
    let file = match open_no_follow(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(SnapshotError::NotFound(path.to_path_buf()));
        }
        Err(e) => return Err(io_at(path, e)),
    };
    let meta = file.metadata().map_err(|e| io_at(path, e))?;
    if is_reparse(&meta) {
        return Err(SnapshotError::ReparsePointNotAllowed(path.to_path_buf()));
    }
    let real = final_path(&file).map_err(|e| io_at(path, e))?;
    if !path_within(&real, root_final) {
        return Err(SnapshotError::ReparsePointNotAllowed(path.to_path_buf()));
    }
    Ok(file)
}

fn copy_opened_file(mut src: fs::File, host_dest: &Path) -> Result<(), SnapshotError> {
    let mut dst = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(host_dest)
    {
        Ok(dst) => dst,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(SnapshotError::AlreadyExists(host_dest.to_path_buf()));
        }
        Err(e) => return Err(io_at(host_dest, e)),
    };
    io::copy(&mut src, &mut dst).map_err(|e| io_at(host_dest, e))?;
    Ok(())
}

fn copy_dir_verified(
    root_final: &Path,
    src_dir: &Path,
    dst_dir: &Path,
) -> Result<(), SnapshotError> {
    fs::create_dir_all(dst_dir).map_err(|e| io_at(dst_dir, e))?;
    let entries = fs::read_dir(src_dir).map_err(|e| io_at(src_dir, e))?;
    for entry in entries {
        let entry = entry.map_err(|e| io_at(src_dir, e))?;
        let src = src_dir.join(entry.file_name());
        let dst = dst_dir.join(entry.file_name());
        let opened = match open_verified(root_final, &src) {
            Ok(opened) => opened,
            // The sandbox may remove temporary files while we walk a live box.
            Err(SnapshotError::NotFound(_)) => continue,
            Err(e) => return Err(e),
        };
        let meta = opened.metadata().map_err(|e| io_at(&src, e))?;
        if meta.is_dir() {
            copy_dir_verified(root_final, &src, &dst)?;
        } else {
            copy_opened_file(opened, &dst)?;
        }
    }
    Ok(())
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
            copy_file_with_retry(&entry_path, &target)?;
        }
    }
    Ok(())
}

/// The user profile service can hold registry hive files (NTUSER.DAT,
/// UsrClass.dat) briefly after the last sandbox process exits; retry sharing
/// violations while the profile unloads.
fn copy_file_with_retry(src: &Path, dst: &Path) -> Result<(), SnapshotError> {
    for attempt in 0..40 {
        match fs::copy(src, dst) {
            Ok(_) => return Ok(()),
            Err(e) if matches!(e.raw_os_error(), Some(32 | 33)) && attempt < 39 => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(io_at(src, e)),
        }
    }
    unreachable!("retry loop always returns")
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
        remove_dir_with_retry(path)
    } else {
        remove_file_with_retry(path)
    }
}

fn is_transient_sharing(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32 | 33))
}

fn remove_file_with_retry(path: &Path) -> Result<(), SnapshotError> {
    for attempt in 0..40 {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if is_transient_sharing(&e) && attempt < 39 => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(io_at(path, e)),
        }
    }
    unreachable!("retry loop always returns")
}

fn remove_dir_with_retry(path: &Path) -> Result<(), SnapshotError> {
    for attempt in 0..40 {
        match fs::remove_dir(path) {
            Ok(()) => return Ok(()),
            Err(e) if is_transient_sharing(&e) && attempt < 39 => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(io_at(path, e)),
        }
    }
    unreachable!("retry loop always returns")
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
    InvalidArchive(String),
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
            SnapshotError::InvalidArchive(msg) => {
                write!(f, "invalid snapshot archive: {msg}")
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
