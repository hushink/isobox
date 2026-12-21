//! File-level box data lifecycle: snapshots, restore, reset and export.
//! Callers must ensure the box has no active session before mutating data.

use std::fmt;
use std::fs;
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf};
use std::ptr;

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

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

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

/// Discard current box data and restore the named snapshot. The snapshot is
/// staged into a sibling directory and swapped in so a failed restore leaves
/// the existing profile untouched.
pub fn restore(layout: &Layout, id: &BoxId, name: &str) -> Result<(), SnapshotError> {
    ensure_box(layout, id)?;
    let snap = layout.snapshot_dir(id, name)?;
    if !snap.is_dir() {
        return Err(SnapshotError::NotFound(snap));
    }
    let profile = layout.profile_dir(id);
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
    let stage = box_dir.join(format!(".restore-stage-{}", nonce.as_str()));
    let backup = box_dir.join(format!(".restore-backup-{}", nonce.as_str()));
    let root = canonical_or_self(&snap);
    if let Err(e) = copy_dir_all(&snap, &stage, &root) {
        let _ = remove_entry(&stage);
        return Err(e);
    }
    let had_profile = profile.is_dir();
    if had_profile {
        if let Err(e) = copy_dacl(&profile, &stage) {
            let _ = remove_entry(&stage);
            return Err(io_at(&profile, e));
        }
        if let Err(e) = fs::rename(&profile, &backup) {
            let _ = remove_entry(&stage);
            return Err(io_at(&profile, e));
        }
    }
    if let Err(e) = fs::rename(&stage, &profile) {
        let _ = remove_entry(&stage);
        if had_profile {
            let _ = fs::rename(&backup, &profile);
        }
        return Err(io_at(&profile, e));
    }
    if had_profile {
        let _ = remove_entry(&backup);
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
/// explicit host path. Read-write mappings are not involved. Export is
/// allowed during an active session: every component is opened without
/// following reparse points and the opened handle's final path is verified to
/// stay inside the box profile, so a concurrent junction swap by the sandbox
/// cannot read files outside the box.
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
    if host_dest.exists() {
        return Err(SnapshotError::AlreadyExists(host_dest.to_path_buf()));
    }
    let root = match open_no_follow(&profile) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(SnapshotError::NotFound(profile));
        }
        Err(e) => return Err(io_at(&profile, e)),
    };
    let root_meta = root.metadata().map_err(|e| io_at(&profile, e))?;
    if is_reparse(&root_meta) || !root_meta.is_dir() {
        return Err(SnapshotError::ReparsePointNotAllowed(profile));
    }
    let root_final = final_path(&root).map_err(|e| io_at(&profile, e))?;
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
