//! Versioned snapshot archive export/import with path-safety validation.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::layout::Layout;
use crate::persistence::{SnapshotInfo, SnapshotKind};
use crate::snapshot::{self, SnapshotError};

pub const SNAPSHOT_ARCHIVE_VERSION: u32 = 1;
const MAGIC: &[u8; 8] = b"ISOBXSNP";
const HEADER_BYTES: usize = 16;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 100_000;
const MAX_PATH_CHARS: usize = 1024;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotArchiveInfo {
    pub path: PathBuf,
    pub snapshot: String,
    pub version: u32,
    pub file_count: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ArchiveLayer {
    Profile,
    Virtual,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveEntry {
    layer: ArchiveLayer,
    path: String,
    size_bytes: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveManifest {
    version: u32,
    snapshot_name: String,
    snapshot_kind: SnapshotKind,
    created_at_ms: u64,
    entries: Vec<ArchiveEntry>,
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn invalid(msg: impl Into<String>) -> SnapshotError {
    SnapshotError::InvalidArchive(msg.into())
}

fn collect_files(
    root: &Path,
    dir: &Path,
    layer: ArchiveLayer,
    out: &mut Vec<(ArchiveLayer, String, u64, PathBuf)>,
) -> Result<(), SnapshotError> {
    let entries = fs::read_dir(dir).map_err(|e| SnapshotError::IoAt(dir.to_path_buf(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| SnapshotError::IoAt(dir.to_path_buf(), e))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| SnapshotError::IoAt(path.clone(), e))?;
        if is_reparse(&meta) {
            return Err(SnapshotError::ReparsePointNotAllowed(path));
        }
        if meta.is_dir() {
            collect_files(root, &path, layer, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| SnapshotError::InvalidExportPath(path.clone()))?;
            let mut parts = Vec::new();
            for component in rel.components() {
                let Component::Normal(part) = component else {
                    return Err(SnapshotError::InvalidExportPath(path));
                };
                let Some(part) = part.to_str() else {
                    return Err(SnapshotError::InvalidExportPath(path));
                };
                parts.push(part.to_string());
            }
            let rel = parts.join("/");
            validate_archive_path(&rel)?;
            out.push((layer, rel, meta.len(), path));
        }
    }
    Ok(())
}

fn validate_archive_path(path: &str) -> Result<Vec<String>, SnapshotError> {
    if path.is_empty()
        || path.len() > MAX_PATH_CHARS
        || path.contains('\\')
        || path.contains(':')
        || path.chars().any(|c| c.is_control())
    {
        return Err(invalid(format!("unsafe archive path: {path:?}")));
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.ends_with(' ')
            || part.ends_with('.')
            || part
                .chars()
                .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(invalid(format!("unsafe archive path: {path:?}")));
        }
        parts.push(part.to_string());
    }
    Ok(parts)
}

pub(crate) fn export(
    layout: &Layout,
    id: &BoxId,
    name: &str,
    dest: &Path,
    kind: SnapshotKind,
    created_at_ms: u64,
) -> Result<SnapshotArchiveInfo, SnapshotError> {
    let snap = layout.snapshot_dir(id, name)?;
    if !snap.is_dir() {
        return Err(SnapshotError::NotFound(snap));
    }
    if dest.exists() {
        return Err(SnapshotError::AlreadyExists(dest.to_path_buf()));
    }
    let mut files = Vec::new();
    collect_files(&snap, &snap, ArchiveLayer::Profile, &mut files)?;
    let snap_virtual = layout.snapshot_virtual_dir(id, name)?;
    match fs::symlink_metadata(&snap_virtual) {
        Ok(meta) if is_reparse(&meta) => {
            return Err(SnapshotError::ReparsePointNotAllowed(snap_virtual));
        }
        Ok(meta) if meta.is_dir() => {
            collect_files(
                &snap_virtual,
                &snap_virtual,
                ArchiveLayer::Virtual,
                &mut files,
            )?;
        }
        Ok(_) => return Err(invalid("snapshot virtual layer is not a directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(SnapshotError::IoAt(snap_virtual, e)),
    }
    files.sort_by(|a, b| {
        let layer = |layer: ArchiveLayer| match layer {
            ArchiveLayer::Profile => 0,
            ArchiveLayer::Virtual => 1,
        };
        layer(a.0)
            .cmp(&layer(b.0))
            .then_with(|| a.1.to_ascii_lowercase().cmp(&b.1.to_ascii_lowercase()))
    });
    if files.len() > MAX_ENTRIES {
        return Err(invalid("too many files for snapshot archive"));
    }
    let manifest = ArchiveManifest {
        version: SNAPSHOT_ARCHIVE_VERSION,
        snapshot_name: name.to_string(),
        snapshot_kind: kind,
        created_at_ms,
        entries: files
            .iter()
            .map(|(layer, path, size, _)| ArchiveEntry {
                layer: *layer,
                path: path.clone(),
                size_bytes: *size,
            })
            .collect(),
    };
    let manifest_bytes =
        serde_json::to_vec(&manifest).map_err(|e| invalid(format!("manifest: {e}")))?;
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(invalid("snapshot archive manifest is too large"));
    }
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_file_name(format!(
        ".snapshot-archive.tmp-{}",
        BoxId::generate().as_str()
    ));
    let result = (|| -> Result<SnapshotArchiveInfo, SnapshotError> {
        let mut out = File::create(&tmp)?;
        out.write_all(MAGIC)?;
        out.write_all(&SNAPSHOT_ARCHIVE_VERSION.to_le_bytes())?;
        out.write_all(&(manifest_bytes.len() as u32).to_le_bytes())?;
        out.write_all(&manifest_bytes)?;
        let mut total_bytes = 0u64;
        for (_, _, size, path) in &files {
            let mut src = File::open(path)?;
            let copied = io::copy(&mut src, &mut out)?;
            if copied != *size {
                return Err(invalid(format!(
                    "snapshot file changed during export: {}",
                    path.display()
                )));
            }
            total_bytes = total_bytes.saturating_add(copied);
        }
        out.flush()?;
        drop(out);
        if dest.exists() {
            return Err(SnapshotError::AlreadyExists(dest.to_path_buf()));
        }
        fs::rename(&tmp, dest)?;
        Ok(SnapshotArchiveInfo {
            path: dest.to_path_buf(),
            snapshot: name.to_string(),
            version: SNAPSHOT_ARCHIVE_VERSION,
            file_count: files.len() as u64,
            total_bytes,
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub(crate) fn import(
    layout: &Layout,
    id: &BoxId,
    archive: &Path,
    name: &str,
) -> Result<SnapshotInfo, SnapshotError> {
    let snap_final = layout.snapshot_dir(id, name)?;
    let virtual_final = layout.snapshot_virtual_dir(id, name)?;
    if snap_final.exists() || virtual_final.exists() {
        return Err(SnapshotError::AlreadyExists(snap_final));
    }
    let total_len = match fs::symlink_metadata(archive) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(SnapshotError::NotFound(archive.to_path_buf()));
        }
        Err(e) => return Err(SnapshotError::IoAt(archive.to_path_buf(), e)),
    };
    let mut file =
        File::open(archive).map_err(|e| SnapshotError::IoAt(archive.to_path_buf(), e))?;
    let mut header = [0u8; HEADER_BYTES];
    file.read_exact(&mut header)
        .map_err(|_| invalid("truncated snapshot archive header"))?;
    if &header[..8] != MAGIC {
        return Err(invalid("bad snapshot archive magic"));
    }
    let version = u32::from_le_bytes(header[8..12].try_into().expect("four bytes"));
    if version != SNAPSHOT_ARCHIVE_VERSION {
        return Err(invalid(format!(
            "unsupported snapshot archive version {version}"
        )));
    }
    let manifest_len = u32::from_le_bytes(header[12..16].try_into().expect("four bytes")) as usize;
    if manifest_len == 0 || manifest_len > MAX_MANIFEST_BYTES {
        return Err(invalid("invalid snapshot archive manifest length"));
    }
    let mut manifest_bytes = vec![0u8; manifest_len];
    file.read_exact(&mut manifest_bytes)
        .map_err(|_| invalid("truncated snapshot archive manifest"))?;
    let manifest: ArchiveManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| invalid(format!("snapshot archive manifest: {e}")))?;
    if manifest.version != SNAPSHOT_ARCHIVE_VERSION {
        return Err(invalid(format!(
            "unsupported snapshot manifest version {}",
            manifest.version
        )));
    }
    if manifest.entries.len() > MAX_ENTRIES {
        return Err(invalid("too many snapshot archive entries"));
    }
    let mut expected_total = (HEADER_BYTES as u64)
        .checked_add(manifest_len as u64)
        .ok_or_else(|| invalid("snapshot archive length overflow"))?;
    let mut seen = HashSet::new();
    let mut validated_paths = Vec::with_capacity(manifest.entries.len());
    for entry in &manifest.entries {
        let parts = validate_archive_path(&entry.path)?;
        let layer = match entry.layer {
            ArchiveLayer::Profile => "profile",
            ArchiveLayer::Virtual => "virtual",
        };
        if !seen.insert(format!("{layer}:{}", entry.path.to_ascii_lowercase())) {
            return Err(invalid(format!(
                "duplicate snapshot archive path {}",
                entry.path
            )));
        }
        expected_total = expected_total
            .checked_add(entry.size_bytes)
            .ok_or_else(|| invalid("snapshot archive size overflow"))?;
        validated_paths.push(parts);
    }
    if expected_total != total_len {
        return Err(invalid("snapshot archive length mismatch"));
    }

    let snapshots_dir = layout.snapshots_dir(id);
    fs::create_dir_all(&snapshots_dir)?;
    let snapshots_meta = fs::symlink_metadata(&snapshots_dir)
        .map_err(|e| SnapshotError::IoAt(snapshots_dir.clone(), e))?;
    if is_reparse(&snapshots_meta) || !snapshots_meta.is_dir() {
        return Err(SnapshotError::ReparsePointNotAllowed(snapshots_dir));
    }
    let nonce = BoxId::generate();
    let stage_profile = snapshots_dir.join(format!(".import-{nonce}"));
    let stage_virtual = snapshots_dir.join(format!(".import-{nonce}.virtual"));
    let result = (|| -> Result<SnapshotInfo, SnapshotError> {
        fs::create_dir_all(&stage_profile)?;
        fs::create_dir_all(&stage_virtual)?;
        for (entry, parts) in manifest.entries.iter().zip(validated_paths.iter()) {
            let base = match entry.layer {
                ArchiveLayer::Profile => &stage_profile,
                ArchiveLayer::Virtual => &stage_virtual,
            };
            let mut dest = base.clone();
            for part in parts {
                dest.push(part);
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)?;
            let mut limited = (&mut file).take(entry.size_bytes);
            let copied = io::copy(&mut limited, &mut out)?;
            if copied != entry.size_bytes {
                return Err(invalid("truncated snapshot archive entry"));
            }
            out.flush()?;
        }
        fs::rename(&stage_profile, &snap_final)?;
        if let Err(e) = fs::rename(&stage_virtual, &virtual_final) {
            let _ = fs::remove_dir_all(&snap_final);
            return Err(e.into());
        }
        let mut info = snapshot::inspect(layout, id, name)?;
        info.kind = manifest.snapshot_kind;
        info.created_at_ms = manifest.created_at_ms;
        Ok(info)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&stage_profile);
        let _ = fs::remove_dir_all(&stage_virtual);
        let _ = fs::remove_dir_all(&snap_final);
        let _ = fs::remove_dir_all(&virtual_final);
    }
    result
}
