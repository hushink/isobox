//! Portable box archive (policy, rules, metadata, profile + virtual files).

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cleanup::CleanupPolicy;
use crate::dns_policy::DnsPolicy;
use crate::icmp_rules::IcmpRuleSet;
use crate::id::BoxId;
use crate::inbound_rules::InboundRuleSet;
use crate::layout::Layout;
use crate::net_rules::NetworkRuleSet;
use crate::persistence::BoxMetadata;
use crate::policy::Policy;
use crate::process_rules::ProcessRuleSet;
use crate::proxy::ProxyPolicy;
use crate::registry_rules::RegistryRuleSet;
use crate::registry_value_rules::RegistryValueRuleSet;
use crate::rules::RuleSet;
use crate::snapshot_policy::SnapshotPolicy;

pub const BOX_ARCHIVE_VERSION: u32 = 1;
const MAGIC: &[u8; 8] = b"ISOBXBOX";
const HEADER_BYTES: usize = 16;
const MAX_MANIFEST_BYTES: usize = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 200_000;
const MAX_PATH_CHARS: usize = 1024;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxArchiveInfo {
    pub path: PathBuf,
    pub display_name: String,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveEntry {
    layer: ArchiveLayer,
    path: String,
    size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BoxArchiveManifest {
    pub(crate) version: u32,
    pub(crate) display_name: String,
    pub(crate) created_at_ms: u64,
    pub(crate) policy: Policy,
    pub(crate) box_metadata: BoxMetadata,
    pub(crate) rules: RuleSet,
    pub(crate) registry_rules: RegistryRuleSet,
    pub(crate) process_rules: ProcessRuleSet,
    pub(crate) inbound_rules: InboundRuleSet,
    pub(crate) registry_value_rules: RegistryValueRuleSet,
    pub(crate) icmp_rules: IcmpRuleSet,
    pub(crate) network_rules: NetworkRuleSet,
    pub(crate) dns_policy: DnsPolicy,
    pub(crate) proxy_policy: ProxyPolicy,
    pub(crate) cleanup_policy: CleanupPolicy,
    pub(crate) snapshot_policy: SnapshotPolicy,
    entries: Vec<ArchiveEntry>,
}

impl BoxArchiveManifest {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        display_name: String,
        created_at_ms: u64,
        policy: Policy,
        box_metadata: BoxMetadata,
        rules: RuleSet,
        registry_rules: RegistryRuleSet,
        process_rules: ProcessRuleSet,
        inbound_rules: InboundRuleSet,
        registry_value_rules: RegistryValueRuleSet,
        icmp_rules: IcmpRuleSet,
        network_rules: NetworkRuleSet,
        dns_policy: DnsPolicy,
        proxy_policy: ProxyPolicy,
        cleanup_policy: CleanupPolicy,
        snapshot_policy: SnapshotPolicy,
    ) -> Self {
        BoxArchiveManifest {
            version: BOX_ARCHIVE_VERSION,
            display_name,
            created_at_ms,
            policy,
            box_metadata,
            rules,
            registry_rules,
            process_rules,
            inbound_rules,
            registry_value_rules,
            icmp_rules,
            network_rules,
            dns_policy,
            proxy_policy,
            cleanup_policy,
            snapshot_policy,
            entries: Vec::new(),
        }
    }
}

struct ValidatedEntry {
    layer: ArchiveLayer,
    parts: Vec<String>,
    size_bytes: u64,
}

pub(crate) struct OpenedBoxArchive {
    pub(crate) manifest: BoxArchiveManifest,
    file: File,
    entries: Vec<ValidatedEntry>,
}

#[derive(Debug)]
pub enum BoxArchiveError {
    InvalidArchive(String),
    AlreadyExists(PathBuf),
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for BoxArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BoxArchiveError::InvalidArchive(msg) => write!(f, "invalid box archive: {msg}"),
            BoxArchiveError::AlreadyExists(path) => {
                write!(f, "box archive already exists: {}", path.display())
            }
            BoxArchiveError::Io(e) => write!(f, "box archive i/o: {e}"),
            BoxArchiveError::Json(e) => write!(f, "box archive json: {e}"),
        }
    }
}

impl std::error::Error for BoxArchiveError {}

impl From<io::Error> for BoxArchiveError {
    fn from(e: io::Error) -> Self {
        BoxArchiveError::Io(e)
    }
}

impl From<serde_json::Error> for BoxArchiveError {
    fn from(e: serde_json::Error) -> Self {
        BoxArchiveError::Json(e)
    }
}

fn invalid(msg: impl Into<String>) -> BoxArchiveError {
    BoxArchiveError::InvalidArchive(msg.into())
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn validate_archive_path(path: &str) -> Result<Vec<String>, BoxArchiveError> {
    if path.is_empty()
        || path.len() > MAX_PATH_CHARS
        || path.contains('\\')
        || path.contains(':')
        || path.chars().any(|c| c.is_control())
    {
        return Err(invalid(format!("unsafe box archive path: {path:?}")));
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
            return Err(invalid(format!("unsafe box archive path: {path:?}")));
        }
        parts.push(part.to_string());
    }
    Ok(parts)
}

fn collect_files(
    root: &Path,
    dir: &Path,
    layer: ArchiveLayer,
    out: &mut Vec<(ArchiveLayer, String, u64, PathBuf)>,
) -> Result<(), BoxArchiveError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if is_reparse(&meta) {
            return Err(invalid(format!(
                "reparse point not allowed in box archive: {}",
                path.display()
            )));
        }
        if meta.is_dir() {
            collect_files(root, &path, layer, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| invalid("path outside box root"))?;
            let mut parts = Vec::new();
            for component in rel.components() {
                let Component::Normal(part) = component else {
                    return Err(invalid("invalid box archive entry path"));
                };
                let Some(part) = part.to_str() else {
                    return Err(invalid("non-utf8 box archive entry path"));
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

pub(crate) fn export(
    layout: &Layout,
    id: &BoxId,
    dest: &Path,
    mut manifest: BoxArchiveManifest,
) -> Result<BoxArchiveInfo, BoxArchiveError> {
    if dest.exists() {
        return Err(BoxArchiveError::AlreadyExists(dest.to_path_buf()));
    }
    let mut files = Vec::new();
    collect_files(
        &layout.profile_dir(id),
        &layout.profile_dir(id),
        ArchiveLayer::Profile,
        &mut files,
    )?;
    collect_files(
        &layout.virtual_dir(id),
        &layout.virtual_dir(id),
        ArchiveLayer::Virtual,
        &mut files,
    )?;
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
        return Err(invalid("too many files for box archive"));
    }
    manifest.entries = files
        .iter()
        .map(|(layer, path, size, _)| ArchiveEntry {
            layer: *layer,
            path: path.clone(),
            size_bytes: *size,
        })
        .collect();
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(invalid("box archive manifest is too large"));
    }
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_file_name(format!(".box-archive.tmp-{}", BoxId::generate().as_str()));
    let result = (|| -> Result<BoxArchiveInfo, BoxArchiveError> {
        let mut out = File::create(&tmp)?;
        out.write_all(MAGIC)?;
        out.write_all(&BOX_ARCHIVE_VERSION.to_le_bytes())?;
        out.write_all(&(manifest_bytes.len() as u32).to_le_bytes())?;
        out.write_all(&manifest_bytes)?;
        let mut total_bytes = 0u64;
        for (_, _, size, path) in &files {
            let mut src = File::open(path)?;
            let copied = io::copy(&mut src, &mut out)?;
            if copied != *size {
                return Err(invalid(format!(
                    "box file changed during export: {}",
                    path.display()
                )));
            }
            total_bytes = total_bytes.saturating_add(copied);
        }
        out.flush()?;
        drop(out);
        if dest.exists() {
            return Err(BoxArchiveError::AlreadyExists(dest.to_path_buf()));
        }
        fs::rename(&tmp, dest)?;
        Ok(BoxArchiveInfo {
            path: dest.to_path_buf(),
            display_name: manifest.display_name.clone(),
            version: BOX_ARCHIVE_VERSION,
            file_count: files.len() as u64,
            total_bytes,
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub(crate) fn open(archive: &Path) -> Result<OpenedBoxArchive, BoxArchiveError> {
    let total_len = match fs::metadata(archive) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(BoxArchiveError::Io(e));
        }
        Err(e) => return Err(BoxArchiveError::Io(e)),
    };
    let mut file = File::open(archive)?;
    let mut header = [0u8; HEADER_BYTES];
    file.read_exact(&mut header)
        .map_err(|_| invalid("truncated box archive header"))?;
    if &header[..8] != MAGIC {
        return Err(invalid("bad box archive magic"));
    }
    let version = u32::from_le_bytes(header[8..12].try_into().expect("four bytes"));
    if version != BOX_ARCHIVE_VERSION {
        return Err(invalid(format!(
            "unsupported box archive version {version}"
        )));
    }
    let manifest_len = u32::from_le_bytes(header[12..16].try_into().expect("four bytes")) as usize;
    if manifest_len == 0 || manifest_len > MAX_MANIFEST_BYTES {
        return Err(invalid("invalid box archive manifest length"));
    }
    let mut manifest_bytes = vec![0u8; manifest_len];
    file.read_exact(&mut manifest_bytes)
        .map_err(|_| invalid("truncated box archive manifest"))?;
    let manifest: BoxArchiveManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| invalid(format!("box archive manifest: {e}")))?;
    if manifest.version != BOX_ARCHIVE_VERSION {
        return Err(invalid(format!(
            "unsupported box archive manifest version {}",
            manifest.version
        )));
    }
    if manifest.entries.len() > MAX_ENTRIES {
        return Err(invalid("too many box archive entries"));
    }
    let mut expected_total = (HEADER_BYTES as u64)
        .checked_add(manifest_len as u64)
        .ok_or_else(|| invalid("box archive length overflow"))?;
    let mut seen = HashSet::new();
    let mut entries = Vec::with_capacity(manifest.entries.len());
    for entry in &manifest.entries {
        let parts = validate_archive_path(&entry.path)?;
        let layer = match entry.layer {
            ArchiveLayer::Profile => "profile",
            ArchiveLayer::Virtual => "virtual",
        };
        if !seen.insert(format!("{layer}:{}", entry.path.to_ascii_lowercase())) {
            return Err(invalid(format!(
                "duplicate box archive path {}",
                entry.path
            )));
        }
        expected_total = expected_total
            .checked_add(entry.size_bytes)
            .ok_or_else(|| invalid("box archive size overflow"))?;
        entries.push(ValidatedEntry {
            layer: entry.layer,
            parts,
            size_bytes: entry.size_bytes,
        });
    }
    if expected_total != total_len {
        return Err(invalid("box archive length mismatch"));
    }
    Ok(OpenedBoxArchive {
        manifest,
        file,
        entries,
    })
}

pub(crate) fn extract(
    opened: &mut OpenedBoxArchive,
    layout: &Layout,
    id: &BoxId,
) -> Result<(), BoxArchiveError> {
    let profile_root = layout.profile_dir(id);
    let virtual_root = layout.virtual_dir(id);
    fs::create_dir_all(&profile_root)?;
    fs::create_dir_all(&virtual_root)?;
    for entry in &opened.entries {
        let base = match entry.layer {
            ArchiveLayer::Profile => &profile_root,
            ArchiveLayer::Virtual => &virtual_root,
        };
        let mut dest = base.clone();
        for part in &entry.parts {
            dest.push(part);
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)?;
        let mut limited = (&mut opened.file).take(entry.size_bytes);
        let copied = io::copy(&mut limited, &mut out)?;
        if copied != entry.size_bytes {
            return Err(invalid("truncated box archive entry"));
        }
        out.flush()?;
    }
    Ok(())
}
