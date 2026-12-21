use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::layout::Layout;
use crate::policy::{Mapping, Policy, PolicyError, RegistryMapping};

/// A box definition as stored on disk (metadata + policy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxRecord {
    pub id: BoxId,
    pub display_name: String,
    pub created_at_ms: u64,
    pub policy: Policy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MetaFile {
    id: BoxId,
    display_name: String,
    created_at_ms: u64,
    /// DPAPI-encrypted sandbox account password, lowercase hex.
    #[serde(default)]
    password_dpapi: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VirtualizationStateFile {
    active: bool,
}

/// File-level box definition store. OS provisioning (account, ACLs) and box
/// removal side effects are orchestrated by higher layers.
pub struct Store {
    layout: Layout,
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Store {
            layout: Layout::new(root),
        }
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn create(&self, display_name: &str, policy: &Policy) -> Result<BoxRecord, StoreError> {
        validate_display_name(display_name)?;
        policy.validate().map_err(StoreError::InvalidPolicy)?;
        let id = self.fresh_id();
        let record = BoxRecord {
            id,
            display_name: display_name.to_owned(),
            created_at_ms: now_ms(),
            policy: policy.clone(),
        };
        let written = self.write_new(&record);
        if written.is_err() {
            let _ = fs::remove_dir_all(self.layout.box_dir(&record.id));
        }
        written.map(|()| record)
    }

    pub fn get(&self, id: &BoxId) -> Result<BoxRecord, StoreError> {
        let meta = self.read_meta(id)?;
        let policy: Policy = toml::from_str(&fs::read_to_string(self.layout.policy_path(id))?)?;
        Ok(BoxRecord {
            id: meta.id,
            display_name: meta.display_name,
            created_at_ms: meta.created_at_ms,
            policy,
        })
    }

    pub fn list(&self) -> Result<Vec<BoxRecord>, StoreError> {
        let dir = self.layout.boxes_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Ok(id) = BoxId::parse(name) {
                ids.push(id);
            }
        }
        ids.sort();
        ids.iter().map(|id| self.get(id)).collect()
    }

    pub fn save_policy(&self, id: &BoxId, policy: &Policy) -> Result<(), StoreError> {
        policy.validate().map_err(StoreError::InvalidPolicy)?;
        if !self.layout.meta_path(id).is_file() {
            return Err(StoreError::NotFound(id.clone()));
        }
        self.write_policy(id, policy)
    }

    pub fn remove(&self, id: &BoxId) -> Result<(), StoreError> {
        let dir = self.layout.box_dir(id);
        if !dir.is_dir() {
            return Err(StoreError::NotFound(id.clone()));
        }
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    /// Store the DPAPI-encrypted sandbox account password for this box.
    pub fn set_credential(&self, id: &BoxId, dpapi_blob: &[u8]) -> Result<(), StoreError> {
        let mut meta = self.read_meta(id)?;
        meta.password_dpapi = Some(crate::platform::crypto::hex_encode(dpapi_blob));
        self.write_meta(id, &meta)
    }

    pub fn credential(&self, id: &BoxId) -> Result<Option<Vec<u8>>, StoreError> {
        let meta = self.read_meta(id)?;
        match meta.password_dpapi {
            None => Ok(None),
            Some(hex) => crate::platform::crypto::hex_decode(&hex)
                .map(Some)
                .map_err(|e| StoreError::Credential(e.to_string())),
        }
    }

    /// Mapping ACLs currently granted for this box (tracked for revocation).
    pub fn mapping_grants(&self, id: &BoxId) -> Result<Vec<Mapping>, StoreError> {
        let path = self.layout.grants_path(id);
        if !path.is_file() {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_str(&fs::read_to_string(&path)?)?)
    }

    pub fn save_mapping_grants(&self, id: &BoxId, grants: &[Mapping]) -> Result<(), StoreError> {
        if !self.layout.meta_path(id).is_file() {
            return Err(StoreError::NotFound(id.clone()));
        }
        let json = serde_json::to_string_pretty(grants)?;
        write_atomic(&self.layout.grants_path(id), json.as_bytes())?;
        Ok(())
    }

    /// Registry ACLs currently granted for this box (tracked for revocation).
    pub fn registry_grants(&self, id: &BoxId) -> Result<Vec<RegistryMapping>, StoreError> {
        let path = self.layout.registry_grants_path(id);
        if !path.is_file() {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_str(&fs::read_to_string(&path)?)?)
    }

    pub fn save_registry_grants(
        &self,
        id: &BoxId,
        grants: &[RegistryMapping],
    ) -> Result<(), StoreError> {
        if !self.layout.meta_path(id).is_file() {
            return Err(StoreError::NotFound(id.clone()));
        }
        let json = serde_json::to_string_pretty(grants)?;
        write_atomic(&self.layout.registry_grants_path(id), json.as_bytes())?;
        Ok(())
    }

    /// Whether the optional kernel driver may currently hold virtualization
    /// state for this box (tracked so later sessions can disable it).
    pub fn virtualization_active(&self, id: &BoxId) -> Result<bool, StoreError> {
        let path = self.layout.virtualization_state_path(id);
        if !path.is_file() {
            return Ok(false);
        }
        let state: VirtualizationStateFile = serde_json::from_str(&fs::read_to_string(&path)?)?;
        Ok(state.active)
    }

    pub fn set_virtualization_active(&self, id: &BoxId, active: bool) -> Result<(), StoreError> {
        if !self.layout.meta_path(id).is_file() {
            return Err(StoreError::NotFound(id.clone()));
        }
        let json = serde_json::to_string_pretty(&VirtualizationStateFile { active })?;
        write_atomic(&self.layout.virtualization_state_path(id), json.as_bytes())?;
        Ok(())
    }

    fn read_meta(&self, id: &BoxId) -> Result<MetaFile, StoreError> {
        let meta_path = self.layout.meta_path(id);
        if !meta_path.is_file() {
            return Err(StoreError::NotFound(id.clone()));
        }
        Ok(serde_json::from_str(&fs::read_to_string(&meta_path)?)?)
    }

    fn write_meta(&self, id: &BoxId, meta: &MetaFile) -> Result<(), StoreError> {
        let json = serde_json::to_string_pretty(meta)?;
        write_atomic(&self.layout.meta_path(id), json.as_bytes())?;
        Ok(())
    }

    fn fresh_id(&self) -> BoxId {
        loop {
            let id = BoxId::generate();
            if !self.layout.box_dir(&id).exists() {
                return id;
            }
        }
    }

    fn write_new(&self, record: &BoxRecord) -> Result<(), StoreError> {
        fs::create_dir_all(self.layout.profile_dir(&record.id))?;
        fs::create_dir_all(self.layout.snapshots_dir(&record.id))?;
        self.write_policy(&record.id, &record.policy)?;
        let meta = MetaFile {
            id: record.id.clone(),
            display_name: record.display_name.clone(),
            created_at_ms: record.created_at_ms,
            password_dpapi: None,
        };
        self.write_meta(&record.id, &meta)
    }

    fn write_policy(&self, id: &BoxId, policy: &Policy) -> Result<(), StoreError> {
        let toml = toml::to_string(policy)?;
        write_atomic(&self.layout.policy_path(id), toml.as_bytes())?;
        Ok(())
    }
}

/// Write via a same-directory temporary file and rename so a crash never
/// leaves a truncated metadata/policy/grants file.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp = parent.join(format!(".{name}.tmp-{}", BoxId::generate().as_str()));
    fs::write(&tmp, bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn validate_display_name(name: &str) -> Result<(), StoreError> {
    let valid = !name.trim().is_empty()
        && name.chars().count() <= 64
        && !name.chars().any(|c| c.is_control());
    if valid {
        Ok(())
    } else {
        Err(StoreError::InvalidName(
            "display name must be 1..=64 chars, non-blank, without control characters".to_owned(),
        ))
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug)]
pub enum StoreError {
    InvalidName(String),
    InvalidPolicy(PolicyError),
    NotFound(BoxId),
    Credential(String),
    Io(std::io::Error),
    Json(serde_json::Error),
    TomlDe(toml::de::Error),
    TomlSer(toml::ser::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::InvalidName(msg) => write!(f, "invalid box name: {msg}"),
            StoreError::InvalidPolicy(e) => write!(f, "invalid policy: {e}"),
            StoreError::NotFound(id) => write!(f, "box not found: {id}"),
            StoreError::Credential(msg) => write!(f, "invalid stored credential: {msg}"),
            StoreError::Io(e) => write!(f, "i/o error: {e}"),
            StoreError::Json(e) => write!(f, "metadata json error: {e}"),
            StoreError::TomlDe(e) => write!(f, "policy toml parse error: {e}"),
            StoreError::TomlSer(e) => write!(f, "policy toml serialize error: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        StoreError::Json(e)
    }
}

impl From<toml::de::Error> for StoreError {
    fn from(e: toml::de::Error) -> Self {
        StoreError::TomlDe(e)
    }
}

impl From<toml::ser::Error> for StoreError {
    fn from(e: toml::ser::Error) -> Self {
        StoreError::TomlSer(e)
    }
}
