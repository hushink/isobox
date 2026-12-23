//! UI-agnostic box templates with policy and rule pack inheritance.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::layout::Layout;
use crate::persistence::MetadataStoreError;
use crate::policy::Policy;
use crate::rule_pack::RulePack;

const MAX_ID_CHARS: usize = 64;
const MAX_VERSION_CHARS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxTemplate {
    pub id: String,
    pub version: String,
    pub policy: Policy,
    pub rules: RulePack,
    #[serde(default)]
    pub estimated_footprint_bytes: Option<u64>,
    #[serde(default)]
    pub extensions: BTreeMap<String, String>,
}

impl BoxTemplate {
    pub fn validate_and_expand(self) -> Result<BoxTemplate, TemplateError> {
        validate_template_id(&self.id)?;
        if self.version.is_empty()
            || self.version.chars().count() > MAX_VERSION_CHARS
            || self.version.chars().any(|c| c.is_control())
        {
            return Err(TemplateError::InvalidTemplate(
                "template version must be 1..=64 non-control characters".to_string(),
            ));
        }
        if self.estimated_footprint_bytes == Some(0) {
            return Err(TemplateError::InvalidTemplate(
                "estimated_footprint_bytes must be > 0".to_string(),
            ));
        }
        self.policy
            .validate()
            .map_err(|e| TemplateError::InvalidTemplate(e.to_string()))?;
        let rules = self
            .rules
            .validate_and_expand()
            .map_err(|e| TemplateError::InvalidTemplate(e.to_string()))?;
        Ok(BoxTemplate {
            id: self.id,
            version: self.version,
            policy: self.policy,
            rules,
            estimated_footprint_bytes: self.estimated_footprint_bytes,
            extensions: self.extensions,
        })
    }
}

fn validate_template_id(id: &str) -> Result<(), TemplateError> {
    let valid = !id.is_empty()
        && id.chars().count() <= MAX_ID_CHARS
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if valid {
        Ok(())
    } else {
        Err(TemplateError::InvalidTemplate(
            "template id must be 1..=64 chars of [A-Za-z0-9_-]".to_string(),
        ))
    }
}

#[derive(Debug)]
pub enum TemplateError {
    InvalidTemplate(String),
    NotFound(String),
    NotAssigned(BoxId),
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TemplateError::InvalidTemplate(msg) => write!(f, "invalid template: {msg}"),
            TemplateError::NotFound(id) => write!(f, "template not found: {id}"),
            TemplateError::NotAssigned(box_id) => {
                write!(f, "box has no assigned template: {box_id}")
            }
            TemplateError::Io(e) => write!(f, "template i/o: {e}"),
            TemplateError::Json(e) => write!(f, "template json: {e}"),
        }
    }
}

impl std::error::Error for TemplateError {}

impl From<io::Error> for TemplateError {
    fn from(e: io::Error) -> Self {
        TemplateError::Io(e)
    }
}

impl From<serde_json::Error> for TemplateError {
    fn from(e: serde_json::Error) -> Self {
        TemplateError::Json(e)
    }
}

impl From<TemplateError> for MetadataStoreError {
    fn from(e: TemplateError) -> Self {
        match e {
            TemplateError::Io(e) => e.into(),
            TemplateError::Json(e) => e.into(),
            other => MetadataStoreError::Backend(other.to_string()),
        }
    }
}

/// Application-provided persistence for global box templates.
pub trait TemplateStore: Send + Sync {
    fn list(&self) -> Result<Vec<BoxTemplate>, MetadataStoreError>;
    fn get(&self, id: &str) -> Result<Option<BoxTemplate>, MetadataStoreError>;
    fn put(&self, template: &BoxTemplate) -> Result<(), MetadataStoreError>;
    fn remove(&self, id: &str) -> Result<(), MetadataStoreError>;
}

/// Default standalone store writing `<root>/templates/<id>.json`.
pub struct FileTemplateStore {
    root: PathBuf,
}

impl FileTemplateStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FileTemplateStore { root: root.into() }
    }

    fn dir(&self) -> PathBuf {
        Layout::new(self.root.clone()).root().join("templates")
    }

    fn path(&self, id: &str) -> Result<PathBuf, MetadataStoreError> {
        validate_template_id(id)?;
        Ok(self.dir().join(format!("{id}.json")))
    }
}

impl TemplateStore for FileTemplateStore {
    fn list(&self) -> Result<Vec<BoxTemplate>, MetadataStoreError> {
        let dir = self.dir();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut items = Vec::new();
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let text = fs::read_to_string(&path)?;
            let template: BoxTemplate = serde_json::from_str(&text)?;
            items.push(template);
        }
        items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(items)
    }

    fn get(&self, id: &str) -> Result<Option<BoxTemplate>, MetadataStoreError> {
        let path = self.path(id)?;
        match fs::read_to_string(&path) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put(&self, template: &BoxTemplate) -> Result<(), MetadataStoreError> {
        let path = self.path(&template.id)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(template)?;
        let tmp = path.with_file_name(format!(
            ".{}.tmp-{}",
            template.id,
            BoxId::generate().as_str()
        ));
        fs::write(&tmp, &bytes)?;
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    fn remove(&self, id: &str) -> Result<(), MetadataStoreError> {
        let path = self.path(id)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}
