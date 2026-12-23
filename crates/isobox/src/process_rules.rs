//! Ordered process-creation rules enforced by the kernel product callback.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::persistence::MetadataStoreError;

pub const MAX_PROCESS_RULES: usize = 1024;
const MAX_IMAGE_CHARS: usize = 260;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessRuleSet {
    pub rules: Vec<ProcessRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessRule {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub action: ProcessRuleAction,
    /// Case-insensitive image file-name glob; `*` and `?` are supported.
    pub image: String,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ProcessRuleAction {
    Block,
    Allow,
}

#[derive(Debug)]
pub enum ProcessRuleError {
    InvalidRule(String),
    UnsupportedPolicy,
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for ProcessRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProcessRuleError::InvalidRule(msg) => write!(f, "invalid process rule: {msg}"),
            ProcessRuleError::UnsupportedPolicy => f.write_str(
                "process rules require virtualization.files = true with strategy = \"virtualize\"",
            ),
            ProcessRuleError::Io(e) => write!(f, "process rule i/o: {e}"),
            ProcessRuleError::Json(e) => write!(f, "process rule json: {e}"),
        }
    }
}

impl std::error::Error for ProcessRuleError {}

impl From<io::Error> for ProcessRuleError {
    fn from(e: io::Error) -> Self {
        ProcessRuleError::Io(e)
    }
}

impl From<serde_json::Error> for ProcessRuleError {
    fn from(e: serde_json::Error) -> Self {
        ProcessRuleError::Json(e)
    }
}

impl From<ProcessRuleError> for MetadataStoreError {
    fn from(e: ProcessRuleError) -> Self {
        match e {
            ProcessRuleError::Io(e) => e.into(),
            ProcessRuleError::Json(e) => e.into(),
            other => MetadataStoreError::Backend(other.to_string()),
        }
    }
}

impl ProcessRuleSet {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn validate(&self) -> Result<(), ProcessRuleError> {
        self.expanded().map(|_| ())
    }

    /// Validate and return a copy with trimmed image patterns.
    pub fn expanded(&self) -> Result<ProcessRuleSet, ProcessRuleError> {
        if self.rules.len() > MAX_PROCESS_RULES {
            return Err(ProcessRuleError::InvalidRule(format!(
                "at most {MAX_PROCESS_RULES} process rules are allowed"
            )));
        }
        let mut rules = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            let image = normalize_image(&rule.image)?;
            rules.push(ProcessRule {
                enabled: rule.enabled,
                action: rule.action,
                image,
            });
        }
        Ok(ProcessRuleSet { rules })
    }
}

fn normalize_image(raw: &str) -> Result<String, ProcessRuleError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(ProcessRuleError::InvalidRule(
            "image pattern must not contain control characters".to_string(),
        ));
    }
    let image = raw.trim();
    if image.is_empty()
        || image.chars().count() > MAX_IMAGE_CHARS
        || image == "."
        || image == ".."
        || image.chars().any(|c| c == '\\' || c == '/' || c == ':')
    {
        return Err(ProcessRuleError::InvalidRule(
            "image pattern must be a non-empty executable file name without separators".to_string(),
        ));
    }
    Ok(image.to_string())
}

pub(crate) fn write_rules_json(
    path: &Path,
    rules: &ProcessRuleSet,
) -> Result<(), ProcessRuleError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(rules)?;
    let tmp = path.with_file_name(format!(".process_rules.tmp-{}", BoxId::generate().as_str()));
    fs::write(&tmp, &bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

pub(crate) fn materialize_for_helper(
    box_dir: &Path,
    rules: &ProcessRuleSet,
) -> Result<(), ProcessRuleError> {
    let path = box_dir.join("process_rules.json");
    if rules.is_empty() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        };
    }
    write_rules_json(&path, rules)
}

pub(crate) fn read_materialized_process_rules(box_dir: &Path) -> Result<ProcessRuleSet, String> {
    let path = box_dir.join("process_rules.json");
    match fs::read_to_string(&path) {
        Ok(text) => {
            let parsed: ProcessRuleSet = serde_json::from_str(&text)
                .map_err(|e| format!("parse {}: {e}", path.display()))?;
            parsed
                .expanded()
                .map_err(|e| format!("validate {}: {e}", path.display()))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ProcessRuleSet::default()),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}
