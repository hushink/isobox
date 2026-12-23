//! Ordered registry value-level rules shared with the kernel driver.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::persistence::MetadataStoreError;
use crate::registry_rules::normalize_registry_path;
use crate::rules::{RuleAccess, RuleAction, normalize_process};

pub const MAX_REGISTRY_VALUE_RULES: usize = 1024;
const MAX_PATH_CHARS: usize = 1024;
const MAX_VALUE_CHARS: usize = 260;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistryValueRuleSet {
    pub rules: Vec<RegistryValueRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryValueRule {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub action: RuleAction,
    pub access: RuleAccess,
    pub path: String,
    pub value: String,
    #[serde(default)]
    pub process: Option<String>,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug)]
pub enum RegistryValueRuleError {
    InvalidRule(String),
    UnsupportedPolicy,
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for RegistryValueRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryValueRuleError::InvalidRule(msg) => {
                write!(f, "invalid registry value rule: {msg}")
            }
            RegistryValueRuleError::UnsupportedPolicy => f.write_str(
                "registry value rules require virtualization.files = true with strategy = \"virtualize\"",
            ),
            RegistryValueRuleError::Io(e) => write!(f, "registry value rule i/o: {e}"),
            RegistryValueRuleError::Json(e) => write!(f, "registry value rule json: {e}"),
        }
    }
}

impl std::error::Error for RegistryValueRuleError {}

impl From<io::Error> for RegistryValueRuleError {
    fn from(e: io::Error) -> Self {
        RegistryValueRuleError::Io(e)
    }
}

impl From<serde_json::Error> for RegistryValueRuleError {
    fn from(e: serde_json::Error) -> Self {
        RegistryValueRuleError::Json(e)
    }
}

impl From<RegistryValueRuleError> for MetadataStoreError {
    fn from(e: RegistryValueRuleError) -> Self {
        match e {
            RegistryValueRuleError::Io(e) => e.into(),
            RegistryValueRuleError::Json(e) => e.into(),
            other => MetadataStoreError::Backend(other.to_string()),
        }
    }
}

impl RegistryValueRuleSet {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn validate(&self) -> Result<(), RegistryValueRuleError> {
        self.expanded().map(|_| ())
    }

    pub fn expanded(&self) -> Result<RegistryValueRuleSet, RegistryValueRuleError> {
        if self.rules.len() > MAX_REGISTRY_VALUE_RULES {
            return Err(RegistryValueRuleError::InvalidRule(format!(
                "at most {MAX_REGISTRY_VALUE_RULES} registry value rules are allowed"
            )));
        }
        let mut rules = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            let path = normalize_registry_path(&rule.path)
                .map_err(|e| RegistryValueRuleError::InvalidRule(e.to_string()))?;
            if path.chars().count() > MAX_PATH_CHARS {
                return Err(RegistryValueRuleError::InvalidRule(
                    "registry path is too long".to_string(),
                ));
            }
            let value = normalize_value(&rule.value)?;
            let process = match &rule.process {
                Some(process) => Some(
                    normalize_process(process)
                        .map_err(|e| RegistryValueRuleError::InvalidRule(e.to_string()))?,
                ),
                None => None,
            };
            rules.push(RegistryValueRule {
                enabled: rule.enabled,
                action: rule.action,
                access: rule.access,
                path,
                value,
                process,
            });
        }
        Ok(RegistryValueRuleSet { rules })
    }
}

fn normalize_value(raw: &str) -> Result<String, RegistryValueRuleError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(RegistryValueRuleError::InvalidRule(
            "value pattern must not contain control characters".to_string(),
        ));
    }
    let value = raw.trim();
    if value.eq_ignore_ascii_case("(default)") {
        return Ok("(Default)".to_string());
    }
    if value.is_empty()
        || value.chars().count() > MAX_VALUE_CHARS
        || value == "."
        || value == ".."
        || value.chars().any(|c| c == '\\' || c == '/' || c == ':')
    {
        return Err(RegistryValueRuleError::InvalidRule(
            "value pattern must be a non-empty value name without separators".to_string(),
        ));
    }
    Ok(value.to_string())
}

pub(crate) fn write_rules_json(
    path: &Path,
    rules: &RegistryValueRuleSet,
) -> Result<(), RegistryValueRuleError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(rules)?;
    let tmp = path.with_file_name(format!(
        ".registry_value_rules.tmp-{}",
        BoxId::generate().as_str()
    ));
    fs::write(&tmp, &bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

pub(crate) fn materialize_for_helper(
    box_dir: &Path,
    rules: &RegistryValueRuleSet,
) -> Result<(), RegistryValueRuleError> {
    let path = box_dir.join("registry_value_rules.json");
    if rules.is_empty() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        };
    }
    write_rules_json(&path, rules)
}

pub(crate) fn read_materialized_registry_value_rules(
    box_dir: &Path,
) -> Result<RegistryValueRuleSet, String> {
    let path = box_dir.join("registry_value_rules.json");
    match fs::read_to_string(&path) {
        Ok(text) => {
            let parsed: RegistryValueRuleSet = serde_json::from_str(&text)
                .map_err(|e| format!("parse {}: {e}", path.display()))?;
            parsed
                .expanded()
                .map_err(|e| format!("validate {}: {e}", path.display()))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(RegistryValueRuleSet::default()),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}
