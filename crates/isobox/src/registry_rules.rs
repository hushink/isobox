//! Ordered registry rules shared with the kernel driver.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::persistence::MetadataStoreError;
use crate::rules::{RuleAccess, RuleAction, normalize_process};

const MAX_RULES: usize = 1024;
const MAX_PATH_CHARS: usize = 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistryRuleSet {
    pub rules: Vec<RegistryRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryRule {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub action: RuleAction,
    pub access: RuleAccess,
    pub path: String,
    #[serde(default)]
    pub process: Option<String>,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug)]
pub enum RegistryRuleError {
    InvalidRule(String),
    UnsupportedPolicy,
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for RegistryRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryRuleError::InvalidRule(msg) => write!(f, "invalid registry rule: {msg}"),
            RegistryRuleError::UnsupportedPolicy => f.write_str(
                "registry rules require virtualization.files = true with strategy = \"virtualize\"",
            ),
            RegistryRuleError::Io(e) => write!(f, "registry rule i/o: {e}"),
            RegistryRuleError::Json(e) => write!(f, "registry rule json: {e}"),
        }
    }
}

impl std::error::Error for RegistryRuleError {}

impl From<io::Error> for RegistryRuleError {
    fn from(e: io::Error) -> Self {
        RegistryRuleError::Io(e)
    }
}

impl From<serde_json::Error> for RegistryRuleError {
    fn from(e: serde_json::Error) -> Self {
        RegistryRuleError::Json(e)
    }
}

impl From<RegistryRuleError> for MetadataStoreError {
    fn from(e: RegistryRuleError) -> Self {
        match e {
            RegistryRuleError::Io(e) => e.into(),
            RegistryRuleError::Json(e) => e.into(),
            other => MetadataStoreError::Backend(other.to_string()),
        }
    }
}

impl RegistryRule {
    pub fn rule_id(&self) -> Result<u64, RegistryRuleError> {
        let path = normalize_registry_path(&self.path)?;
        let process = match &self.process {
            Some(process) => Some(
                normalize_process(process)
                    .map_err(|e| RegistryRuleError::InvalidRule(e.to_string()))?,
            ),
            None => None,
        };
        Ok(crate::rules::stable_rule_id(
            self.action,
            self.access,
            process.as_deref(),
            &path,
        ))
    }
}

impl RegistryRuleSet {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rule_ids(&self) -> Result<Vec<u64>, RegistryRuleError> {
        self.rules.iter().map(RegistryRule::rule_id).collect()
    }

    pub fn validate(&self) -> Result<(), RegistryRuleError> {
        self.expanded().map(|_| ())
    }

    /// Validate and return a copy with root aliases canonicalized and process
    /// patterns trimmed. Disabled rules are validated too.
    pub fn expanded(&self) -> Result<RegistryRuleSet, RegistryRuleError> {
        if self.rules.len() > MAX_RULES {
            return Err(RegistryRuleError::InvalidRule(format!(
                "at most {MAX_RULES} registry rules are allowed"
            )));
        }
        let mut rules = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            let path = normalize_registry_path(&rule.path)?;
            let process = match &rule.process {
                Some(process) => Some(
                    normalize_process(process)
                        .map_err(|e| RegistryRuleError::InvalidRule(e.to_string()))?,
                ),
                None => None,
            };
            rules.push(RegistryRule {
                enabled: rule.enabled,
                action: rule.action,
                access: rule.access,
                path,
                process,
            });
        }
        Ok(RegistryRuleSet { rules })
    }
}

pub(crate) fn normalize_registry_path(raw: &str) -> Result<String, RegistryRuleError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(RegistryRuleError::InvalidRule(
            "registry path must not contain control characters".to_string(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_PATH_CHARS {
        return Err(RegistryRuleError::InvalidRule(
            "registry path must be 1..=1024 characters".to_string(),
        ));
    }
    let slashed = trimmed.replace('/', "\\");
    let slashed = slashed.trim_end_matches('\\');
    if slashed.is_empty() {
        return Err(RegistryRuleError::InvalidRule(
            "registry path needs a root key".to_string(),
        ));
    }
    let mut parts = slashed.split('\\');
    let root = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    let canonical_root = match root.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => "HKLM",
        "HKCU" | "HKEY_CURRENT_USER" => "HKCU",
        "HKU" | "HKEY_USERS" => "HKU",
        "HKCR" | "HKEY_CLASSES_ROOT" => "HKLM\\Software\\Classes",
        _ => {
            return Err(RegistryRuleError::InvalidRule(format!(
                "registry path must start with HKLM/HKCU/HKU/HKCR: {raw}"
            )));
        }
    };
    for segment in &rest {
        if segment.is_empty() || *segment == "." || *segment == ".." {
            return Err(RegistryRuleError::InvalidRule(format!(
                "invalid registry path segment in rule: {raw}"
            )));
        }
    }
    if rest.is_empty() {
        Ok(canonical_root.to_string())
    } else {
        Ok(format!("{}\\{}", canonical_root, rest.join("\\")))
    }
}

pub(crate) fn write_rules_json(
    path: &Path,
    rules: &RegistryRuleSet,
) -> Result<(), RegistryRuleError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(rules)?;
    let tmp = path.with_file_name(format!(
        ".registry_rules.tmp-{}",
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
    rules: &RegistryRuleSet,
) -> Result<(), RegistryRuleError> {
    let path = box_dir.join("registry_rules.json");
    if rules.is_empty() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        };
    }
    write_rules_json(&path, rules)
}

pub(crate) fn read_materialized_registry_rules(box_dir: &Path) -> Result<RegistryRuleSet, String> {
    let path = box_dir.join("registry_rules.json");
    match fs::read_to_string(&path) {
        Ok(text) => {
            let parsed: RegistryRuleSet = serde_json::from_str(&text)
                .map_err(|e| format!("parse {}: {e}", path.display()))?;
            parsed
                .expanded()
                .map_err(|e| format!("validate {}: {e}", path.display()))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(RegistryRuleSet::default()),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}
