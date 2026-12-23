//! Explicit outbound network rule extensions (ports, remotes, block priority).

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::layout::Layout;
use crate::persistence::MetadataStoreError;
use crate::policy::{Cidr, validate_domain};

pub const MAX_NETWORK_RULES: usize = 128;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkRuleSet {
    #[serde(default)]
    pub mode: NetworkRuleMode,
    pub rules: Vec<NetworkRule>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum NetworkRuleMode {
    /// Layer explicit rules on top of the base `NetworkPolicy`.
    #[default]
    Extend,
    /// Add a default outbound block below rule allows so only listed allows
    /// (plus explicit exceptions) pass.
    AllowList,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRule {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub action: NetworkRuleAction,
    #[serde(default)]
    pub protocol: NetworkProtocol,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub cidr: Option<Cidr>,
    #[serde(default)]
    pub domain: Option<String>,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum NetworkRuleAction {
    Allow,
    Block,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum NetworkProtocol {
    #[default]
    Any,
    Tcp,
    Udp,
}

#[derive(Debug)]
pub enum NetworkRuleError {
    InvalidRule(String),
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for NetworkRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetworkRuleError::InvalidRule(msg) => write!(f, "invalid network rule: {msg}"),
            NetworkRuleError::Io(e) => write!(f, "network rule i/o: {e}"),
            NetworkRuleError::Json(e) => write!(f, "network rule json: {e}"),
        }
    }
}

impl std::error::Error for NetworkRuleError {}

impl From<io::Error> for NetworkRuleError {
    fn from(e: io::Error) -> Self {
        NetworkRuleError::Io(e)
    }
}

impl From<serde_json::Error> for NetworkRuleError {
    fn from(e: serde_json::Error) -> Self {
        NetworkRuleError::Json(e)
    }
}

impl NetworkRuleSet {
    pub fn is_empty(&self) -> bool {
        self.mode == NetworkRuleMode::Extend && self.rules.is_empty()
    }

    pub fn validate(&self) -> Result<(), NetworkRuleError> {
        if self.rules.len() > MAX_NETWORK_RULES {
            return Err(NetworkRuleError::InvalidRule(format!(
                "at most {MAX_NETWORK_RULES} network rules are allowed"
            )));
        }
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.port == Some(0) {
                return Err(NetworkRuleError::InvalidRule(format!(
                    "rule {index}: port must be 1..=65535"
                )));
            }
            if rule.cidr.is_some() && rule.domain.is_some() {
                return Err(NetworkRuleError::InvalidRule(format!(
                    "rule {index}: cidr and domain cannot both be set"
                )));
            }
            if let Some(domain) = &rule.domain {
                validate_domain(domain).map_err(|_| {
                    NetworkRuleError::InvalidRule(format!(
                        "rule {index}: invalid domain name {domain:?}"
                    ))
                })?;
            }
        }
        Ok(())
    }
}

/// Application-provided persistence for per-box outbound network rules.
pub trait NetworkRuleStore: Send + Sync {
    fn get(&self, box_id: &BoxId) -> Result<Option<NetworkRuleSet>, MetadataStoreError>;
    fn put(&self, box_id: &BoxId, rules: &NetworkRuleSet) -> Result<(), MetadataStoreError>;
    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError>;
}

/// Default standalone store writing `<box_dir>/network_rules.json`.
pub struct FileNetworkRuleStore {
    root: PathBuf,
}

impl FileNetworkRuleStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FileNetworkRuleStore { root: root.into() }
    }

    fn path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("network_rules.json")
    }
}

impl NetworkRuleStore for FileNetworkRuleStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<NetworkRuleSet>, MetadataStoreError> {
        match fs::read_to_string(self.path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put(&self, box_id: &BoxId, rules: &NetworkRuleSet) -> Result<(), MetadataStoreError> {
        let path = self.path(box_id);
        if rules.is_empty() {
            return match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.into()),
            };
        }
        write_rules_file(&path, rules)
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        match fs::remove_file(self.path(box_id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

fn write_rules_file(path: &Path, rules: &NetworkRuleSet) -> Result<(), MetadataStoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(rules)?;
    let tmp = path.with_file_name(format!(".network_rules.tmp-{}", BoxId::generate().as_str()));
    fs::write(&tmp, &bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}
