//! Explicit inbound network rule extensions (protocol, local port range, cidr).

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::net_rules::{NetworkProtocol, NetworkRuleAction};
use crate::persistence::MetadataStoreError;
use crate::policy::Cidr;

pub const MAX_INBOUND_RULES: usize = 128;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InboundRuleSet {
    pub rules: Vec<InboundRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundRule {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub action: NetworkRuleAction,
    #[serde(default)]
    pub protocol: NetworkProtocol,
    /// Exact local (listening) port or start of an inclusive range.
    #[serde(default)]
    pub port: Option<u16>,
    /// Optional inclusive range end; requires `port` and must be >= `port`.
    #[serde(default)]
    pub port_end: Option<u16>,
    /// Optional remote (client) CIDR filter.
    #[serde(default)]
    pub cidr: Option<Cidr>,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug)]
pub enum InboundRuleError {
    InvalidRule(String),
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for InboundRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InboundRuleError::InvalidRule(msg) => write!(f, "invalid inbound rule: {msg}"),
            InboundRuleError::Io(e) => write!(f, "inbound rule i/o: {e}"),
            InboundRuleError::Json(e) => write!(f, "inbound rule json: {e}"),
        }
    }
}

impl std::error::Error for InboundRuleError {}

impl From<io::Error> for InboundRuleError {
    fn from(e: io::Error) -> Self {
        InboundRuleError::Io(e)
    }
}

impl From<serde_json::Error> for InboundRuleError {
    fn from(e: serde_json::Error) -> Self {
        InboundRuleError::Json(e)
    }
}

impl From<InboundRuleError> for MetadataStoreError {
    fn from(e: InboundRuleError) -> Self {
        match e {
            InboundRuleError::Io(e) => e.into(),
            InboundRuleError::Json(e) => e.into(),
            other => MetadataStoreError::Backend(other.to_string()),
        }
    }
}

impl InboundRuleSet {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn validate(&self) -> Result<(), InboundRuleError> {
        if self.rules.len() > MAX_INBOUND_RULES {
            return Err(InboundRuleError::InvalidRule(format!(
                "at most {MAX_INBOUND_RULES} inbound rules are allowed"
            )));
        }
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.port == Some(0) {
                return Err(InboundRuleError::InvalidRule(format!(
                    "rule {index}: port must be 1..=65535"
                )));
            }
            match (rule.port, rule.port_end) {
                (None, Some(_)) => {
                    return Err(InboundRuleError::InvalidRule(format!(
                        "rule {index}: port_end requires port"
                    )));
                }
                (Some(start), Some(end)) if end < start => {
                    return Err(InboundRuleError::InvalidRule(format!(
                        "rule {index}: port_end must be >= port"
                    )));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

pub(crate) fn write_rules_json(
    path: &Path,
    rules: &InboundRuleSet,
) -> Result<(), InboundRuleError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(rules)?;
    let tmp = path.with_file_name(format!(".inbound_rules.tmp-{}", BoxId::generate().as_str()));
    fs::write(&tmp, &bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}
