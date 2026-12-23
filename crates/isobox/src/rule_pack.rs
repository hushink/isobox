//! Versioned portable rule packs across all rule categories.

use std::fmt;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::icmp_rules::IcmpRuleSet;
use crate::inbound_rules::InboundRuleSet;
use crate::net_rules::{NetworkRuleMode, NetworkRuleSet};
use crate::process_rules::ProcessRuleSet;
use crate::registry_rules::RegistryRuleSet;
use crate::registry_value_rules::RegistryValueRuleSet;
use crate::rules::RuleSet;

pub const RULE_PACK_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePack {
    pub version: u32,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub exported_at_ms: u64,
    #[serde(default)]
    pub rules: RuleSet,
    #[serde(default)]
    pub registry_rules: RegistryRuleSet,
    #[serde(default)]
    pub process_rules: ProcessRuleSet,
    #[serde(default)]
    pub inbound_rules: InboundRuleSet,
    #[serde(default)]
    pub registry_value_rules: RegistryValueRuleSet,
    #[serde(default)]
    pub icmp_rules: IcmpRuleSet,
    #[serde(default)]
    pub network_rules: NetworkRuleSet,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RulePackImportMode {
    #[default]
    Replace,
    Merge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePackInfo {
    pub path: PathBuf,
    pub version: u32,
    pub name: Option<String>,
    pub total_rules: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePackImportOutcome {
    pub version: u32,
    pub mode: RulePackImportMode,
    pub imported_rules: u64,
    pub total_rules: u64,
}

#[derive(Debug)]
pub enum RulePackError {
    InvalidPack(String),
    UnsupportedVersion(u32),
    AlreadyExists(PathBuf),
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for RulePackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RulePackError::InvalidPack(msg) => write!(f, "invalid rule pack: {msg}"),
            RulePackError::UnsupportedVersion(version) => {
                write!(f, "unsupported rule pack version {version}")
            }
            RulePackError::AlreadyExists(path) => {
                write!(f, "rule pack already exists: {}", path.display())
            }
            RulePackError::Io(e) => write!(f, "rule pack i/o: {e}"),
            RulePackError::Json(e) => write!(f, "rule pack json: {e}"),
        }
    }
}

impl std::error::Error for RulePackError {}

impl From<io::Error> for RulePackError {
    fn from(e: io::Error) -> Self {
        RulePackError::Io(e)
    }
}

impl From<serde_json::Error> for RulePackError {
    fn from(e: serde_json::Error) -> Self {
        RulePackError::Json(e)
    }
}

impl RulePack {
    pub fn total_rules(&self) -> u64 {
        let mut total = 0u64;
        total += self.rules.rules.len() as u64;
        total += self.registry_rules.rules.len() as u64;
        total += self.process_rules.rules.len() as u64;
        total += self.inbound_rules.rules.len() as u64;
        total += self.registry_value_rules.rules.len() as u64;
        total += self.icmp_rules.rules.len() as u64;
        total += self.network_rules.rules.len() as u64;
        total
    }

    pub fn validate_and_expand(self) -> Result<RulePack, RulePackError> {
        if self.version != RULE_PACK_VERSION {
            return Err(RulePackError::UnsupportedVersion(self.version));
        }
        let rules = self
            .rules
            .expanded()
            .map_err(|e| RulePackError::InvalidPack(e.to_string()))?;
        let registry_rules = self
            .registry_rules
            .expanded()
            .map_err(|e| RulePackError::InvalidPack(e.to_string()))?;
        let process_rules = self
            .process_rules
            .expanded()
            .map_err(|e| RulePackError::InvalidPack(e.to_string()))?;
        self.inbound_rules
            .validate()
            .map_err(|e| RulePackError::InvalidPack(e.to_string()))?;
        let registry_value_rules = self
            .registry_value_rules
            .expanded()
            .map_err(|e| RulePackError::InvalidPack(e.to_string()))?;
        self.icmp_rules
            .validate()
            .map_err(|e| RulePackError::InvalidPack(e.to_string()))?;
        self.network_rules
            .validate()
            .map_err(|e| RulePackError::InvalidPack(e.to_string()))?;
        Ok(RulePack {
            version: self.version,
            name: self.name,
            exported_at_ms: self.exported_at_ms,
            rules,
            registry_rules,
            process_rules,
            inbound_rules: self.inbound_rules,
            registry_value_rules,
            icmp_rules: self.icmp_rules,
            network_rules: self.network_rules,
        })
    }
}

pub(crate) fn merge_network_rules(
    existing: NetworkRuleSet,
    incoming: NetworkRuleSet,
) -> NetworkRuleSet {
    let mode = if incoming.mode == NetworkRuleMode::AllowList {
        NetworkRuleMode::AllowList
    } else {
        existing.mode
    };
    let mut rules = existing.rules;
    rules.extend(incoming.rules);
    NetworkRuleSet { mode, rules }
}
