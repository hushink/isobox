//! Explicit ICMP type/code/remote rules enforced by the kernel WFP callout.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::net_rules::NetworkRuleAction;
use crate::persistence::MetadataStoreError;
use crate::policy::Cidr;

pub const MAX_ICMP_RULES: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IcmpRuleSet {
    pub rules: Vec<IcmpRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IcmpRule {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub action: NetworkRuleAction,
    /// ICMP/ICMPv6 type; None matches any type.
    #[serde(default)]
    pub icmp_type: Option<u8>,
    /// ICMP/ICMPv6 code; None matches any code; requires `icmp_type`.
    #[serde(default)]
    pub icmp_code: Option<u8>,
    /// Optional remote (destination) CIDR filter.
    #[serde(default)]
    pub cidr: Option<Cidr>,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug)]
pub enum IcmpRuleError {
    InvalidRule(String),
    UnsupportedPolicy,
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for IcmpRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IcmpRuleError::InvalidRule(msg) => write!(f, "invalid ICMP rule: {msg}"),
            IcmpRuleError::UnsupportedPolicy => f.write_str(
                "ICMP rules require virtualization.files = true with strategy = \"virtualize\"",
            ),
            IcmpRuleError::Io(e) => write!(f, "ICMP rule i/o: {e}"),
            IcmpRuleError::Json(e) => write!(f, "ICMP rule json: {e}"),
        }
    }
}

impl std::error::Error for IcmpRuleError {}

impl From<io::Error> for IcmpRuleError {
    fn from(e: io::Error) -> Self {
        IcmpRuleError::Io(e)
    }
}

impl From<serde_json::Error> for IcmpRuleError {
    fn from(e: serde_json::Error) -> Self {
        IcmpRuleError::Json(e)
    }
}

impl From<IcmpRuleError> for MetadataStoreError {
    fn from(e: IcmpRuleError) -> Self {
        match e {
            IcmpRuleError::Io(e) => e.into(),
            IcmpRuleError::Json(e) => e.into(),
            other => MetadataStoreError::Backend(other.to_string()),
        }
    }
}

impl IcmpRuleSet {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn validate(&self) -> Result<(), IcmpRuleError> {
        if self.rules.len() > MAX_ICMP_RULES {
            return Err(IcmpRuleError::InvalidRule(format!(
                "at most {MAX_ICMP_RULES} ICMP rules are allowed"
            )));
        }
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.icmp_code.is_some() && rule.icmp_type.is_none() {
                return Err(IcmpRuleError::InvalidRule(format!(
                    "rule {index}: icmp_code requires icmp_type"
                )));
            }
        }
        Ok(())
    }
}

pub(crate) fn write_rules_json(
    path: &Path,
    rules: &IcmpRuleSet,
) -> Result<(), IcmpRuleError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(rules)?;
    let tmp = path.with_file_name(format!(".icmp_rules.tmp-{}", BoxId::generate().as_str()));
    fs::write(&tmp, &bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

pub(crate) fn materialize_for_helper(
    box_dir: &Path,
    rules: &IcmpRuleSet,
) -> Result<(), IcmpRuleError> {
    let path = box_dir.join("icmp_rules.json");
    if rules.is_empty() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        };
    }
    write_rules_json(&path, rules)
}

pub(crate) fn read_materialized_icmp_rules(box_dir: &Path) -> Result<IcmpRuleSet, String> {
    let path = box_dir.join("icmp_rules.json");
    match fs::read_to_string(&path) {
        Ok(text) => {
            let parsed: IcmpRuleSet = serde_json::from_str(&text)
                .map_err(|e| format!("parse {}: {e}", path.display()))?;
            parsed
                .validate()
                .map_err(|e| format!("validate {}: {e}", path.display()))?;
            Ok(parsed)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(IcmpRuleSet::default()),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}
