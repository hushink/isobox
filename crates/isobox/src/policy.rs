use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::mapping::{MappingError, validate_mappings};
use crate::registry::{RegistryMappingError, validate_registry_mappings};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub mappings: Vec<Mapping>,
    pub registry_mappings: Vec<RegistryMapping>,
    pub auto_read_only_exe_dir: bool,
    pub network: NetworkPolicy,
    pub virtualization: VirtualizationPolicy,
    pub limits: ResourceLimits,
    pub env: BTreeMap<String, String>,
    pub ui_restrictions: UiRestrictions,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mappings: Vec::new(),
            registry_mappings: Vec::new(),
            auto_read_only_exe_dir: true,
            network: NetworkPolicy::default(),
            virtualization: VirtualizationPolicy::default(),
            limits: ResourceLimits::default(),
            env: BTreeMap::new(),
            ui_restrictions: UiRestrictions::default(),
        }
    }
}

impl Policy {
    pub fn validate(&self) -> Result<(), PolicyError> {
        validate_mappings(&self.mappings).map_err(PolicyError::Mapping)?;
        validate_registry_mappings(&self.registry_mappings).map_err(PolicyError::Registry)?;
        match self.network.mode {
            NetworkMode::AllowList => {
                if self.network.cidrs.is_empty() && self.network.domains.is_empty() {
                    return Err(PolicyError::Network(
                        "mode = \"allow-list\" requires at least one cidr or domain".to_owned(),
                    ));
                }
            }
            NetworkMode::AllowAll | NetworkMode::DenyAll => {
                if !self.network.cidrs.is_empty() || !self.network.domains.is_empty() {
                    return Err(PolicyError::Network(
                        "cidrs/domains are only allowed with mode = \"allow-list\"".to_owned(),
                    ));
                }
            }
        }
        for domain in &self.network.domains {
            validate_domain(domain)?;
        }
        validate_inbound(&self.network.inbound)?;
        if self.limits.memory_bytes == Some(0) {
            return Err(PolicyError::Limits("memory_bytes must be > 0".to_owned()));
        }
        if matches!(self.limits.cpu_rate_percent, Some(p) if p == 0 || p > 100) {
            return Err(PolicyError::Limits(
                "cpu_rate_percent must be in 1..=100".to_owned(),
            ));
        }
        if self.limits.max_processes == Some(0) {
            return Err(PolicyError::Limits("max_processes must be > 0".to_owned()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Mapping(MappingError),
    Registry(RegistryMappingError),
    Network(String),
    Limits(String),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::Mapping(e) => write!(f, "invalid mapping: {e}"),
            PolicyError::Registry(e) => write!(f, "invalid registry mapping: {e}"),
            PolicyError::Network(msg) => write!(f, "invalid network policy: {msg}"),
            PolicyError::Limits(msg) => write!(f, "invalid resource limit: {msg}"),
        }
    }
}

impl std::error::Error for PolicyError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub host_path: PathBuf,
    pub access: MappingAccess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryMapping {
    pub key: String,
    pub access: MappingAccess,
}

/// How writes outside the box profile and explicit mappings are handled when
/// file virtualization is enabled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WriteStrategy {
    /// Redirect writes to the box virtual store (default).
    #[default]
    Virtualize,
    /// Reject writes instead of virtualizing them.
    Deny,
}

/// Kernel-driver backed capabilities. The driver is installed as a mandatory
/// part of the main application; enabling file virtualization requires it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VirtualizationPolicy {
    pub files: bool,
    pub strategy: WriteStrategy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MappingAccess {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    pub mode: NetworkMode,
    #[serde(default)]
    pub cidrs: Vec<Cidr>,
    /// Exact hostnames resolved to IP addresses when the policy is applied.
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub inbound: InboundPolicy,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            mode: NetworkMode::AllowAll,
            cidrs: Vec::new(),
            domains: Vec::new(),
            inbound: InboundPolicy::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InboundPolicy {
    pub mode: NetworkMode,
    pub cidrs: Vec<Cidr>,
}

impl Default for InboundPolicy {
    fn default() -> Self {
        Self {
            mode: NetworkMode::AllowAll,
            cidrs: Vec::new(),
        }
    }
}

fn validate_inbound(inbound: &InboundPolicy) -> Result<(), PolicyError> {
    match inbound.mode {
        NetworkMode::AllowList => {
            if inbound.cidrs.is_empty() {
                return Err(PolicyError::Network(
                    "inbound allow-list requires at least one cidr".to_owned(),
                ));
            }
        }
        NetworkMode::AllowAll | NetworkMode::DenyAll => {
            if !inbound.cidrs.is_empty() {
                return Err(PolicyError::Network(
                    "inbound cidrs are only allowed with mode = \"allow-list\"".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_domain(domain: &str) -> Result<(), PolicyError> {
    let invalid = || PolicyError::Network(format!("invalid domain name: {domain:?}"));
    if domain.is_empty()
        || domain.len() > 253
        || !domain.is_ascii()
        || domain.parse::<IpAddr>().is_ok()
    {
        return Err(invalid());
    }
    for label in domain.split('.') {
        let valid_label = !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !valid_label {
            return Err(invalid());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    AllowAll,
    DenyAll,
    AllowList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }
}

impl FromStr for Cidr {
    type Err = CidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = s.split_once('/').ok_or(CidrParseError)?;
        let addr: IpAddr = addr.parse().map_err(|_| CidrParseError)?;
        let prefix: u8 = prefix.parse().map_err(|_| CidrParseError)?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return Err(CidrParseError);
        }
        Ok(Cidr { addr, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Serialize for Cidr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(D::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrParseError;

impl fmt::Display for CidrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid CIDR: expected <ip>/<prefix>, e.g. 10.0.0.0/8 or 2001:db8::/32")
    }
}

impl std::error::Error for CidrParseError {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResourceLimits {
    pub memory_bytes: Option<u64>,
    pub cpu_rate_percent: Option<u8>,
    pub max_processes: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UiRestrictions {
    pub block_clipboard_read: bool,
    pub block_clipboard_write: bool,
    pub block_handles: bool,
}

impl Default for UiRestrictions {
    fn default() -> Self {
        Self {
            block_clipboard_read: true,
            block_clipboard_write: true,
            block_handles: true,
        }
    }
}
