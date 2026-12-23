//! Per-box DNS egress policy (plain DNS and optional DNS-over-TLS lockdown).

use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::layout::Layout;
use crate::persistence::MetadataStoreError;

pub const MAX_DNS_SERVERS: usize = 32;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsPolicy {
    #[serde(default)]
    pub mode: DnsPolicyMode,
    pub servers: Vec<IpAddr>,
    #[serde(default)]
    pub block_dot: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum DnsPolicyMode {
    #[default]
    AllowAll,
    DenyAll,
    AllowList,
}

#[derive(Debug)]
pub enum DnsPolicyError {
    InvalidPolicy(String),
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for DnsPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsPolicyError::InvalidPolicy(msg) => write!(f, "invalid DNS policy: {msg}"),
            DnsPolicyError::Io(e) => write!(f, "DNS policy i/o: {e}"),
            DnsPolicyError::Json(e) => write!(f, "DNS policy json: {e}"),
        }
    }
}

impl std::error::Error for DnsPolicyError {}

impl From<io::Error> for DnsPolicyError {
    fn from(e: io::Error) -> Self {
        DnsPolicyError::Io(e)
    }
}

impl From<serde_json::Error> for DnsPolicyError {
    fn from(e: serde_json::Error) -> Self {
        DnsPolicyError::Json(e)
    }
}

impl DnsPolicy {
    /// True when this policy installs no WFP filters and needs no helper call.
    pub fn is_empty(&self) -> bool {
        self.mode == DnsPolicyMode::AllowAll && !self.block_dot && self.servers.is_empty()
    }

    pub fn validate(&self) -> Result<(), DnsPolicyError> {
        if self.servers.len() > MAX_DNS_SERVERS {
            return Err(DnsPolicyError::InvalidPolicy(format!(
                "at most {MAX_DNS_SERVERS} DNS servers are allowed"
            )));
        }
        match self.mode {
            DnsPolicyMode::AllowAll | DnsPolicyMode::DenyAll => {
                if !self.servers.is_empty() {
                    return Err(DnsPolicyError::InvalidPolicy(
                        "servers are only allowed with mode = \"allow-list\"".to_string(),
                    ));
                }
            }
            DnsPolicyMode::AllowList => {
                if self.servers.is_empty() {
                    return Err(DnsPolicyError::InvalidPolicy(
                        "mode = \"allow-list\" requires at least one server".to_string(),
                    ));
                }
            }
        }
        for server in &self.servers {
            if server.is_unspecified()
                || server.is_multicast()
                || *server == IpAddr::V4(Ipv4Addr::BROADCAST)
            {
                return Err(DnsPolicyError::InvalidPolicy(format!(
                    "invalid DNS server address {server}"
                )));
            }
        }
        Ok(())
    }
}

/// Application-provided persistence for per-box DNS policy.
pub trait DnsPolicyStore: Send + Sync {
    fn get(&self, box_id: &BoxId) -> Result<Option<DnsPolicy>, MetadataStoreError>;
    fn put(&self, box_id: &BoxId, policy: &DnsPolicy) -> Result<(), MetadataStoreError>;
    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError>;
}

/// Default standalone store writing `<box_dir>/dns_policy.json`.
pub struct FileDnsPolicyStore {
    root: PathBuf,
}

impl FileDnsPolicyStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FileDnsPolicyStore { root: root.into() }
    }

    fn path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("dns_policy.json")
    }
}

impl DnsPolicyStore for FileDnsPolicyStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<DnsPolicy>, MetadataStoreError> {
        match fs::read_to_string(self.path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put(&self, box_id: &BoxId, policy: &DnsPolicy) -> Result<(), MetadataStoreError> {
        let path = self.path(box_id);
        if policy.is_empty() {
            return match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.into()),
            };
        }
        write_policy_file(&path, policy)
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        match fs::remove_file(self.path(box_id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

fn write_policy_file(path: &Path, policy: &DnsPolicy) -> Result<(), MetadataStoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(policy)?;
    let tmp = path.with_file_name(format!(".dns_policy.tmp-{}", BoxId::generate().as_str()));
    fs::write(&tmp, &bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}
