use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::dns_policy::DnsPolicy;
use crate::id::BoxId;
use crate::inbound_rules::InboundRuleSet;
use crate::net_rules::NetworkRuleSet;
use crate::proxy::ProxyPolicy;
use crate::platform::PlatformError;
use crate::policy::{Mapping, MappingAccess, NetworkPolicy, RegistryMapping, VirtualizationPolicy};
use crate::signature::ProcessSignature;

pub const HELPER_PROTOCOL_VERSION: u32 = 1;
pub const HELPER_FILE_NAME: &str = "isobox-helper.exe";
pub const HELPER_PATH_ENV: &str = "ISOBOX_HELPER";

/// Locate `isobox-helper.exe`: explicit env override (absolute) wins,
/// otherwise a sibling of the host executable.
pub fn resolve_helper_path(
    env_override: Option<&OsStr>,
    host_exe: &Path,
) -> Result<PathBuf, HelperPathError> {
    if let Some(raw) = env_override.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if !p.is_absolute() {
            return Err(HelperPathError::EnvNotAbsolute(p));
        }
        return Ok(p);
    }
    if !host_exe.is_absolute() {
        return Err(HelperPathError::HostExeNotAbsolute(host_exe.to_path_buf()));
    }
    match host_exe.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => Ok(dir.join(HELPER_FILE_NAME)),
        _ => Err(HelperPathError::HostExeNotAbsolute(host_exe.to_path_buf())),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperPathError {
    EnvNotAbsolute(PathBuf),
    HostExeNotAbsolute(PathBuf),
}

impl fmt::Display for HelperPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HelperPathError::EnvNotAbsolute(p) => {
                write!(f, "ISOBOX_HELPER must be an absolute path: {}", p.display())
            }
            HelperPathError::HostExeNotAbsolute(p) => {
                write!(f, "host executable path must be absolute: {}", p.display())
            }
        }
    }
}

impl std::error::Error for HelperPathError {}

pub fn is_valid_nonce(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// One request per helper invocation (the helper runs elevated, executes a
/// single fixed command and exits). Newline-delimited JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperRequest {
    pub v: u32,
    pub nonce: String,
    pub command: HelperCommand,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum HelperCommand {
    ProvisionBox {
        box_id: BoxId,
        password: String,
        profile_dir: PathBuf,
    },
    GrantMapping {
        box_id: BoxId,
        host_path: PathBuf,
        access: MappingAccess,
    },
    RevokeMapping {
        box_id: BoxId,
        host_path: PathBuf,
    },
    GrantRegistryMapping {
        box_id: BoxId,
        key: String,
        access: MappingAccess,
    },
    RevokeRegistryMapping {
        box_id: BoxId,
        key: String,
    },
    ApplyNetworkPolicy {
        box_id: BoxId,
        policy: NetworkPolicy,
    },
    ApplyVirtualizationPolicy {
        box_id: BoxId,
        box_dir: PathBuf,
        profile_dir: PathBuf,
        policy: VirtualizationPolicy,
        mappings: Vec<Mapping>,
        registry_mappings: Vec<RegistryMapping>,
    },
    DeleteBox {
        box_id: BoxId,
        box_dir: PathBuf,
        /// Mapping paths whose explicit ACLs must be revoked best-effort
        /// before the box is removed (one helper elevation for the whole
        /// delete operation).
        #[serde(default)]
        revoke_paths: Vec<PathBuf>,
        #[serde(default)]
        revoke_registry_keys: Vec<String>,
    },
    /// Execute several primitive commands in one elevated helper invocation
    /// so a high-level operation triggers at most one UAC prompt. Stops at the
    /// first failure; nested batches are rejected.
    Batch {
        commands: Vec<HelperCommand>,
    },
}

// Redact the account password from debug output.
impl fmt::Debug for HelperCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HelperCommand::ProvisionBox {
                box_id,
                profile_dir,
                ..
            } => f
                .debug_struct("ProvisionBox")
                .field("box_id", box_id)
                .field("password", &"<redacted>")
                .field("profile_dir", profile_dir)
                .finish(),
            HelperCommand::GrantMapping {
                box_id,
                host_path,
                access,
            } => f
                .debug_struct("GrantMapping")
                .field("box_id", box_id)
                .field("host_path", host_path)
                .field("access", access)
                .finish(),
            HelperCommand::RevokeMapping { box_id, host_path } => f
                .debug_struct("RevokeMapping")
                .field("box_id", box_id)
                .field("host_path", host_path)
                .finish(),
            HelperCommand::GrantRegistryMapping {
                box_id,
                key,
                access,
            } => f
                .debug_struct("GrantRegistryMapping")
                .field("box_id", box_id)
                .field("key", key)
                .field("access", access)
                .finish(),
            HelperCommand::RevokeRegistryMapping { box_id, key } => f
                .debug_struct("RevokeRegistryMapping")
                .field("box_id", box_id)
                .field("key", key)
                .finish(),
            HelperCommand::ApplyNetworkPolicy { box_id, policy } => f
                .debug_struct("ApplyNetworkPolicy")
                .field("box_id", box_id)
                .field("policy", policy)
                .finish(),
            HelperCommand::ApplyVirtualizationPolicy {
                box_id,
                box_dir,
                profile_dir,
                policy,
                mappings,
                registry_mappings,
            } => f
                .debug_struct("ApplyVirtualizationPolicy")
                .field("box_id", box_id)
                .field("box_dir", box_dir)
                .field("profile_dir", profile_dir)
                .field("policy", policy)
                .field("mappings", mappings)
                .field("registry_mappings", registry_mappings)
                .finish(),
            HelperCommand::DeleteBox {
                box_id,
                box_dir,
                revoke_paths,
                revoke_registry_keys,
            } => f
                .debug_struct("DeleteBox")
                .field("box_id", box_id)
                .field("box_dir", box_dir)
                .field("revoke_paths", revoke_paths)
                .field("revoke_registry_keys", revoke_registry_keys)
                .finish(),
            HelperCommand::Batch { commands } => {
                f.debug_struct("Batch").field("commands", commands).finish()
            }
        }
    }
}

impl HelperRequest {
    pub fn new(nonce: String, command: HelperCommand) -> Self {
        HelperRequest {
            v: HELPER_PROTOCOL_VERSION,
            nonce,
            command,
        }
    }

    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_line(line: &str) -> Result<Self, HelperProtocolError> {
        let req: HelperRequest = serde_json::from_str(trim_line(line))?;
        if req.v != HELPER_PROTOCOL_VERSION {
            return Err(HelperProtocolError::UnsupportedVersion(req.v));
        }
        if !is_valid_nonce(&req.nonce) {
            return Err(HelperProtocolError::InvalidNonce);
        }
        Ok(req)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ProcessAction {
    Terminate,
    Suspend,
    Resume,
}

/// Dedicated helper request for single-process control, kept separate from
/// [`HelperCommand`] so existing helper command consumers remain compatible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessControlRequest {
    pub v: u32,
    pub nonce: String,
    pub box_id: BoxId,
    pub pid: u32,
    pub action: ProcessAction,
}

impl ProcessControlRequest {
    pub fn new(nonce: String, box_id: BoxId, pid: u32, action: ProcessAction) -> Self {
        ProcessControlRequest {
            v: HELPER_PROTOCOL_VERSION,
            nonce,
            box_id,
            pid,
            action,
        }
    }

    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_line(line: &str) -> Result<Self, HelperProtocolError> {
        let req: ProcessControlRequest = serde_json::from_str(trim_line(line))?;
        if req.v != HELPER_PROTOCOL_VERSION {
            return Err(HelperProtocolError::UnsupportedVersion(req.v));
        }
        if !is_valid_nonce(&req.nonce) {
            return Err(HelperProtocolError::InvalidNonce);
        }
        Ok(req)
    }
}

/// Dedicated helper request for elevated process signature verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyProcessRequest {
    pub v: u32,
    pub nonce: String,
    pub pid: u32,
}

impl VerifyProcessRequest {
    pub fn new(nonce: String, pid: u32) -> Self {
        VerifyProcessRequest {
            v: HELPER_PROTOCOL_VERSION,
            nonce,
            pid,
        }
    }

    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_line(line: &str) -> Result<Self, HelperProtocolError> {
        let req: VerifyProcessRequest = serde_json::from_str(trim_line(line))?;
        if req.v != HELPER_PROTOCOL_VERSION {
            return Err(HelperProtocolError::UnsupportedVersion(req.v));
        }
        if !is_valid_nonce(&req.nonce) {
            return Err(HelperProtocolError::InvalidNonce);
        }
        Ok(req)
    }
}

/// Dedicated helper request for explicit inbound network rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundRulesRequest {
    pub v: u32,
    pub nonce: String,
    pub box_id: BoxId,
    pub rules: InboundRuleSet,
}

impl InboundRulesRequest {
    pub fn new(nonce: String, box_id: BoxId, rules: InboundRuleSet) -> Self {
        InboundRulesRequest {
            v: HELPER_PROTOCOL_VERSION,
            nonce,
            box_id,
            rules,
        }
    }

    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_line(line: &str) -> Result<Self, HelperProtocolError> {
        let req: InboundRulesRequest = serde_json::from_str(trim_line(line))?;
        if req.v != HELPER_PROTOCOL_VERSION {
            return Err(HelperProtocolError::UnsupportedVersion(req.v));
        }
        if !is_valid_nonce(&req.nonce) {
            return Err(HelperProtocolError::InvalidNonce);
        }
        Ok(req)
    }
}

/// Dedicated helper request for the per-box forced local proxy policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyPolicyRequest {
    pub v: u32,
    pub nonce: String,
    pub box_id: BoxId,
    pub policy: ProxyPolicy,
}

impl ProxyPolicyRequest {
    pub fn new(nonce: String, box_id: BoxId, policy: ProxyPolicy) -> Self {
        ProxyPolicyRequest {
            v: HELPER_PROTOCOL_VERSION,
            nonce,
            box_id,
            policy,
        }
    }

    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_line(line: &str) -> Result<Self, HelperProtocolError> {
        let req: ProxyPolicyRequest = serde_json::from_str(trim_line(line))?;
        if req.v != HELPER_PROTOCOL_VERSION {
            return Err(HelperProtocolError::UnsupportedVersion(req.v));
        }
        if !is_valid_nonce(&req.nonce) {
            return Err(HelperProtocolError::InvalidNonce);
        }
        Ok(req)
    }
}

/// Dedicated helper request for per-box DNS egress policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsPolicyRequest {
    pub v: u32,
    pub nonce: String,
    pub box_id: BoxId,
    pub policy: DnsPolicy,
}

impl DnsPolicyRequest {
    pub fn new(nonce: String, box_id: BoxId, policy: DnsPolicy) -> Self {
        DnsPolicyRequest {
            v: HELPER_PROTOCOL_VERSION,
            nonce,
            box_id,
            policy,
        }
    }

    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_line(line: &str) -> Result<Self, HelperProtocolError> {
        let req: DnsPolicyRequest = serde_json::from_str(trim_line(line))?;
        if req.v != HELPER_PROTOCOL_VERSION {
            return Err(HelperProtocolError::UnsupportedVersion(req.v));
        }
        if !is_valid_nonce(&req.nonce) {
            return Err(HelperProtocolError::InvalidNonce);
        }
        Ok(req)
    }
}

/// Dedicated helper request for explicit outbound network rules, kept separate
/// from [`HelperCommand`] so existing helper command consumers remain compatible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRulesRequest {
    pub v: u32,
    pub nonce: String,
    pub box_id: BoxId,
    pub rules: NetworkRuleSet,
}

impl NetworkRulesRequest {
    pub fn new(nonce: String, box_id: BoxId, rules: NetworkRuleSet) -> Self {
        NetworkRulesRequest {
            v: HELPER_PROTOCOL_VERSION,
            nonce,
            box_id,
            rules,
        }
    }

    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_line(line: &str) -> Result<Self, HelperProtocolError> {
        let req: NetworkRulesRequest = serde_json::from_str(trim_line(line))?;
        if req.v != HELPER_PROTOCOL_VERSION {
            return Err(HelperProtocolError::UnsupportedVersion(req.v));
        }
        if !is_valid_nonce(&req.nonce) {
            return Err(HelperProtocolError::InvalidNonce);
        }
        Ok(req)
    }
}

/// Dedicated helper request for suspending/resuming a whole session's current
/// process set in one elevated invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessListControlRequest {
    pub v: u32,
    pub nonce: String,
    pub box_id: BoxId,
    pub pids: Vec<u32>,
    pub action: ProcessAction,
}

impl ProcessListControlRequest {
    pub fn new(
        nonce: String,
        box_id: BoxId,
        pids: Vec<u32>,
        action: ProcessAction,
    ) -> Self {
        ProcessListControlRequest {
            v: HELPER_PROTOCOL_VERSION,
            nonce,
            box_id,
            pids,
            action,
        }
    }

    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_line(line: &str) -> Result<Self, HelperProtocolError> {
        let req: ProcessListControlRequest = serde_json::from_str(trim_line(line))?;
        if req.v != HELPER_PROTOCOL_VERSION {
            return Err(HelperProtocolError::UnsupportedVersion(req.v));
        }
        if !is_valid_nonce(&req.nonce) {
            return Err(HelperProtocolError::InvalidNonce);
        }
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum HelperResponse {
    Ok {
        v: u32,
        nonce: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        warning: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<ProcessSignature>,
    },
    Err {
        v: u32,
        nonce: String,
        message: String,
    },
}

impl HelperResponse {
    pub fn ok(nonce: &str) -> Self {
        HelperResponse::Ok {
            v: HELPER_PROTOCOL_VERSION,
            nonce: nonce.to_owned(),
            warning: None,
            signature: None,
        }
    }

    pub fn ok_with_warning(nonce: &str, warning: impl Into<String>) -> Self {
        HelperResponse::Ok {
            v: HELPER_PROTOCOL_VERSION,
            nonce: nonce.to_owned(),
            warning: Some(warning.into()),
            signature: None,
        }
    }

    pub fn ok_with_signature(nonce: &str, signature: ProcessSignature) -> Self {
        HelperResponse::Ok {
            v: HELPER_PROTOCOL_VERSION,
            nonce: nonce.to_owned(),
            warning: None,
            signature: Some(signature),
        }
    }

    pub fn warning(&self) -> Option<&str> {
        match self {
            HelperResponse::Ok { warning, .. } => warning.as_deref(),
            HelperResponse::Err { .. } => None,
        }
    }

    pub fn signature(&self) -> Option<&ProcessSignature> {
        match self {
            HelperResponse::Ok { signature, .. } => signature.as_ref(),
            HelperResponse::Err { .. } => None,
        }
    }

    pub fn err(nonce: &str, message: impl Into<String>) -> Self {
        HelperResponse::Err {
            v: HELPER_PROTOCOL_VERSION,
            nonce: nonce.to_owned(),
            message: message.into(),
        }
    }

    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_line(line: &str, expected_nonce: &str) -> Result<Self, HelperProtocolError> {
        let resp: HelperResponse = serde_json::from_str(trim_line(line))?;
        let (v, nonce) = match &resp {
            HelperResponse::Ok { v, nonce, .. } => (*v, nonce),
            HelperResponse::Err { v, nonce, .. } => (*v, nonce),
        };
        if v != HELPER_PROTOCOL_VERSION {
            return Err(HelperProtocolError::UnsupportedVersion(v));
        }
        if nonce != expected_nonce {
            return Err(HelperProtocolError::NonceMismatch);
        }
        Ok(resp)
    }
}

fn trim_line(line: &str) -> &str {
    line.trim_end_matches('\n').trim_end_matches('\r')
}

#[derive(Debug)]
pub enum HelperProtocolError {
    Json(serde_json::Error),
    UnsupportedVersion(u32),
    InvalidNonce,
    NonceMismatch,
}

impl fmt::Display for HelperProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HelperProtocolError::Json(e) => write!(f, "helper protocol json error: {e}"),
            HelperProtocolError::UnsupportedVersion(v) => {
                write!(f, "unsupported helper protocol version: {v}")
            }
            HelperProtocolError::InvalidNonce => f.write_str("invalid helper nonce"),
            HelperProtocolError::NonceMismatch => f.write_str("helper response nonce mismatch"),
        }
    }
}

impl std::error::Error for HelperProtocolError {}

impl From<serde_json::Error> for HelperProtocolError {
    fn from(e: serde_json::Error) -> Self {
        HelperProtocolError::Json(e)
    }
}

/// Executes privileged helper commands (the elevated `isobox-helper.exe` in
/// production, fakes in tests).
pub trait HelperClient: Send + Sync {
    fn execute(&self, command: HelperCommand) -> Result<(), HelperError>;

    /// Like [`HelperClient::execute`], returning an optional degradation
    /// warning reported by the helper (e.g. ICMP policy without the driver).
    fn execute_with_warning(
        &self,
        command: HelperCommand,
    ) -> Result<Option<String>, HelperError> {
        self.execute(command).map(|_| None)
    }

    /// Install/start/verify the mandatory kernel driver via the elevated helper.
    fn install_driver(&self) -> Result<(), HelperError> {
        Err(HelperError::Rejected(
            "driver installation is not supported by this helper client".to_string(),
        ))
    }

    /// Stop and remove the kernel driver service and image via the elevated helper.
    fn uninstall_driver(&self) -> Result<(), HelperError> {
        Err(HelperError::Rejected(
            "driver removal is not supported by this helper client".to_string(),
        ))
    }

    /// Terminate, suspend, or resume one process owned by a box's session
    /// account via the elevated helper.
    fn control_process(
        &self,
        _box_id: &BoxId,
        _pid: u32,
        _action: ProcessAction,
    ) -> Result<(), HelperError> {
        Err(HelperError::Rejected(
            "process control is not supported by this helper client".to_string(),
        ))
    }

    /// Replace explicit outbound network rule filters for `box_id` via the
    /// elevated helper (WFP). Empty/disallowed rules are rejected by the helper.
    fn apply_network_rules(
        &self,
        _box_id: &BoxId,
        _rules: &NetworkRuleSet,
    ) -> Result<(), HelperError> {
        Err(HelperError::Rejected(
            "network rules are not supported by this helper client".to_string(),
        ))
    }

    /// Replace explicit inbound network rule filters (WFP) via the elevated helper.
    fn apply_inbound_rules(
        &self,
        _box_id: &BoxId,
        _rules: &InboundRuleSet,
    ) -> Result<(), HelperError> {
        Err(HelperError::Rejected(
            "inbound rules are not supported by this helper client".to_string(),
        ))
    }

    /// Replace the per-box DNS egress filters (WFP) via the elevated helper.
    fn apply_dns_policy(
        &self,
        _box_id: &BoxId,
        _policy: &DnsPolicy,
    ) -> Result<(), HelperError> {
        Err(HelperError::Rejected(
            "DNS policy is not supported by this helper client".to_string(),
        ))
    }

    /// Replace the per-box forced local proxy filters (WFP) via the elevated helper.
    fn apply_proxy_policy(
        &self,
        _box_id: &BoxId,
        _policy: &ProxyPolicy,
    ) -> Result<(), HelperError> {
        Err(HelperError::Rejected(
            "proxy policy is not supported by this helper client".to_string(),
        ))
    }

    /// Resolve a process image path and verify its Authenticode signature with
    /// the elevated helper (needed for processes the host user cannot open).
    fn verify_process_signature(&self, _pid: u32) -> Result<ProcessSignature, HelperError> {
        Err(HelperError::Rejected(
            "process signature verification is not supported by this helper client".to_string(),
        ))
    }

    /// Suspend or resume a batch of processes owned by a box account in one
    /// elevated helper invocation (used for whole-session freeze/unfreeze).
    fn control_processes(
        &self,
        _box_id: &BoxId,
        _pids: &[u32],
        _action: ProcessAction,
    ) -> Result<(), HelperError> {
        Err(HelperError::Rejected(
            "batch process control is not supported by this helper client".to_string(),
        ))
    }
}

#[derive(Debug)]
pub enum HelperError {
    Rejected(String),
    Protocol(HelperProtocolError),
    Path(HelperPathError),
    UnsafePath(PathBuf),
    Platform(PlatformError),
}

impl fmt::Display for HelperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HelperError::Rejected(msg) => write!(f, "helper rejected the request: {msg}"),
            HelperError::Protocol(e) => write!(f, "helper protocol error: {e}"),
            HelperError::Path(e) => write!(f, "helper path error: {e}"),
            HelperError::UnsafePath(p) => write!(
                f,
                "refusing to elevate helper writable by the current user: {}",
                p.display()
            ),
            HelperError::Platform(e) => write!(f, "helper platform error: {e}"),
        }
    }
}

impl std::error::Error for HelperError {}

impl From<HelperProtocolError> for HelperError {
    fn from(e: HelperProtocolError) -> Self {
        HelperError::Protocol(e)
    }
}

impl From<HelperPathError> for HelperError {
    fn from(e: HelperPathError) -> Self {
        HelperError::Path(e)
    }
}

impl From<PlatformError> for HelperError {
    fn from(e: PlatformError) -> Self {
        HelperError::Platform(e)
    }
}
