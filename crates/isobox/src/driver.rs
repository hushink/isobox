//! Optional kernel-driver control protocol (v2). The driver is an optional
//! component: when it is missing, policies that do not require it keep working
//! with v1 semantics, while policies requesting virtualization fail closed.

use std::ffi::c_void;
use std::fmt;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::core::PCWSTR;

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::policy::{Mapping, MappingAccess, RegistryMapping, VirtualizationPolicy, WriteStrategy};
use crate::rules::{RuleAccess, RuleAction, RuleSet};

pub const DRIVER_PROTOCOL_VERSION: u32 = 2;
pub const DRIVER_DEVICE_PATH: &str = r"\\.\IsoboxControl";
pub const DRIVER_STATUS_DEVICE_PATH: &str = r"\\.\IsoboxStatus";
pub const DRIVER_CAPABILITY_STATUS_QUERY: u32 = 1;

const FILE_DEVICE_UNKNOWN: u32 = 0x22;
const FILE_WRITE_DATA_ACCESS: u32 = 0x2;
const FILE_READ_DATA_ACCESS: u32 = 0x1;
const METHOD_BUFFERED: u32 = 0;

const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

pub const IOCTL_ISOBOX_SET_BOX_POLICY: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x801,
    METHOD_BUFFERED,
    FILE_WRITE_DATA_ACCESS,
);
pub const IOCTL_ISOBOX_REMOVE_BOX: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x802,
    METHOD_BUFFERED,
    FILE_WRITE_DATA_ACCESS,
);
pub const IOCTL_ISOBOX_SET_ICMP_POLICY: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x803,
    METHOD_BUFFERED,
    FILE_WRITE_DATA_ACCESS,
);
pub const IOCTL_ISOBOX_QUERY_DRIVER_VERSION: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x804,
    METHOD_BUFFERED,
    FILE_WRITE_DATA_ACCESS,
);
pub const IOCTL_ISOBOX_QUERY_STATUS: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x805,
    METHOD_BUFFERED,
    FILE_READ_DATA_ACCESS,
);
pub const IOCTL_ISOBOX_SET_BOX_RULES: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x806,
    METHOD_BUFFERED,
    FILE_WRITE_DATA_ACCESS,
);
pub const DRIVER_ICMP_PROTOCOL_VERSION: u32 = 1;
pub const DRIVER_RULE_PROTOCOL_VERSION: u32 = 1;
const MAX_ICMP_CIDRS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverError {
    Unavailable(String),
    Rejected(String),
    Protocol(String),
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DriverError::Unavailable(msg) => write!(f, "kernel driver unavailable: {msg}"),
            DriverError::Rejected(msg) => write!(f, "kernel driver rejected request: {msg}"),
            DriverError::Protocol(msg) => write!(f, "kernel driver protocol error: {msg}"),
        }
    }
}

impl std::error::Error for DriverError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverBoxPolicy {
    pub box_id: BoxId,
    pub sid: String,
    pub box_dir: PathBuf,
    pub profile_dir: PathBuf,
    pub files_enabled: bool,
    pub write_strategy: WriteStrategy,
    pub mappings: Vec<Mapping>,
    pub registry_mappings: Vec<RegistryMapping>,
}

pub trait DriverClient {
    fn set_box_policy(&self, policy: &DriverBoxPolicy) -> Result<(), DriverError>;
    fn remove_box(&self, box_id: &BoxId) -> Result<(), DriverError>;
    fn set_icmp_policy(&self, _policy: &DriverIcmpPolicy) -> Result<(), DriverError> {
        Err(DriverError::Unavailable(
            "icmp policy not supported by driver client".to_string(),
        ))
    }
    fn query_version(&self) -> Result<DriverVersion, DriverError> {
        Err(DriverError::Unavailable(
            "driver version query not supported by driver client".to_string(),
        ))
    }

    fn query_status(&self) -> Result<DriverStatus, DriverError> {
        Err(DriverError::Unavailable(
            "driver status query not supported by driver client".to_string(),
        ))
    }

    fn set_box_rules(&self, _box_id: &BoxId, _rules: &RuleSet) -> Result<(), DriverError> {
        Err(DriverError::Unavailable(
            "file rules not supported by driver client".to_string(),
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverVersion {
    pub protocol: u32,
    pub icmp_protocol: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverStatus {
    pub protocol: u32,
    pub icmp_protocol: u32,
    pub capabilities: u32,
}

impl DriverStatus {
    pub fn compatible(&self) -> bool {
        self.protocol == DRIVER_PROTOCOL_VERSION
            && self.icmp_protocol == DRIVER_ICMP_PROTOCOL_VERSION
    }
}

pub fn decode_driver_status(bytes: &[u8]) -> Result<DriverStatus, DriverError> {
    if bytes.len() != 12 {
        return Err(DriverError::Protocol(format!(
            "unexpected driver status reply length {}",
            bytes.len()
        )));
    }
    Ok(DriverStatus {
        protocol: u32::from_le_bytes(bytes[..4].try_into().expect("four bytes")),
        icmp_protocol: u32::from_le_bytes(bytes[4..8].try_into().expect("four bytes")),
        capabilities: u32::from_le_bytes(bytes[8..12].try_into().expect("four bytes")),
    })
}

pub fn decode_driver_version(bytes: &[u8]) -> Result<DriverVersion, DriverError> {
    if bytes.len() != 8 {
        return Err(DriverError::Protocol(format!(
            "unexpected driver version reply length {}",
            bytes.len()
        )));
    }
    Ok(DriverVersion {
        protocol: u32::from_le_bytes(bytes[..4].try_into().expect("four bytes")),
        icmp_protocol: u32::from_le_bytes(bytes[4..8].try_into().expect("four bytes")),
    })
}

pub fn driver_version_compatible(version: DriverVersion) -> Result<(), String> {
    if version.protocol != DRIVER_PROTOCOL_VERSION {
        return Err(format!(
            "kernel driver protocol mismatch: driver={} expected={}",
            version.protocol, DRIVER_PROTOCOL_VERSION
        ));
    }
    if version.icmp_protocol != DRIVER_ICMP_PROTOCOL_VERSION {
        return Err(format!(
            "kernel driver ICMP protocol mismatch: driver={} expected={}",
            version.icmp_protocol, DRIVER_ICMP_PROTOCOL_VERSION
        ));
    }
    Ok(())
}

pub fn query_driver_version(client: &dyn DriverClient) -> Result<DriverVersion, DriverError> {
    client.query_version()
}

pub fn query_driver_status(client: &dyn DriverClient) -> Result<DriverStatus, DriverError> {
    client.query_status()
}

pub fn apply_box_rules(
    client: &dyn DriverClient,
    box_id: &BoxId,
    rules: &RuleSet,
) -> Result<(), DriverError> {
    client.set_box_rules(box_id, rules)
}

pub fn encode_box_rules(box_id: &BoxId, rules: &RuleSet) -> Result<Vec<u8>, DriverError> {
    if rules.rules.len() > 1024 {
        return Err(DriverError::Protocol(
            "too many file rules for driver".to_string(),
        ));
    }
    let mut buf = Vec::new();
    write_u32(&mut buf, DRIVER_RULE_PROTOCOL_VERSION);
    write_utf16_string(&mut buf, box_id.as_str());
    write_u32(&mut buf, rules.rules.len() as u32);
    for rule in &rules.rules {
        write_u32(&mut buf, u32::from(rule.enabled));
        write_u32(
            &mut buf,
            match rule.action {
                RuleAction::Block => 0,
                RuleAction::Isolate => 1,
                RuleAction::Allow => 2,
            },
        );
        write_u32(
            &mut buf,
            match rule.access {
                RuleAccess::Read => 1,
                RuleAccess::Write => 2,
                RuleAccess::Delete => 4,
                RuleAccess::Any => 7,
            },
        );
        write_utf16_string(&mut buf, rule.process.as_deref().unwrap_or("*"));
        write_utf16_string(&mut buf, &rule.path);
    }
    Ok(buf)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverIcmpCidr {
    /// 4 bytes for IPv4 (zero padded), 16 bytes for IPv6.
    pub addr: [u8; 16],
    pub prefix: u8,
    pub is_v6: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverIcmpPolicy {
    pub box_id: BoxId,
    pub sid: String,
    pub mode: u32,
    pub cidrs: Vec<DriverIcmpCidr>,
}

fn parse_dec_u64(text: &str, max: u64) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for b in text.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        if value > max {
            return None;
        }
    }
    Some(value)
}

fn valid_sid_string(sid: &str) -> bool {
    let mut parts = sid.split('-');
    if !matches!(parts.next(), Some("S") | Some("s")) {
        return false;
    }
    if parts.next().and_then(|p| parse_dec_u64(p, 0xFF)).is_none() {
        return false;
    }
    if parts
        .next()
        .and_then(|p| parse_dec_u64(p, 0x0000_FFFF_FFFF_FFFF))
        .is_none()
    {
        return false;
    }
    let mut subauth_count = 0usize;
    for part in parts {
        if parse_dec_u64(part, 0xFFFF_FFFF).is_none() || subauth_count >= 15 {
            return false;
        }
        subauth_count += 1;
    }
    true
}

pub fn encode_icmp_policy(policy: &DriverIcmpPolicy) -> Vec<u8> {
    let mut buf = Vec::new();
    write_u32(&mut buf, DRIVER_ICMP_PROTOCOL_VERSION);
    write_utf16_string(&mut buf, policy.box_id.as_str());
    write_utf16_string(&mut buf, &policy.sid);
    write_u32(&mut buf, policy.mode);
    write_u32(&mut buf, policy.cidrs.len() as u32);
    for cidr in &policy.cidrs {
        write_u32(&mut buf, if cidr.is_v6 { 6 } else { 4 });
        write_u32(&mut buf, u32::from(cidr.prefix));
        buf.extend_from_slice(&cidr.addr);
    }
    buf
}

pub fn decode_icmp_policy(buf: &[u8]) -> Result<DriverIcmpPolicy, DriverError> {
    let mut pos = 0;
    let version = read_u32(buf, &mut pos)?;
    if version != DRIVER_ICMP_PROTOCOL_VERSION {
        return Err(DriverError::Protocol(format!(
            "unsupported icmp policy version {version}"
        )));
    }
    let box_id_raw = read_utf16_string(buf, &mut pos)?;
    let box_id = BoxId::parse(&box_id_raw)
        .map_err(|e| DriverError::Protocol(format!("invalid box_id: {e}")))?;
    let sid = read_utf16_string(buf, &mut pos)?;
    if !valid_sid_string(&sid) {
        return Err(DriverError::Protocol(format!("invalid sid {sid:?}")));
    }
    let mode = read_u32(buf, &mut pos)?;
    if mode > 2 {
        return Err(DriverError::Protocol(format!("invalid icmp mode {mode}")));
    }
    let count = read_u32(buf, &mut pos)?;
    if count as usize > MAX_ICMP_CIDRS {
        return Err(DriverError::Protocol(format!(
            "unreasonable icmp cidr count {count}"
        )));
    }
    if mode != 2 && count != 0 {
        return Err(DriverError::Protocol(
            "cidrs are only allowed with mode = allow-list".to_string(),
        ));
    }
    let mut cidrs = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let family = read_u32(buf, &mut pos)?;
        let prefix = read_u32(buf, &mut pos)?;
        let end = pos
            .checked_add(16)
            .ok_or_else(|| DriverError::Protocol("offset overflow".to_string()))?;
        if end > buf.len() {
            return Err(DriverError::Protocol("truncated cidr".to_string()));
        }
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&buf[pos..end]);
        pos = end;
        let is_v6 = match family {
            4 => {
                if prefix > 32 || addr[4..].iter().any(|&b| b != 0) {
                    return Err(DriverError::Protocol("invalid IPv4 cidr".to_string()));
                }
                false
            }
            6 => {
                if prefix > 128 {
                    return Err(DriverError::Protocol("invalid IPv6 cidr".to_string()));
                }
                true
            }
            other => {
                return Err(DriverError::Protocol(format!(
                    "invalid cidr family {other}"
                )));
            }
        };
        cidrs.push(DriverIcmpCidr {
            addr,
            prefix: prefix as u8,
            is_v6,
        });
    }
    if pos != buf.len() {
        return Err(DriverError::Protocol("trailing bytes".to_string()));
    }
    Ok(DriverIcmpPolicy {
        box_id,
        sid,
        mode,
        cidrs,
    })
}

pub fn apply_icmp_policy(
    client: &dyn DriverClient,
    policy: &DriverIcmpPolicy,
) -> Result<(), DriverError> {
    client.set_icmp_policy(policy)
}

fn write_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn write_utf16_string(buf: &mut Vec<u8>, value: &str) {
    let units: Vec<u16> = value.encode_utf16().collect();
    let byte_len = (units.len() * 2) as u32;
    write_u32(buf, byte_len);
    for unit in units {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32, DriverError> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| DriverError::Protocol("offset overflow".to_string()))?;
    if end > buf.len() {
        return Err(DriverError::Protocol("truncated u32".to_string()));
    }
    let value = u32::from_le_bytes(buf[*pos..end].try_into().expect("four bytes"));
    *pos = end;
    Ok(value)
}

fn read_utf16_string(buf: &[u8], pos: &mut usize) -> Result<String, DriverError> {
    let byte_len = read_u32(buf, pos)? as usize;
    if !byte_len.is_multiple_of(2) {
        return Err(DriverError::Protocol(
            "UTF-16 string byte length must be even".to_string(),
        ));
    }
    let end = pos
        .checked_add(byte_len)
        .ok_or_else(|| DriverError::Protocol("offset overflow".to_string()))?;
    if end > buf.len() {
        return Err(DriverError::Protocol("truncated string".to_string()));
    }
    let units: Vec<u16> = buf[*pos..end]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    *pos = end;
    String::from_utf16(&units)
        .map_err(|_| DriverError::Protocol("invalid UTF-16 string".to_string()))
}

const DRIVER_FLAG_FILES_ENABLED: u32 = 1;
const DRIVER_FLAG_DENY_WRITES: u32 = 2;

pub fn encode_box_policy(policy: &DriverBoxPolicy) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut flags = 0u32;
    if policy.files_enabled {
        flags |= DRIVER_FLAG_FILES_ENABLED;
        if policy.write_strategy == WriteStrategy::Deny {
            flags |= DRIVER_FLAG_DENY_WRITES;
        }
    }
    write_u32(&mut buf, DRIVER_PROTOCOL_VERSION);
    write_u32(&mut buf, flags);
    write_utf16_string(&mut buf, &policy.sid);
    write_utf16_string(&mut buf, policy.box_id.as_str());
    write_utf16_string(&mut buf, &policy.box_dir.to_string_lossy());
    write_utf16_string(&mut buf, &policy.profile_dir.to_string_lossy());
    write_u32(&mut buf, policy.mappings.len() as u32);
    for mapping in &policy.mappings {
        write_u32(&mut buf, matching_access_code(mapping.access));
        write_utf16_string(&mut buf, &mapping.host_path.to_string_lossy());
    }
    write_u32(&mut buf, policy.registry_mappings.len() as u32);
    for mapping in &policy.registry_mappings {
        write_u32(&mut buf, matching_access_code(mapping.access));
        write_utf16_string(&mut buf, &mapping.key);
    }
    buf
}

pub fn decode_box_policy(buf: &[u8]) -> Result<DriverBoxPolicy, DriverError> {
    let mut pos = 0;
    let version = read_u32(buf, &mut pos)?;
    if version != DRIVER_PROTOCOL_VERSION {
        return Err(DriverError::Protocol(format!(
            "unsupported version {version}"
        )));
    }
    let flags = read_u32(buf, &mut pos)?;
    if flags & !(DRIVER_FLAG_FILES_ENABLED | DRIVER_FLAG_DENY_WRITES) != 0 {
        return Err(DriverError::Protocol(format!("unknown flags 0x{flags:x}")));
    }
    if flags & DRIVER_FLAG_DENY_WRITES != 0 && flags & DRIVER_FLAG_FILES_ENABLED == 0 {
        return Err(DriverError::Protocol(
            "deny-writes flag requires files-enabled".to_string(),
        ));
    }
    let sid = read_utf16_string(buf, &mut pos)?;
    let box_id_raw = read_utf16_string(buf, &mut pos)?;
    let box_id = BoxId::parse(&box_id_raw)
        .map_err(|e| DriverError::Protocol(format!("invalid box_id: {e}")))?;
    let box_dir = PathBuf::from(read_utf16_string(buf, &mut pos)?);
    let profile_dir = PathBuf::from(read_utf16_string(buf, &mut pos)?);
    let mapping_count = read_u32(buf, &mut pos)?;
    if mapping_count > 1_000_000 {
        return Err(DriverError::Protocol(format!(
            "unreasonable mapping count {mapping_count}"
        )));
    }
    let mut mappings = Vec::with_capacity(mapping_count as usize);
    for _ in 0..mapping_count {
        let access = decode_matching_access(read_u32(buf, &mut pos)?)?;
        let host_path = PathBuf::from(read_utf16_string(buf, &mut pos)?);
        mappings.push(Mapping { host_path, access });
    }
    let registry_mapping_count = read_u32(buf, &mut pos)?;
    if registry_mapping_count > 1_000_000 {
        return Err(DriverError::Protocol(format!(
            "unreasonable registry mapping count {registry_mapping_count}"
        )));
    }
    let mut registry_mappings = Vec::with_capacity(registry_mapping_count as usize);
    for _ in 0..registry_mapping_count {
        let access = decode_matching_access(read_u32(buf, &mut pos)?)?;
        let key = read_utf16_string(buf, &mut pos)?;
        crate::registry::validate_registry_key(&key)
            .map_err(|e| DriverError::Protocol(format!("invalid registry key: {e}")))?;
        registry_mappings.push(RegistryMapping { key, access });
    }
    if pos != buf.len() {
        return Err(DriverError::Protocol("trailing bytes".to_string()));
    }
    Ok(DriverBoxPolicy {
        box_id,
        sid,
        box_dir,
        profile_dir,
        files_enabled: flags & DRIVER_FLAG_FILES_ENABLED != 0,
        write_strategy: if flags & DRIVER_FLAG_DENY_WRITES != 0 {
            WriteStrategy::Deny
        } else {
            WriteStrategy::Virtualize
        },
        mappings,
        registry_mappings,
    })
}

fn matching_access_code(access: MappingAccess) -> u32 {
    match access {
        MappingAccess::ReadOnly => 0,
        MappingAccess::ReadWrite => 1,
    }
}

fn decode_matching_access(code: u32) -> Result<MappingAccess, DriverError> {
    match code {
        0 => Ok(MappingAccess::ReadOnly),
        1 => Ok(MappingAccess::ReadWrite),
        other => Err(DriverError::Protocol(format!(
            "invalid mapping access {other}"
        ))),
    }
}

pub fn encode_remove_box(box_id: &BoxId) -> Vec<u8> {
    let mut buf = Vec::new();
    write_u32(&mut buf, DRIVER_PROTOCOL_VERSION);
    write_utf16_string(&mut buf, box_id.as_str());
    buf
}

pub fn decode_remove_box(buf: &[u8]) -> Result<BoxId, DriverError> {
    let mut pos = 0;
    let version = read_u32(buf, &mut pos)?;
    if version != DRIVER_PROTOCOL_VERSION {
        return Err(DriverError::Protocol(format!(
            "unsupported version {version}"
        )));
    }
    let raw = read_utf16_string(buf, &mut pos)?;
    let box_id =
        BoxId::parse(&raw).map_err(|e| DriverError::Protocol(format!("invalid box_id: {e}")))?;
    if pos != buf.len() {
        return Err(DriverError::Protocol("trailing bytes".to_string()));
    }
    Ok(box_id)
}

/// Apply the mandatory driver policy for a session. Disabling is a no-op when
/// the driver is not loaded; enabling fails closed so a policy requesting
/// virtualization can never silently run with weaker v1 semantics.
#[allow(clippy::too_many_arguments)]
pub fn apply_virtualization_policy(
    client: &dyn DriverClient,
    box_id: &BoxId,
    sid: &str,
    box_dir: &Path,
    profile_dir: &Path,
    policy: &VirtualizationPolicy,
    mappings: &[Mapping],
    registry_mappings: &[RegistryMapping],
) -> Result<(), String> {
    if policy.files {
        let request = DriverBoxPolicy {
            box_id: box_id.clone(),
            sid: sid.to_owned(),
            box_dir: box_dir.to_path_buf(),
            profile_dir: profile_dir.to_path_buf(),
            files_enabled: true,
            write_strategy: policy.strategy,
            mappings: mappings.to_vec(),
            registry_mappings: registry_mappings.to_vec(),
        };
        client.set_box_policy(&request).map_err(|e| e.to_string())
    } else {
        match client.remove_box(box_id) {
            Ok(()) | Err(DriverError::Unavailable(_)) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Best-effort cleanup on box deletion; a missing driver has nothing to clean.
pub fn remove_box(client: &dyn DriverClient, box_id: &BoxId) -> Result<(), String> {
    match client.remove_box(box_id) {
        Ok(()) | Err(DriverError::Unavailable(_)) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

struct DriverHandle(HANDLE);

impl Drop for DriverHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn win32_code(err: &windows::core::Error) -> u32 {
    let code = err.code().0 as u32;
    if code & 0xFFFF_0000 == 0x8007_0000 {
        code & 0xFFFF
    } else {
        code
    }
}

fn open_driver() -> Result<DriverHandle, DriverError> {
    let wide: Vec<u16> = DRIVER_DEVICE_PATH
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|e| {
        let code = win32_code(&e);
        if code == ERROR_FILE_NOT_FOUND.0 || code == ERROR_PATH_NOT_FOUND.0 {
            DriverError::Unavailable(format!("{DRIVER_DEVICE_PATH} not found"))
        } else {
            DriverError::Rejected(format!("open {DRIVER_DEVICE_PATH}: {e}"))
        }
    })?;
    Ok(DriverHandle(handle))
}

fn send_ioctl(ioctl: u32, payload: &[u8]) -> Result<(), DriverError> {
    let handle = open_driver()?;
    let mut returned = 0u32;
    let ptr = if payload.is_empty() {
        None
    } else {
        Some(payload.as_ptr() as *const c_void)
    };
    unsafe {
        DeviceIoControl(
            handle.0,
            ioctl,
            ptr,
            payload.len() as u32,
            None,
            0,
            Some(&mut returned),
            None,
        )
    }
    .map_err(|e| DriverError::Rejected(format!("DeviceIoControl(0x{ioctl:08x}): {e}")))
}

pub struct KernelDriverClient;

impl DriverClient for KernelDriverClient {
    fn set_box_policy(&self, policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        send_ioctl(IOCTL_ISOBOX_SET_BOX_POLICY, &encode_box_policy(policy))
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), DriverError> {
        send_ioctl(IOCTL_ISOBOX_REMOVE_BOX, &encode_remove_box(box_id))
    }

    fn set_icmp_policy(&self, policy: &DriverIcmpPolicy) -> Result<(), DriverError> {
        send_ioctl(IOCTL_ISOBOX_SET_ICMP_POLICY, &encode_icmp_policy(policy))
    }

    fn query_version(&self) -> Result<DriverVersion, DriverError> {
        let handle = open_driver()?;
        let input = [0u8; 4];
        let mut output = [0u8; 8];
        let mut returned = 0u32;
        unsafe {
            DeviceIoControl(
                handle.0,
                IOCTL_ISOBOX_QUERY_DRIVER_VERSION,
                Some(input.as_ptr() as *const c_void),
                input.len() as u32,
                Some(output.as_mut_ptr() as *mut c_void),
                output.len() as u32,
                Some(&mut returned),
                None,
            )
        }
        .map_err(|e| {
            DriverError::Rejected(format!(
                "DeviceIoControl(0x{IOCTL_ISOBOX_QUERY_DRIVER_VERSION:08x}): {e}"
            ))
        })?;
        if returned as usize != output.len() {
            return Err(DriverError::Protocol(format!(
                "unexpected driver version reply length {returned}"
            )));
        }
        decode_driver_version(&output)
    }

    fn query_status(&self) -> Result<DriverStatus, DriverError> {
        let handle = open_status_device()?;
        let input = [0u8; 4];
        let mut output = [0u8; 12];
        let mut returned = 0u32;
        unsafe {
            DeviceIoControl(
                handle.0,
                IOCTL_ISOBOX_QUERY_STATUS,
                Some(input.as_ptr() as *const c_void),
                input.len() as u32,
                Some(output.as_mut_ptr() as *mut c_void),
                output.len() as u32,
                Some(&mut returned),
                None,
            )
        }
        .map_err(|e| {
            DriverError::Rejected(format!(
                "DeviceIoControl(0x{IOCTL_ISOBOX_QUERY_STATUS:08x}): {e}"
            ))
        })?;
        if returned as usize != output.len() {
            return Err(DriverError::Protocol(format!(
                "unexpected driver status reply length {returned}"
            )));
        }
        decode_driver_status(&output)
    }

    fn set_box_rules(&self, box_id: &BoxId, rules: &RuleSet) -> Result<(), DriverError> {
        let payload = encode_box_rules(box_id, rules)?;
        send_ioctl(IOCTL_ISOBOX_SET_BOX_RULES, &payload)
    }
}

fn open_status_device() -> Result<DriverHandle, DriverError> {
    let wide: Vec<u16> = DRIVER_STATUS_DEVICE_PATH
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|e| {
        let code = win32_code(&e);
        if code == ERROR_FILE_NOT_FOUND.0 || code == ERROR_PATH_NOT_FOUND.0 {
            DriverError::Unavailable(format!("{DRIVER_STATUS_DEVICE_PATH} not found"))
        } else {
            DriverError::Rejected(format!("open {DRIVER_STATUS_DEVICE_PATH}: {e}"))
        }
    })?;
    Ok(DriverHandle(handle))
}
