//! Ordered, UI-agnostic file rules shared with the kernel driver.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::icmp_rules::{IcmpRuleSet, write_rules_json as write_icmp_rules_json};
use crate::id::BoxId;
use crate::inbound_rules::{InboundRuleSet, write_rules_json as write_inbound_rules_json};
use crate::layout::Layout;
use crate::persistence::MetadataStoreError;
use crate::process_rules::{
    ProcessRuleError, ProcessRuleSet, write_rules_json as write_process_rules_json,
};
pub use crate::registry_rules::RegistryRuleSet;
use crate::registry_value_rules::{
    RegistryValueRuleSet, write_rules_json as write_registry_value_rules_json,
};
use crate::registry_rules::write_rules_json as write_registry_rules_json;

const MAX_RULES: usize = 1024;
const MAX_PATH_CHARS: usize = 1024;
const MAX_PROCESS_CHARS: usize = 260;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuleSet {
    pub rules: Vec<FileRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRule {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum RuleAction {
    Block,
    Isolate,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum RuleAccess {
    Read,
    Write,
    Delete,
    Any,
}

#[derive(Debug)]
pub enum RuleError {
    InvalidRule(String),
    UnsupportedPolicy,
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuleError::InvalidRule(msg) => write!(f, "invalid file rule: {msg}"),
            RuleError::UnsupportedPolicy => f.write_str(
                "file rules require virtualization.files = true with strategy = \"virtualize\"",
            ),
            RuleError::Io(e) => write!(f, "file rule i/o: {e}"),
            RuleError::Json(e) => write!(f, "file rule json: {e}"),
        }
    }
}

impl std::error::Error for RuleError {}

impl From<io::Error> for RuleError {
    fn from(e: io::Error) -> Self {
        RuleError::Io(e)
    }
}

impl From<serde_json::Error> for RuleError {
    fn from(e: serde_json::Error) -> Self {
        RuleError::Json(e)
    }
}

impl FileRule {
    /// Stable content hash shared with the kernel driver's audit `rule_id`.
    pub fn rule_id(&self) -> Result<u64, RuleError> {
        let path = normalize_path(&self.path)?;
        let process = match &self.process {
            Some(process) => Some(normalize_process(process)?),
            None => None,
        };
        Ok(stable_rule_id(
            self.action,
            self.access,
            process.as_deref(),
            &path,
        ))
    }
}

pub(crate) fn rule_action_code(action: RuleAction) -> u32 {
    match action {
        RuleAction::Block => 0,
        RuleAction::Isolate => 1,
        RuleAction::Allow => 2,
    }
}

pub(crate) fn rule_access_code(access: RuleAccess) -> u32 {
    match access {
        RuleAccess::Read => 1,
        RuleAccess::Write => 2,
        RuleAccess::Delete => 4,
        RuleAccess::Any => 7,
    }
}

fn fold_unit(unit: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&unit) {
        unit - (b'a' as u16) + (b'A' as u16)
    } else {
        unit
    }
}

fn fnv_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn fnv_u32(hash: u64, value: u32) -> u64 {
    fnv_bytes(hash, &value.to_le_bytes())
}

fn fnv_units(hash: u64, text: &str) -> u64 {
    let units: Vec<u16> = text.encode_utf16().map(fold_unit).collect();
    let mut hash = fnv_u32(hash, units.len() as u32);
    for unit in units {
        hash = fnv_bytes(hash, &unit.to_le_bytes());
    }
    hash
}

pub(crate) fn stable_rule_id(
    action: RuleAction,
    access: RuleAccess,
    process: Option<&str>,
    path: &str,
) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    hash = fnv_u32(hash, rule_action_code(action));
    hash = fnv_u32(hash, rule_access_code(access));
    // The driver wire encodes an omitted process as "*"; treat both spellings
    // as the same content so host and kernel IDs agree.
    let process = match process {
        Some("*") | None => "",
        Some(value) => value,
    };
    hash = fnv_units(hash, process);
    hash = fnv_units(hash, path);
    if hash == 0 {
        1
    } else {
        hash
    }
}

impl RuleSet {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rule_ids(&self) -> Result<Vec<u64>, RuleError> {
        self.rules.iter().map(FileRule::rule_id).collect()
    }

    pub fn validate(&self) -> Result<(), RuleError> {
        self.expanded().map(|_| ())
    }

    /// Validate and return a copy with `%VAR%` path variables expanded and
    /// slashes normalized. Disabled rules are validated too so a later enable
    /// cannot surface a malformed pattern.
    pub fn expanded(&self) -> Result<RuleSet, RuleError> {
        if self.rules.len() > MAX_RULES {
            return Err(RuleError::InvalidRule(format!(
                "at most {MAX_RULES} rules are allowed"
            )));
        }
        let mut rules = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            let path = normalize_path(&rule.path)?;
            let process = match &rule.process {
                Some(process) => Some(normalize_process(process)?),
                None => None,
            };
            rules.push(FileRule {
                enabled: rule.enabled,
                action: rule.action,
                access: rule.access,
                path,
                process,
            });
        }
        Ok(RuleSet { rules })
    }
}

fn expand_env(input: &str) -> Result<String, RuleError> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            let Some(offset) = chars[i + 1..].iter().position(|&c| c == '%') else {
                return Err(RuleError::InvalidRule(
                    "unterminated %VARIABLE% in path".to_string(),
                ));
            };
            let end = i + 1 + offset;
            let name: String = chars[i + 1..end].iter().collect();
            if name.is_empty() {
                return Err(RuleError::InvalidRule(
                    "empty %VARIABLE% in path".to_string(),
                ));
            }
            let value = std::env::var(&name).map_err(|_| {
                RuleError::InvalidRule(format!("environment variable {name:?} is not set"))
            })?;
            out.push_str(&value);
            i = end + 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn normalize_path(raw: &str) -> Result<String, RuleError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(RuleError::InvalidRule(
            "path pattern must not contain control characters".to_string(),
        ));
    }
    let expanded = expand_env(raw.trim())?;
    let path = expanded.replace('/', "\\");
    if path.is_empty() || path.chars().count() > MAX_PATH_CHARS {
        return Err(RuleError::InvalidRule(
            "path pattern must be 1..=1024 characters".to_string(),
        ));
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(RuleError::InvalidRule(
            "path pattern must not contain control characters".to_string(),
        ));
    }
    let bytes = path.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(RuleError::InvalidRule(format!(
            "path pattern must be an absolute <drive>:\\ path: {path}"
        )));
    }
    for segment in path[3..].split('\\') {
        if segment == ".." || segment == "." || segment.contains(':') {
            return Err(RuleError::InvalidRule(format!(
                "invalid path segment in pattern: {path}"
            )));
        }
    }
    Ok(path)
}

pub(crate) fn normalize_process(raw: &str) -> Result<String, RuleError> {
    let process = raw.trim();
    if process.is_empty()
        || process.chars().count() > MAX_PROCESS_CHARS
        || process
            .chars()
            .any(|c| c.is_control() || c == '\\' || c == '/')
    {
        return Err(RuleError::InvalidRule(
            "process pattern must be a non-empty executable name without separators".to_string(),
        ));
    }
    Ok(process.to_string())
}

/// Application-provided persistence for per-box file and registry rules.
pub trait RuleStore: Send + Sync {
    fn get(&self, box_id: &BoxId) -> Result<Option<RuleSet>, MetadataStoreError>;
    fn put(&self, box_id: &BoxId, rules: &RuleSet) -> Result<(), MetadataStoreError>;
    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError>;

    /// Registry rules default to "not present" so existing file-only stores
    /// remain compatible; `put_registry` rejects until a store implements both.
    fn get_registry(
        &self,
        _box_id: &BoxId,
    ) -> Result<Option<RegistryRuleSet>, MetadataStoreError> {
        Ok(None)
    }

    fn put_registry(
        &self,
        _box_id: &BoxId,
        _rules: &RegistryRuleSet,
    ) -> Result<(), MetadataStoreError> {
        Err(MetadataStoreError::Backend(
            "registry rules are not supported by this rule store".to_string(),
        ))
    }

    /// Process rules also default to "not present" for existing stores.
    fn get_process(
        &self,
        _box_id: &BoxId,
    ) -> Result<Option<ProcessRuleSet>, MetadataStoreError> {
        Ok(None)
    }

    fn put_process(
        &self,
        _box_id: &BoxId,
        _rules: &ProcessRuleSet,
    ) -> Result<(), MetadataStoreError> {
        Err(MetadataStoreError::Backend(
            "process rules are not supported by this rule store".to_string(),
        ))
    }

    fn get_inbound(
        &self,
        _box_id: &BoxId,
    ) -> Result<Option<InboundRuleSet>, MetadataStoreError> {
        Ok(None)
    }

    fn put_inbound(
        &self,
        _box_id: &BoxId,
        _rules: &InboundRuleSet,
    ) -> Result<(), MetadataStoreError> {
        Err(MetadataStoreError::Backend(
            "inbound rules are not supported by this rule store".to_string(),
        ))
    }

    fn get_registry_values(
        &self,
        _box_id: &BoxId,
    ) -> Result<Option<RegistryValueRuleSet>, MetadataStoreError> {
        Ok(None)
    }

    fn put_registry_values(
        &self,
        _box_id: &BoxId,
        _rules: &RegistryValueRuleSet,
    ) -> Result<(), MetadataStoreError> {
        Err(MetadataStoreError::Backend(
            "registry value rules are not supported by this rule store".to_string(),
        ))
    }

    fn get_icmp_rules(&self, _box_id: &BoxId) -> Result<Option<IcmpRuleSet>, MetadataStoreError> {
        Ok(None)
    }

    fn put_icmp_rules(
        &self,
        _box_id: &BoxId,
        _rules: &IcmpRuleSet,
    ) -> Result<(), MetadataStoreError> {
        Err(MetadataStoreError::Backend(
            "ICMP rules are not supported by this rule store".to_string(),
        ))
    }
}

/// Default standalone store writing `<box_dir>/rules.json` and
/// `<box_dir>/registry_rules.json`, which are also the cache files read by the
/// elevated helper when applying driver policy.
pub struct FileRuleStore {
    root: PathBuf,
}

impl FileRuleStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FileRuleStore { root: root.into() }
    }

    fn path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("rules.json")
    }

    fn registry_path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("registry_rules.json")
    }

    fn process_path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("process_rules.json")
    }

    fn inbound_path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("inbound_rules.json")
    }

    fn registry_values_path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("registry_value_rules.json")
    }

    fn icmp_rules_path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("icmp_rules.json")
    }
}

fn remove_file_if_exists(path: &Path) -> Result<(), MetadataStoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

impl RuleStore for FileRuleStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<RuleSet>, MetadataStoreError> {
        match fs::read_to_string(self.path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put(&self, box_id: &BoxId, rules: &RuleSet) -> Result<(), MetadataStoreError> {
        let path = self.path(box_id);
        if rules.is_empty() {
            return remove_file_if_exists(&path);
        }
        write_rules_file(&path, rules).map_err(rule_error_to_metadata)?;
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        remove_file_if_exists(&self.path(box_id))?;
        remove_file_if_exists(&self.registry_path(box_id))?;
        remove_file_if_exists(&self.process_path(box_id))?;
        remove_file_if_exists(&self.inbound_path(box_id))?;
        remove_file_if_exists(&self.registry_values_path(box_id))?;
        remove_file_if_exists(&self.icmp_rules_path(box_id))
    }

    fn get_registry(
        &self,
        box_id: &BoxId,
    ) -> Result<Option<RegistryRuleSet>, MetadataStoreError> {
        match fs::read_to_string(self.registry_path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put_registry(
        &self,
        box_id: &BoxId,
        rules: &RegistryRuleSet,
    ) -> Result<(), MetadataStoreError> {
        let path = self.registry_path(box_id);
        if rules.is_empty() {
            return remove_file_if_exists(&path);
        }
        write_registry_rules_json(&path, rules)?;
        Ok(())
    }

    fn get_process(
        &self,
        box_id: &BoxId,
    ) -> Result<Option<ProcessRuleSet>, MetadataStoreError> {
        match fs::read_to_string(self.process_path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put_process(
        &self,
        box_id: &BoxId,
        rules: &ProcessRuleSet,
    ) -> Result<(), MetadataStoreError> {
        let path = self.process_path(box_id);
        if rules.is_empty() {
            return remove_file_if_exists(&path);
        }
        write_process_rules_json(&path, rules).map_err(ProcessRuleError::from)?;
        Ok(())
    }

    fn get_inbound(
        &self,
        box_id: &BoxId,
    ) -> Result<Option<InboundRuleSet>, MetadataStoreError> {
        match fs::read_to_string(self.inbound_path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put_inbound(
        &self,
        box_id: &BoxId,
        rules: &InboundRuleSet,
    ) -> Result<(), MetadataStoreError> {
        let path = self.inbound_path(box_id);
        if rules.is_empty() {
            return remove_file_if_exists(&path);
        }
        write_inbound_rules_json(&path, rules)?;
        Ok(())
    }

    fn get_registry_values(
        &self,
        box_id: &BoxId,
    ) -> Result<Option<RegistryValueRuleSet>, MetadataStoreError> {
        match fs::read_to_string(self.registry_values_path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put_registry_values(
        &self,
        box_id: &BoxId,
        rules: &RegistryValueRuleSet,
    ) -> Result<(), MetadataStoreError> {
        let path = self.registry_values_path(box_id);
        if rules.is_empty() {
            return remove_file_if_exists(&path);
        }
        write_registry_value_rules_json(&path, rules)?;
        Ok(())
    }

    fn get_icmp_rules(&self, box_id: &BoxId) -> Result<Option<IcmpRuleSet>, MetadataStoreError> {
        match fs::read_to_string(self.icmp_rules_path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put_icmp_rules(
        &self,
        box_id: &BoxId,
        rules: &IcmpRuleSet,
    ) -> Result<(), MetadataStoreError> {
        let path = self.icmp_rules_path(box_id);
        if rules.is_empty() {
            return remove_file_if_exists(&path);
        }
        write_icmp_rules_json(&path, rules)?;
        Ok(())
    }
}

fn rule_error_to_metadata(e: RuleError) -> MetadataStoreError {
    match e {
        RuleError::Io(e) => e.into(),
        RuleError::Json(e) => e.into(),
        other => MetadataStoreError::Backend(other.to_string()),
    }
}

fn write_rules_file(path: &Path, rules: &RuleSet) -> Result<(), RuleError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(rules)?;
    let tmp = path.with_file_name(format!(".rules.tmp-{}", BoxId::generate().as_str()));
    fs::write(&tmp, &bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

pub(crate) fn materialize_for_helper(box_dir: &Path, rules: &RuleSet) -> Result<(), RuleError> {
    let path = box_dir.join("rules.json");
    if rules.is_empty() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        };
    }
    write_rules_file(&path, rules)
}

pub(crate) fn read_materialized_rules(box_dir: &Path) -> Result<RuleSet, String> {
    let path = box_dir.join("rules.json");
    match fs::read_to_string(&path) {
        Ok(text) => {
            let parsed: RuleSet = serde_json::from_str(&text)
                .map_err(|e| format!("parse {}: {e}", path.display()))?;
            parsed
                .expanded()
                .map_err(|e| format!("validate {}: {e}", path.display()))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(RuleSet::default()),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}
