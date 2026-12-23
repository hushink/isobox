//! Durable, queryable audit log store fed from kernel audit detail records.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::audit::AuditResult;
use crate::id::BoxId;
use crate::layout::Layout;
use crate::persistence::MetadataStoreError;
use crate::rules::RuleAccess;

pub const AUDIT_LOG_DEFAULT_LIMIT: u32 = 100;
pub const AUDIT_LOG_MAX_LIMIT: u32 = 1000;
pub const AUDIT_SYNC_MAX_BATCHES: u32 = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub box_id: BoxId,
    pub seq: u64,
    pub timestamp_ms: u64,
    pub pid: u32,
    pub process: String,
    pub path: String,
    pub access: RuleAccess,
    pub result: AuditResult,
    pub rule_index: Option<u32>,
    pub rule_id: Option<u64>,
    pub redirect: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogPage {
    pub records: Vec<AuditLogRecord>,
    pub next_seq: Option<u64>,
    pub has_more: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditLogQuery {
    pub after_seq: Option<u64>,
    pub from_ms: Option<u64>,
    pub to_ms: Option<u64>,
    pub result: Option<AuditResult>,
    pub access: Option<RuleAccess>,
    pub process: Option<String>,
    pub path_contains: Option<String>,
    pub rule_id: Option<u64>,
    /// 0 means [`AUDIT_LOG_DEFAULT_LIMIT`]; otherwise `1..=AUDIT_LOG_MAX_LIMIT`.
    pub limit: u32,
}

impl AuditLogQuery {
    pub fn validate(&self) -> Result<(), AuditLogError> {
        if let (Some(from), Some(to)) = (self.from_ms, self.to_ms) {
            if from > to {
                return Err(AuditLogError::InvalidQuery(
                    "from_ms must not exceed to_ms".to_string(),
                ));
            }
        }
        if self.limit > AUDIT_LOG_MAX_LIMIT {
            return Err(AuditLogError::InvalidQuery(format!(
                "limit must be 0 or 1..={AUDIT_LOG_MAX_LIMIT}"
            )));
        }
        Ok(())
    }

    pub fn effective_limit(&self) -> u32 {
        if self.limit == 0 {
            AUDIT_LOG_DEFAULT_LIMIT
        } else {
            self.limit
        }
    }

    pub fn matches(&self, record: &AuditLogRecord) -> bool {
        if let Some(after) = self.after_seq {
            if record.seq <= after {
                return false;
            }
        }
        if let Some(from) = self.from_ms {
            if record.timestamp_ms < from {
                return false;
            }
        }
        if let Some(to) = self.to_ms {
            if record.timestamp_ms > to {
                return false;
            }
        }
        if let Some(result) = self.result {
            if record.result != result {
                return false;
            }
        }
        if let Some(access) = self.access {
            if record.access != access {
                return false;
            }
        }
        if let Some(process) = &self.process {
            if !record.process.eq_ignore_ascii_case(process) {
                return false;
            }
        }
        if let Some(path) = &self.path_contains {
            if !record
                .path
                .to_ascii_lowercase()
                .contains(&path.to_ascii_lowercase())
            {
                return false;
            }
        }
        if let Some(rule_id) = self.rule_id {
            if record.rule_id != Some(rule_id) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSummary {
    pub total: u64,
    pub allowed: u64,
    pub blocked: u64,
    pub isolated: u64,
    pub rule_hits: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTimelineBucket {
    pub start_ms: u64,
    pub allowed: u64,
    pub blocked: u64,
    pub isolated: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSyncOutcome {
    pub fetched: u32,
    pub stored: u32,
    pub last_seq: u64,
    pub batches: u32,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogExportInfo {
    pub path: PathBuf,
    pub records: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditLogExportFormat {
    #[default]
    Jsonl,
    Csv,
}

#[derive(Debug)]
pub enum AuditLogError {
    InvalidQuery(String),
    AlreadyExists(PathBuf),
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for AuditLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditLogError::InvalidQuery(msg) => write!(f, "invalid audit log query: {msg}"),
            AuditLogError::AlreadyExists(path) => {
                write!(f, "audit log export already exists: {}", path.display())
            }
            AuditLogError::Io(e) => write!(f, "audit log i/o: {e}"),
            AuditLogError::Json(e) => write!(f, "audit log json: {e}"),
        }
    }
}

impl std::error::Error for AuditLogError {}

impl From<io::Error> for AuditLogError {
    fn from(e: io::Error) -> Self {
        AuditLogError::Io(e)
    }
}

impl From<serde_json::Error> for AuditLogError {
    fn from(e: serde_json::Error) -> Self {
        AuditLogError::Json(e)
    }
}

impl From<AuditLogError> for MetadataStoreError {
    fn from(e: AuditLogError) -> Self {
        match e {
            AuditLogError::Io(e) => e.into(),
            AuditLogError::Json(e) => e.into(),
            other => MetadataStoreError::Backend(other.to_string()),
        }
    }
}

/// Application-provided durable audit log storage. Sync cursors are per box.
pub trait AuditLogStore: Send + Sync {
    fn append(
        &self,
        box_id: &BoxId,
        records: &[AuditLogRecord],
    ) -> Result<(), MetadataStoreError>;

    fn query(
        &self,
        box_id: &BoxId,
        query: &AuditLogQuery,
    ) -> Result<AuditLogPage, MetadataStoreError>;

    fn last_seq(&self, box_id: &BoxId) -> Result<u64, MetadataStoreError>;
    fn set_last_seq(&self, box_id: &BoxId, seq: u64) -> Result<(), MetadataStoreError>;
    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError>;

    /// Delete persisted records older than `before_ms`; returns the count removed.
    fn remove_before(&self, _box_id: &BoxId, _before_ms: u64) -> Result<u64, MetadataStoreError> {
        Err(MetadataStoreError::Backend(
            "audit log pruning is not supported by this audit log store".to_string(),
        ))
    }
}

/// Default standalone store writing `<box_dir>/audit_log.jsonl` and
/// `<box_dir>/audit_log.cursor`.
pub struct FileAuditLogStore {
    root: PathBuf,
}

impl FileAuditLogStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FileAuditLogStore { root: root.into() }
    }

    fn box_dir(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone()).box_dir(id)
    }

    fn log_path(&self, id: &BoxId) -> PathBuf {
        self.box_dir(id).join("audit_log.jsonl")
    }

    fn cursor_path(&self, id: &BoxId) -> PathBuf {
        self.box_dir(id).join("audit_log.cursor")
    }
}

impl AuditLogStore for FileAuditLogStore {
    fn append(
        &self,
        box_id: &BoxId,
        records: &[AuditLogRecord],
    ) -> Result<(), MetadataStoreError> {
        if records.is_empty() {
            return Ok(());
        }
        let path = self.log_path(box_id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        for record in records {
            let line = serde_json::to_vec(record)?;
            file.write_all(&line)?;
            file.write_all(b"\n")?;
        }
        Ok(())
    }

    fn query(
        &self,
        box_id: &BoxId,
        query: &AuditLogQuery,
    ) -> Result<AuditLogPage, MetadataStoreError> {
        let path = self.log_path(box_id);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(AuditLogPage {
                    records: Vec::new(),
                    next_seq: None,
                    has_more: false,
                });
            }
            Err(e) => return Err(e.into()),
        };
        let mut matches: Vec<AuditLogRecord> = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let record: AuditLogRecord = serde_json::from_str(line)
                .map_err(|e| MetadataStoreError::Backend(format!("audit log parse: {e}")))?;
            if &record.box_id == box_id && query.matches(&record) {
                matches.push(record);
            }
        }
        matches.sort_by_key(|record| record.seq);
        let limit = query.effective_limit() as usize;
        let has_more = matches.len() > limit;
        matches.truncate(limit);
        let next_seq = matches.last().map(|record| record.seq);
        Ok(AuditLogPage {
            records: matches,
            next_seq,
            has_more,
        })
    }

    fn last_seq(&self, box_id: &BoxId) -> Result<u64, MetadataStoreError> {
        match fs::read_to_string(self.cursor_path(box_id)) {
            Ok(text) => text
                .trim()
                .parse::<u64>()
                .map_err(|e| MetadataStoreError::Backend(format!("audit log cursor: {e}"))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e.into()),
        }
    }

    fn set_last_seq(&self, box_id: &BoxId, seq: u64) -> Result<(), MetadataStoreError> {
        let path = self.cursor_path(box_id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_file_name(format!(
            ".audit_log.cursor.tmp-{}",
            BoxId::generate().as_str()
        ));
        fs::write(&tmp, format!("{seq}\n"))?;
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        for path in [self.log_path(box_id), self.cursor_path(box_id)] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn remove_before(&self, box_id: &BoxId, before_ms: u64) -> Result<u64, MetadataStoreError> {
        let path = self.log_path(box_id);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut kept = Vec::new();
        let mut removed = 0u64;
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let record: AuditLogRecord = serde_json::from_str(line)
                .map_err(|e| MetadataStoreError::Backend(format!("audit log parse: {e}")))?;
            if record.timestamp_ms < before_ms {
                removed = removed.saturating_add(1);
            } else {
                kept.push(line.to_string());
            }
        }
        if removed == 0 {
            return Ok(0);
        }
        let mut bytes = Vec::new();
        for line in kept {
            bytes.extend_from_slice(line.as_bytes());
            bytes.push(b'\n');
        }
        let tmp = path.with_file_name(format!(
            ".audit_log.tmp-{}",
            BoxId::generate().as_str()
        ));
        fs::write(&tmp, &bytes)?;
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(removed)
    }
}

pub(crate) fn validate_range(
    from_ms: Option<u64>,
    to_ms: Option<u64>,
) -> Result<(), AuditLogError> {
    if let (Some(from), Some(to)) = (from_ms, to_ms) {
        if from > to {
            return Err(AuditLogError::InvalidQuery(
                "from_ms must not exceed to_ms".to_string(),
            ));
        }
    }
    Ok(())
}
