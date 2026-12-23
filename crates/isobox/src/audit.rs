//! Structured file-rule audit records queried from the kernel driver.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::driver::DriverError;
use crate::id::BoxId;
use crate::platform::{PlatformError, crypto};
use crate::rules::RuleAccess;

pub const AUDIT_TOKEN_BYTES: usize = 32;
pub const AUDIT_QUERY_LIMIT: u32 = 128;
pub(crate) const AUDIT_TOKEN_FILE_NAME: &str = "audit.token";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum AuditResult {
    Allowed,
    Blocked,
    Isolated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub pid: u32,
    pub process: String,
    pub path: String,
    pub access: RuleAccess,
    pub result: AuditResult,
    pub rule_index: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditBatch {
    pub records: Vec<AuditRecord>,
    pub next_seq: u64,
    pub dropped: u64,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDetailRecord {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub pid: u32,
    pub process: String,
    pub path: String,
    pub access: RuleAccess,
    pub result: AuditResult,
    pub rule_index: Option<u32>,
    /// Stable rule content hash matching `FileRule::rule_id` /
    /// `RegistryRule::rule_id`, when a rule matched.
    pub rule_id: Option<u64>,
    /// Where an isolated operation was redirected inside the box.
    pub redirect: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDetailBatch {
    pub records: Vec<AuditDetailRecord>,
    pub next_seq: u64,
    pub dropped: u64,
    pub has_more: bool,
}

#[derive(Debug)]
pub enum AuditError {
    NotConfigured(BoxId),
    InvalidToken(String),
    Io(io::Error),
    Platform(PlatformError),
    Driver(DriverError),
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditError::NotConfigured(id) => {
                write!(f, "box has no audit token configured: {id}")
            }
            AuditError::InvalidToken(msg) => write!(f, "invalid audit token: {msg}"),
            AuditError::Io(e) => write!(f, "audit token i/o: {e}"),
            AuditError::Platform(e) => write!(f, "audit token generation failed: {e}"),
            AuditError::Driver(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for AuditError {}

impl From<io::Error> for AuditError {
    fn from(e: io::Error) -> Self {
        AuditError::Io(e)
    }
}

impl From<PlatformError> for AuditError {
    fn from(e: PlatformError) -> Self {
        AuditError::Platform(e)
    }
}

impl From<DriverError> for AuditError {
    fn from(e: DriverError) -> Self {
        AuditError::Driver(e)
    }
}

fn token_path(box_dir: &Path) -> PathBuf {
    box_dir.join(AUDIT_TOKEN_FILE_NAME)
}

fn parse_token_text(text: &str) -> Result<[u8; AUDIT_TOKEN_BYTES], AuditError> {
    let encoded = text.trim();
    if encoded.len() != AUDIT_TOKEN_BYTES * 2 {
        return Err(AuditError::InvalidToken(format!(
            "expected {} hex characters",
            AUDIT_TOKEN_BYTES * 2
        )));
    }
    let bytes = crypto::hex_decode(encoded)
        .map_err(|e| AuditError::InvalidToken(format!("hex decode: {e}")))?;
    let mut token = [0u8; AUDIT_TOKEN_BYTES];
    token.copy_from_slice(&bytes);
    Ok(token)
}

fn read_token_file(box_dir: &Path) -> Result<Option<[u8; AUDIT_TOKEN_BYTES]>, AuditError> {
    let path = token_path(box_dir);
    match fs::read_to_string(&path) {
        Ok(text) => parse_token_text(&text).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn read_token(box_dir: &Path) -> Result<Option<[u8; AUDIT_TOKEN_BYTES]>, AuditError> {
    read_token_file(box_dir)
}

pub(crate) fn read_materialized_token(
    box_dir: &Path,
) -> Result<Option<[u8; AUDIT_TOKEN_BYTES]>, String> {
    read_token_file(box_dir).map_err(|e| format!("read {}: {e}", token_path(box_dir).display()))
}

/// Generate a fresh per-session audit token file for the elevated helper to
/// hand to the driver, then to authenticate read-only audit queries.
pub(crate) fn materialize_for_helper(box_dir: &Path) -> Result<(), AuditError> {
    let mut token = [0u8; AUDIT_TOKEN_BYTES];
    crypto::random_bytes(&mut token)?;
    fs::create_dir_all(box_dir)?;
    let path = token_path(box_dir);
    let tmp = box_dir.join(format!(".audit.token.tmp-{}", BoxId::generate().as_str()));
    let mut text = crypto::hex_encode(&token);
    text.push('\n');
    fs::write(&tmp, text)?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_file_roundtrip_and_validation() {
        let dir = std::env::temp_dir().join(format!("isobox-audit-unit-{}", BoxId::generate()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_token_file(&dir).unwrap(), None);

        materialize_for_helper(&dir).unwrap();
        let token = read_token_file(&dir).unwrap().unwrap();
        assert_ne!(token, [0u8; AUDIT_TOKEN_BYTES]);
        materialize_for_helper(&dir).unwrap();
        let next = read_token_file(&dir).unwrap().unwrap();
        assert_ne!(token, next);

        fs::write(token_path(&dir), "zz").unwrap();
        assert!(matches!(
            read_token_file(&dir),
            Err(AuditError::InvalidToken(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
