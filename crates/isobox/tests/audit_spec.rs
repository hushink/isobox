use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::audit::{
    AUDIT_QUERY_LIMIT, AUDIT_TOKEN_BYTES, AuditBatch, AuditError, AuditRecord, AuditResult,
};
use isobox::driver::{
    DRIVER_AUDIT_PROTOCOL_VERSION, DRIVER_CAPABILITY_AUDIT_QUERY, DRIVER_CAPABILITY_STATUS_QUERY,
    DriverBoxPolicy, DriverClient, DriverError, IOCTL_ISOBOX_QUERY_AUDIT,
    IOCTL_ISOBOX_SET_BOX_AUDIT, decode_audit_batch, encode_audit_query, encode_box_audit,
    query_box_audit,
};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::rules::RuleAccess;
use isobox::{BoxId, Policy};

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-audit-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn box_id() -> BoxId {
    BoxId::parse("ibx_0123456789ab").unwrap()
}

fn push_str(buf: &mut Vec<u8>, value: &str) {
    let units: Vec<u16> = value.encode_utf16().collect();
    buf.extend_from_slice(&((units.len() * 2) as u32).to_le_bytes());
    for unit in units {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
}

#[allow(clippy::too_many_arguments)]
fn push_record(
    buf: &mut Vec<u8>,
    seq: u64,
    timestamp_ms: u64,
    result: u32,
    access: u32,
    rule_index: u32,
    pid: u32,
    process: &str,
    path: &str,
) {
    const FILETIME_EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&(timestamp_ms * 10_000 + FILETIME_EPOCH_DIFF).to_le_bytes());
    buf.extend_from_slice(&result.to_le_bytes());
    buf.extend_from_slice(&access.to_le_bytes());
    buf.extend_from_slice(&rule_index.to_le_bytes());
    buf.extend_from_slice(&pid.to_le_bytes());
    push_str(buf, process);
    push_str(buf, path);
}

#[test]
fn audit_wire_contract_and_encode_helpers() {
    assert_eq!(IOCTL_ISOBOX_SET_BOX_AUDIT, 0x0022_A020);
    assert_eq!(IOCTL_ISOBOX_QUERY_AUDIT, 0x0022_601C);
    assert_eq!(DRIVER_AUDIT_PROTOCOL_VERSION, 1);
    assert_eq!(DRIVER_CAPABILITY_STATUS_QUERY, 1);
    assert_eq!(DRIVER_CAPABILITY_AUDIT_QUERY, 2);
    assert_eq!(AUDIT_TOKEN_BYTES, 32);
    assert_eq!(AUDIT_QUERY_LIMIT, 128);

    let token = [0xABu8; AUDIT_TOKEN_BYTES];
    let config = encode_box_audit(&box_id(), Some(&token)).unwrap();
    let mut expected = Vec::new();
    expected.extend_from_slice(&DRIVER_AUDIT_PROTOCOL_VERSION.to_le_bytes());
    push_str(&mut expected, "ibx_0123456789ab");
    expected.extend_from_slice(&32u32.to_le_bytes());
    expected.extend_from_slice(&token);
    assert_eq!(config, expected);

    let clear = encode_box_audit(&box_id(), None).unwrap();
    let mut expected_clear = Vec::new();
    expected_clear.extend_from_slice(&DRIVER_AUDIT_PROTOCOL_VERSION.to_le_bytes());
    push_str(&mut expected_clear, "ibx_0123456789ab");
    expected_clear.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(clear, expected_clear);

    let query = encode_audit_query(&box_id(), &token, 0x0102_0304_0506_0708, 17).unwrap();
    let mut expected_query = Vec::new();
    expected_query.extend_from_slice(&DRIVER_AUDIT_PROTOCOL_VERSION.to_le_bytes());
    push_str(&mut expected_query, "ibx_0123456789ab");
    expected_query.extend_from_slice(&token);
    expected_query.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    expected_query.extend_from_slice(&17u32.to_le_bytes());
    assert_eq!(query, expected_query);

    assert!(encode_audit_query(&box_id(), &token, 0, 0).is_err());
    assert!(encode_audit_query(&box_id(), &token, 0, 257).is_err());
}

#[test]
fn audit_wire_contract_decodes_batch_and_rejects_malformed() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&DRIVER_AUDIT_PROTOCOL_VERSION.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&3u64.to_le_bytes());
    bytes.extend_from_slice(&9u64.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&2u32.to_le_bytes());
    push_record(
        &mut bytes,
        8,
        1_700_000_000_000,
        1,
        2,
        4,
        812,
        "msedge.exe",
        r"C:\Windows\System32\drivers\etc\hosts",
    );
    push_record(
        &mut bytes,
        9,
        1_700_000_000_123,
        2,
        4,
        u32::MAX,
        813,
        "cmd.exe",
        r"C:\Temp\file.txt",
    );

    let batch = decode_audit_batch(&bytes).unwrap();
    assert_eq!(batch.dropped, 3);
    assert_eq!(batch.next_seq, 9);
    assert!(batch.has_more);
    assert_eq!(batch.records.len(), 2);
    assert_eq!(batch.records[0].seq, 8);
    assert_eq!(batch.records[0].timestamp_ms, 1_700_000_000_000);
    assert_eq!(batch.records[0].result, AuditResult::Blocked);
    assert_eq!(batch.records[0].access, RuleAccess::Write);
    assert_eq!(batch.records[0].rule_index, Some(4));
    assert_eq!(batch.records[0].pid, 812);
    assert_eq!(batch.records[0].process, "msedge.exe");
    assert_eq!(
        batch.records[0].path,
        r"C:\Windows\System32\drivers\etc\hosts"
    );
    assert_eq!(batch.records[1].seq, 9);
    assert_eq!(batch.records[1].timestamp_ms, 1_700_000_000_123);
    assert_eq!(batch.records[1].result, AuditResult::Isolated);
    assert_eq!(batch.records[1].access, RuleAccess::Delete);
    assert_eq!(batch.records[1].rule_index, None);

    assert!(decode_audit_batch(&[]).is_err());
    let mut bad_version = bytes.clone();
    bad_version[..4].copy_from_slice(&2u32.to_le_bytes());
    assert!(decode_audit_batch(&bad_version).is_err());
    let mut bad_has_more = bytes.clone();
    bad_has_more[24..28].copy_from_slice(&2u32.to_le_bytes());
    assert!(decode_audit_batch(&bad_has_more).is_err());
    let mut bad_count = bytes.clone();
    bad_count[28..32].copy_from_slice(&300u32.to_le_bytes());
    assert!(decode_audit_batch(&bad_count).is_err());
    let mut empty_with_more = Vec::new();
    empty_with_more.extend_from_slice(&DRIVER_AUDIT_PROTOCOL_VERSION.to_le_bytes());
    empty_with_more.extend_from_slice(&0u32.to_le_bytes());
    empty_with_more.extend_from_slice(&0u64.to_le_bytes());
    empty_with_more.extend_from_slice(&0u64.to_le_bytes());
    empty_with_more.extend_from_slice(&1u32.to_le_bytes());
    empty_with_more.extend_from_slice(&0u32.to_le_bytes());
    assert!(decode_audit_batch(&empty_with_more).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_audit_batch(&trailing).is_err());
    let mut bad_result = bytes.clone();
    let first_result_offset = 32 + 8 + 8;
    bad_result[first_result_offset..first_result_offset + 4].copy_from_slice(&9u32.to_le_bytes());
    assert!(decode_audit_batch(&bad_result).is_err());
    let mut bad_access = bytes.clone();
    bad_access[first_result_offset + 4..first_result_offset + 8]
        .copy_from_slice(&3u32.to_le_bytes());
    assert!(decode_audit_batch(&bad_access).is_err());
    assert!(decode_audit_batch(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn audit_models_serialize_as_ui_contract_json() {
    let record = AuditRecord {
        seq: 8,
        timestamp_ms: 1_700_000_000_000,
        pid: 812,
        process: "msedge.exe".to_string(),
        path: r"C:\Windows\System32\drivers\etc\hosts".to_string(),
        access: RuleAccess::Write,
        result: AuditResult::Blocked,
        rule_index: Some(4),
    };
    let value = serde_json::to_value(&record).unwrap();
    assert_eq!(value["seq"], 8);
    assert_eq!(value["timestamp_ms"], 1_700_000_000_000u64);
    assert_eq!(value["pid"], 812);
    assert_eq!(value["process"], "msedge.exe");
    assert_eq!(value["path"], r"C:\Windows\System32\drivers\etc\hosts");
    assert_eq!(value["access"], "write");
    assert_eq!(value["result"], "blocked");
    assert_eq!(value["rule_index"], 4);

    let batch = AuditBatch {
        records: vec![record],
        next_seq: 8,
        dropped: 0,
        has_more: false,
    };
    let value = serde_json::to_value(&batch).unwrap();
    assert_eq!(value["records"][0]["result"], "blocked");
    assert_eq!(value["next_seq"], 8);
    assert_eq!(value["dropped"], 0);
    assert_eq!(value["has_more"], false);
}

type AuditCall = Mutex<Option<(BoxId, [u8; 32], u64, u32)>>;

struct RecordingAuditDriver {
    token: [u8; 32],
    batch: AuditBatch,
    call: AuditCall,
}

impl DriverClient for RecordingAuditDriver {
    fn set_box_policy(&self, _policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        unreachable!()
    }

    fn remove_box(&self, _box_id: &BoxId) -> Result<(), DriverError> {
        unreachable!()
    }

    fn query_audit(
        &self,
        box_id: &BoxId,
        token: &[u8; 32],
        after_seq: u64,
        max_records: u32,
    ) -> Result<AuditBatch, DriverError> {
        if token != &self.token {
            return Err(DriverError::Rejected("access denied".to_string()));
        }
        *self.call.lock().unwrap() = Some((box_id.clone(), *token, after_seq, max_records));
        Ok(self.batch.clone())
    }
}

#[test]
fn query_box_audit_forwards_token_cursor_and_limit() {
    let token = [0x5Au8; 32];
    let batch = AuditBatch {
        records: vec![AuditRecord {
            seq: 1,
            timestamp_ms: 10,
            pid: 42,
            process: "notepad.exe".to_string(),
            path: r"C:\Temp\a.txt".to_string(),
            access: RuleAccess::Read,
            result: AuditResult::Allowed,
            rule_index: Some(0),
        }],
        next_seq: 1,
        dropped: 2,
        has_more: true,
    };
    let driver = RecordingAuditDriver {
        token,
        batch: batch.clone(),
        call: Mutex::new(None),
    };
    let got = query_box_audit(&driver, &box_id(), &token, 7).unwrap();
    assert_eq!(got, batch);
    assert_eq!(
        *driver.call.lock().unwrap(),
        Some((box_id(), token, 7, AUDIT_QUERY_LIMIT))
    );

    let wrong = [0u8; 32];
    assert!(matches!(
        query_box_audit(&driver, &box_id(), &wrong, 0),
        Err(DriverError::Rejected(_))
    ));
}

#[test]
fn query_audit_requires_box_and_valid_token_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let err = api.query_audit(&rec.id, 0).unwrap_err();
    assert!(
        matches!(err, IsoboxError::Audit(AuditError::NotConfigured(_))),
        "{err:?}"
    );

    let box_dir = api.store().layout().box_dir(&rec.id);
    std::fs::create_dir_all(&box_dir).unwrap();
    std::fs::write(box_dir.join("audit.token"), "not-a-token").unwrap();
    let err = api.query_audit(&rec.id, 0).unwrap_err();
    assert!(
        matches!(err, IsoboxError::Audit(AuditError::InvalidToken(_))),
        "{err:?}"
    );
}

#[test]
fn start_session_materializes_fresh_audit_token_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let spec = StartSpec::new(r"C:\Windows\System32\notepad.exe");
    let err = api.start_session(&rec.id, &spec).unwrap_err();
    assert!(matches!(err, IsoboxError::MissingCredential(_)), "{err:?}");
    let path = api.store().layout().box_dir(&rec.id).join("audit.token");
    let first = std::fs::read_to_string(&path).unwrap();
    assert_eq!(first.trim().len(), 64);
    assert!(
        first
            .trim()
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );

    let err = api.start_session(&rec.id, &spec).unwrap_err();
    assert!(matches!(err, IsoboxError::MissingCredential(_)), "{err:?}");
    let second = std::fs::read_to_string(path).unwrap();
    assert_ne!(first, second);
}
