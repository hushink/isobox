use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::audit::{
    AUDIT_QUERY_LIMIT, AUDIT_TOKEN_BYTES, AuditDetailBatch, AuditDetailRecord, AuditError,
    AuditResult,
};
use isobox::driver::{
    DRIVER_AUDIT_DETAIL_PROTOCOL_VERSION, DRIVER_CAPABILITY_AUDIT_DETAILS,
    DRIVER_CAPABILITY_FILE_RULES, DRIVER_CAPABILITY_ICMP_RULES, DRIVER_CAPABILITY_PROCESS_RULES,
    DRIVER_CAPABILITY_REGISTRY_RULES, DRIVER_CAPABILITY_REGISTRY_VALUE_RULES, DriverBoxPolicy,
    DriverClient, DriverError, IOCTL_ISOBOX_QUERY_AUDIT_DETAILS, decode_audit_detail_batch,
    encode_audit_detail_query, query_box_audit_details,
};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::registry_rules::{RegistryRule, RegistryRuleSet};
use isobox::rules::{FileRule, RuleAccess, RuleAction, RuleSet};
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
        let dir = std::env::temp_dir().join(format!("isobox-audit-detail-{}", BoxId::generate()));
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
fn push_detail_record(
    buf: &mut Vec<u8>,
    seq: u64,
    timestamp_ms: u64,
    result: u32,
    access: u32,
    rule_index: u32,
    pid: u32,
    process: &str,
    path: &str,
    redirect: &str,
    rule_id: u64,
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
    push_str(buf, redirect);
    buf.extend_from_slice(&rule_id.to_le_bytes());
}

#[test]
fn audit_detail_wire_contract_and_query_encoding() {
    assert_eq!(IOCTL_ISOBOX_QUERY_AUDIT_DETAILS, 0x0022_6034);
    assert_eq!(DRIVER_AUDIT_DETAIL_PROTOCOL_VERSION, 2);
    assert_eq!(DRIVER_CAPABILITY_FILE_RULES, 4);
    assert_eq!(DRIVER_CAPABILITY_REGISTRY_RULES, 8);
    assert_eq!(DRIVER_CAPABILITY_PROCESS_RULES, 16);
    assert_eq!(DRIVER_CAPABILITY_REGISTRY_VALUE_RULES, 32);
    assert_eq!(DRIVER_CAPABILITY_ICMP_RULES, 64);
    assert_eq!(DRIVER_CAPABILITY_AUDIT_DETAILS, 128);

    let token = [0xABu8; AUDIT_TOKEN_BYTES];
    let query = encode_audit_detail_query(&box_id(), &token, 0x0102_0304_0506_0708, 17).unwrap();
    let mut expected = Vec::new();
    expected.extend_from_slice(&DRIVER_AUDIT_DETAIL_PROTOCOL_VERSION.to_le_bytes());
    push_str(&mut expected, "ibx_0123456789ab");
    expected.extend_from_slice(&token);
    expected.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    expected.extend_from_slice(&17u32.to_le_bytes());
    assert_eq!(query, expected);
    assert!(encode_audit_detail_query(&box_id(), &token, 0, 0).is_err());
    assert!(encode_audit_detail_query(&box_id(), &token, 0, 257).is_err());
}

#[test]
fn audit_detail_batch_decodes_details_and_rejects_malformed() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&DRIVER_AUDIT_DETAIL_PROTOCOL_VERSION.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&5u64.to_le_bytes());
    bytes.extend_from_slice(&9u64.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&2u32.to_le_bytes());
    push_detail_record(
        &mut bytes,
        8,
        1_700_000_000_000,
        2,
        2,
        3,
        812,
        "msedge.exe",
        r"C:\Temp\App.exe",
        r"C:\Sandbox\boxes\ibx_0123456789ab\virtual\C\Temp\App.exe",
        0x73B2_2CD5_A575_FC3B,
    );
    push_detail_record(
        &mut bytes,
        9,
        1_700_000_000_123,
        1,
        2,
        u32::MAX,
        813,
        "cmd.exe",
        r"C:\Windows\System32\drivers\etc\hosts",
        "",
        0,
    );

    let batch = decode_audit_detail_batch(&bytes).unwrap();
    assert_eq!(batch.dropped, 5);
    assert_eq!(batch.next_seq, 9);
    assert!(batch.has_more);
    assert_eq!(batch.records.len(), 2);
    assert_eq!(
        batch.records[0],
        AuditDetailRecord {
            seq: 8,
            timestamp_ms: 1_700_000_000_000,
            pid: 812,
            process: "msedge.exe".to_string(),
            path: r"C:\Temp\App.exe".to_string(),
            access: RuleAccess::Write,
            result: AuditResult::Isolated,
            rule_index: Some(3),
            rule_id: Some(0x73B2_2CD5_A575_FC3B),
            redirect: Some(r"C:\Sandbox\boxes\ibx_0123456789ab\virtual\C\Temp\App.exe".to_string()),
        }
    );
    assert_eq!(batch.records[1].seq, 9);
    assert_eq!(batch.records[1].result, AuditResult::Blocked);
    assert_eq!(batch.records[1].rule_index, None);
    assert_eq!(batch.records[1].rule_id, None);
    assert_eq!(batch.records[1].redirect, None);

    let value = serde_json::to_value(&batch).unwrap();
    assert_eq!(value["records"][0]["rule_id"], 0x73B2_2CD5_A575_FC3Bu64);
    assert_eq!(
        value["records"][0]["redirect"],
        r"C:\Sandbox\boxes\ibx_0123456789ab\virtual\C\Temp\App.exe"
    );
    assert!(value["records"][1]["redirect"].is_null());

    assert!(decode_audit_detail_batch(&[]).is_err());
    let mut bad_version = bytes.clone();
    bad_version[..4].copy_from_slice(&1u32.to_le_bytes());
    assert!(decode_audit_detail_batch(&bad_version).is_err());
    let mut bad_count = bytes.clone();
    bad_count[28..32].copy_from_slice(&300u32.to_le_bytes());
    assert!(decode_audit_detail_batch(&bad_count).is_err());
    let mut bad_result = bytes.clone();
    bad_result[48..52].copy_from_slice(&9u32.to_le_bytes());
    assert!(decode_audit_detail_batch(&bad_result).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_audit_detail_batch(&trailing).is_err());
    assert!(decode_audit_detail_batch(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn rule_ids_are_stable_content_hashes() {
    let rule = FileRule {
        enabled: true,
        action: RuleAction::Block,
        access: RuleAccess::Write,
        path: r"C:\Temp\App.exe".to_string(),
        process: Some("MSEDGE.EXE".to_string()),
    };
    assert_eq!(rule.rule_id().unwrap(), 0x73B2_2CD5_A575_FC3B);
    let mut variant = rule.clone();
    variant.path = r"c:\temp\app.exe".to_string();
    variant.process = Some("msedge.exe".to_string());
    assert_eq!(variant.rule_id().unwrap(), rule.rule_id().unwrap());
    let mut disabled = rule.clone();
    disabled.enabled = false;
    assert_eq!(disabled.rule_id().unwrap(), rule.rule_id().unwrap());
    let mut changed = rule.clone();
    changed.action = RuleAction::Allow;
    assert_ne!(changed.rule_id().unwrap(), rule.rule_id().unwrap());
    let mut changed_access = rule.clone();
    changed_access.access = RuleAccess::Read;
    assert_ne!(changed_access.rule_id().unwrap(), rule.rule_id().unwrap());

    let set = RuleSet {
        rules: vec![rule.clone(), disabled],
    };
    assert_eq!(
        set.rule_ids().unwrap(),
        vec![rule.rule_id().unwrap(), rule.rule_id().unwrap()]
    );

    let registry_rule = RegistryRule {
        enabled: true,
        action: RuleAction::Block,
        access: RuleAccess::Write,
        path: r"HKLM\Software\Example".to_string(),
        process: None,
    };
    assert_eq!(registry_rule.rule_id().unwrap(), 0x3669_CB93_990A_7F57);
    let mut lower = registry_rule.clone();
    lower.path = r"hklm\software\example".to_string();
    assert_eq!(lower.rule_id().unwrap(), registry_rule.rule_id().unwrap());
    let registry_set = RegistryRuleSet {
        rules: vec![registry_rule.clone()],
    };
    assert_eq!(
        registry_set.rule_ids().unwrap(),
        vec![registry_rule.rule_id().unwrap()]
    );
}

type DetailCall = Mutex<Option<(BoxId, [u8; 32], u64, u32)>>;

struct RecordingDetailDriver {
    token: [u8; 32],
    batch: AuditDetailBatch,
    call: DetailCall,
}

impl DriverClient for RecordingDetailDriver {
    fn set_box_policy(&self, _policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        unreachable!()
    }

    fn remove_box(&self, _box_id: &BoxId) -> Result<(), DriverError> {
        unreachable!()
    }

    fn query_audit_details(
        &self,
        box_id: &BoxId,
        token: &[u8; 32],
        after_seq: u64,
        max_records: u32,
    ) -> Result<AuditDetailBatch, DriverError> {
        if token != &self.token {
            return Err(DriverError::Rejected("access denied".to_string()));
        }
        *self.call.lock().unwrap() = Some((box_id.clone(), *token, after_seq, max_records));
        Ok(self.batch.clone())
    }
}

#[test]
fn query_box_audit_details_forwards_token_cursor_and_limit() {
    let token = [0x5Au8; 32];
    let batch = AuditDetailBatch {
        records: vec![AuditDetailRecord {
            seq: 1,
            timestamp_ms: 10,
            pid: 42,
            process: "notepad.exe".to_string(),
            path: r"C:\Temp\a.txt".to_string(),
            access: RuleAccess::Read,
            result: AuditResult::Allowed,
            rule_index: Some(0),
            rule_id: Some(99),
            redirect: None,
        }],
        next_seq: 1,
        dropped: 2,
        has_more: true,
    };
    let driver = RecordingDetailDriver {
        token,
        batch: batch.clone(),
        call: Mutex::new(None),
    };
    let got = query_box_audit_details(&driver, &box_id(), &token, 7).unwrap();
    assert_eq!(got, batch);
    assert_eq!(
        *driver.call.lock().unwrap(),
        Some((box_id(), token, 7, AUDIT_QUERY_LIMIT))
    );
    assert!(matches!(
        query_box_audit_details(&driver, &box_id(), &[0u8; 32], 0),
        Err(DriverError::Rejected(_))
    ));
}

#[test]
fn query_audit_details_requires_box_and_valid_token_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let err = api.query_audit_details(&rec.id, 0).unwrap_err();
    assert!(
        matches!(err, IsoboxError::Audit(AuditError::NotConfigured(_))),
        "{err:?}"
    );

    let spec = StartSpec::new(r"C:\Windows\System32\notepad.exe");
    let err = api.start_session(&rec.id, &spec).unwrap_err();
    assert!(matches!(err, IsoboxError::MissingCredential(_)), "{err:?}");
    assert!(
        api.store()
            .layout()
            .box_dir(&rec.id)
            .join("audit.token")
            .exists()
    );
}
