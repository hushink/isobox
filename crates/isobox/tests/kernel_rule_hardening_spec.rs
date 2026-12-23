use isobox::driver::{DRIVER_AUDIT_PROTOCOL_VERSION, decode_audit_batch};
use isobox::rules::RuleAccess;

fn push_str(buf: &mut Vec<u8>, value: &str) {
    let units: Vec<u16> = value.encode_utf16().collect();
    buf.extend_from_slice(&((units.len() * 2) as u32).to_le_bytes());
    for unit in units {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
}

#[test]
fn audit_wire_accepts_any_access_for_process_rule_records() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&DRIVER_AUDIT_PROTOCOL_VERSION.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    const FILETIME_EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    bytes.extend_from_slice(&(1_700_000_000_000u64 * 10_000 + FILETIME_EPOCH_DIFF).to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&7u32.to_le_bytes());
    bytes.extend_from_slice(&2u32.to_le_bytes());
    bytes.extend_from_slice(&812u32.to_le_bytes());
    push_str(&mut bytes, "cmd.exe");
    push_str(
        &mut bytes,
        r"\Device\HarddiskVolume3\Windows\System32\cmd.exe",
    );

    let batch = decode_audit_batch(&bytes).unwrap();
    assert_eq!(batch.records.len(), 1);
    assert_eq!(batch.records[0].access, RuleAccess::Any);
    assert_eq!(batch.records[0].rule_index, Some(2));
    assert_eq!(batch.records[0].process, "cmd.exe");
    assert_eq!(
        batch.records[0].path,
        r"\Device\HarddiskVolume3\Windows\System32\cmd.exe"
    );
    let value = serde_json::to_value(&batch.records[0]).unwrap();
    assert_eq!(value["access"], "any");
}
