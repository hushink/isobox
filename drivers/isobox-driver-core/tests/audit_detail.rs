use isobox_driver_core::audit::{
    AUDIT_ACCESS_WRITE, AUDIT_DETAIL_WIRE_VERSION, AUDIT_RESULT_ISOLATED,
    AUDIT_RESPONSE_HEADER_BYTES, AUDIT_TOKEN_BYTES, AuditDetailRecordRef,
    encode_audit_detail_response, parse_audit_detail_query,
};
use isobox_driver_core::rules::rule_id;

fn put_str(buf: &mut Vec<u8>, value: &str) {
    let units: Vec<u16> = value.encode_utf16().collect();
    buf.extend_from_slice(&((units.len() * 2) as u32).to_le_bytes());
    for unit in units {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
}

fn query(token: &[u8], after_seq: u64, max_records: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&AUDIT_DETAIL_WIRE_VERSION.to_le_bytes());
    put_str(&mut buf, "ibx_0123456789ab");
    buf.extend_from_slice(token);
    buf.extend_from_slice(&after_seq.to_le_bytes());
    buf.extend_from_slice(&max_records.to_le_bytes());
    buf
}

fn read_u32_at(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn read_u64_at(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[test]
fn parses_audit_detail_query_and_rejects_malformed() {
    assert_eq!(AUDIT_DETAIL_WIRE_VERSION, 2);
    let token = [7u8; AUDIT_TOKEN_BYTES];
    let valid = query(&token, 0x0102_0304_0506_0708, 17);
    let view = parse_audit_detail_query(&valid).unwrap();
    assert_eq!(view.token, &token[..]);
    assert_eq!(view.after_seq, 0x0102_0304_0506_0708);
    assert_eq!(view.max_records, 17);

    assert!(parse_audit_detail_query(&query(&token, 0, 0)).is_none());
    assert!(parse_audit_detail_query(&query(&token, 0, 257)).is_none());
    let mut old_version = valid.clone();
    old_version[..4].copy_from_slice(&1u32.to_le_bytes());
    assert!(parse_audit_detail_query(&old_version).is_none());
    let mut trailing = valid.clone();
    trailing.push(0);
    assert!(parse_audit_detail_query(&trailing).is_none());
    assert!(parse_audit_detail_query(&valid[..valid.len() - 1]).is_none());
}

#[test]
fn encodes_audit_detail_response_with_redirect_and_rule_id() {
    let process = units("msedge.exe");
    let path = units(r"C:\Temp\App.exe");
    let redirect = units(r"C:\Sandbox\boxes\ibx_0123456789ab\virtual\C\Temp\App.exe");
    let records = [
        AuditDetailRecordRef {
            seq: 8,
            timestamp_ticks: 133_000_000_000_000_000,
            result: AUDIT_RESULT_ISOLATED,
            access: AUDIT_ACCESS_WRITE,
            rule_index: 3,
            rule_id: 0x73B2_2CD5_A575_FC3B,
            pid: 812,
            process: &process,
            path: &path,
            redirect: &redirect,
        },
        AuditDetailRecordRef {
            seq: 9,
            timestamp_ticks: 133_000_000_000_100_000,
            result: AUDIT_RESULT_ISOLATED,
            access: AUDIT_ACCESS_WRITE,
            rule_index: u32::MAX,
            rule_id: 0,
            pid: 813,
            process: &process,
            path: &path,
            redirect: &[],
        },
    ];
    let encoded = encode_audit_detail_response(&records, 7, 5, 10, 4096);
    assert_eq!(read_u32_at(&encoded, 0), AUDIT_DETAIL_WIRE_VERSION);
    assert_eq!(read_u32_at(&encoded, 4), 0);
    assert_eq!(read_u64_at(&encoded, 8), 5);
    assert_eq!(read_u64_at(&encoded, 16), 9);
    assert_eq!(read_u32_at(&encoded, 24), 0);
    assert_eq!(read_u32_at(&encoded, 28), 2);

    let rec = AUDIT_RESPONSE_HEADER_BYTES;
    assert_eq!(read_u64_at(&encoded, rec), 8);
    assert_eq!(read_u64_at(&encoded, rec + 8), 133_000_000_000_000_000);
    assert_eq!(read_u32_at(&encoded, rec + 16), AUDIT_RESULT_ISOLATED);
    assert_eq!(read_u32_at(&encoded, rec + 20), AUDIT_ACCESS_WRITE);
    assert_eq!(read_u32_at(&encoded, rec + 24), 3);
    assert_eq!(read_u32_at(&encoded, rec + 28), 812);
    let proc_len = read_u32_at(&encoded, rec + 32) as usize;
    assert_eq!(proc_len, process.len() * 2);
    let path_len_off = rec + 36 + proc_len;
    let path_len = read_u32_at(&encoded, path_len_off) as usize;
    let redirect_len_off = path_len_off + 4 + path_len;
    let redirect_len = read_u32_at(&encoded, redirect_len_off) as usize;
    assert_eq!(redirect_len, redirect.len() * 2);
    let rule_id_off = redirect_len_off + 4 + redirect_len;
    assert_eq!(read_u64_at(&encoded, rule_id_off), 0x73B2_2CD5_A575_FC3B);

    let rec2 = rule_id_off + 8;
    assert_eq!(read_u64_at(&encoded, rec2), 9);
    let proc2_len = read_u32_at(&encoded, rec2 + 32) as usize;
    let path2_len_off = rec2 + 36 + proc2_len;
    let path2_len = read_u32_at(&encoded, path2_len_off) as usize;
    let redirect2_len_off = path2_len_off + 4 + path2_len;
    assert_eq!(read_u32_at(&encoded, redirect2_len_off), 0);
    let rule2_off = redirect2_len_off + 4;
    assert_eq!(read_u64_at(&encoded, rule2_off), 0);
    assert_eq!(rule2_off + 8, encoded.len());

    let by_count = encode_audit_detail_response(&records, 7, 0, 1, 4096);
    assert_eq!(read_u32_at(&by_count, 24), 1);
    assert_eq!(read_u32_at(&by_count, 28), 1);
    let one_len = by_count.len() - AUDIT_RESPONSE_HEADER_BYTES;
    let partial = encode_audit_detail_response(&records, 7, 0, 10, AUDIT_RESPONSE_HEADER_BYTES + one_len + 1);
    assert_eq!(read_u32_at(&partial, 28), 1);
    assert!(encode_audit_detail_response(&records, 7, 0, 10, 31).is_empty());
    assert!(encode_audit_detail_response(&records, 7, 0, 0, 4096).is_empty());
    assert!(encode_audit_detail_response(&records, 7, 0, 257, 4096).is_empty());
}

#[test]
fn rule_id_is_stable_content_hash_shared_with_host() {
    let process = units("msedge.exe");
    let path = units(r"C:\Temp\App.exe");
    assert_eq!(rule_id(0, 2, &process, &path), 0x73B2_2CD5_A575_FC3B);
    let lower_process = units("MSEDGE.EXE");
    let lower_path = units(r"c:\temp\app.exe");
    assert_eq!(
        rule_id(0, 2, &lower_process, &lower_path),
        0x73B2_2CD5_A575_FC3B
    );
    assert_ne!(rule_id(1, 2, &process, &path), 0x73B2_2CD5_A575_FC3B);
    assert_ne!(rule_id(0, 1, &process, &path), 0x73B2_2CD5_A575_FC3B);
    assert_eq!(
        rule_id(0, 2, &[], &units(r"HKLM\Software\Example")),
        0x3669_CB93_990A_7F57
    );
}
