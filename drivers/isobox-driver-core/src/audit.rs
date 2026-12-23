//! Kernel audit wire protocol and bounded response encoding.

use alloc::vec::Vec;

use crate::{reg_virt, virt};
use crate::wire::{read_string, read_u32, valid_box_id};

pub const AUDIT_WIRE_VERSION: u32 = 1;
pub const AUDIT_DETAIL_WIRE_VERSION: u32 = 2;
pub const AUDIT_TOKEN_BYTES: usize = 32;
pub const AUDIT_MAX_RECORDS_PER_QUERY: u32 = 256;
pub const AUDIT_RING_CAPACITY: usize = 256;
pub const AUDIT_RESPONSE_HEADER_BYTES: usize = 32;
pub const AUDIT_RESULT_ALLOWED: u32 = 0;
pub const AUDIT_RESULT_BLOCKED: u32 = 1;
pub const AUDIT_RESULT_ISOLATED: u32 = 2;
pub const AUDIT_ACCESS_READ: u32 = 1;
pub const AUDIT_ACCESS_WRITE: u32 = 2;
pub const AUDIT_ACCESS_DELETE: u32 = 4;

pub struct AuditConfigView<'a> {
    pub box_id: &'a [u8],
    pub token: Option<&'a [u8]>,
}

pub struct AuditQueryView<'a> {
    pub box_id: &'a [u8],
    pub token: &'a [u8],
    pub after_seq: u64,
    pub max_records: u32,
}

pub struct AuditRecordRef<'a> {
    pub seq: u64,
    pub timestamp_ticks: u64,
    pub result: u32,
    pub access: u32,
    pub rule_index: u32,
    pub pid: u32,
    pub process: &'a [u16],
    pub path: &'a [u16],
}

pub struct AuditDetailRecordRef<'a> {
    pub seq: u64,
    pub timestamp_ticks: u64,
    pub result: u32,
    pub access: u32,
    pub rule_index: u32,
    /// Stable rule content hash; zero means no rule ID.
    pub rule_id: u64,
    pub pid: u32,
    pub process: &'a [u16],
    pub path: &'a [u16],
    pub redirect: &'a [u16],
}

fn read_u64(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let bytes: [u8; 8] = buf.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(u64::from_le_bytes(bytes))
}

pub fn parse_audit_config(buf: &[u8]) -> Option<AuditConfigView<'_>> {
    let mut pos = 0;
    if read_u32(buf, &mut pos)? != AUDIT_WIRE_VERSION {
        return None;
    }
    let box_id = read_string(buf, &mut pos)?;
    if !valid_box_id(box_id) {
        return None;
    }
    let token_len = read_u32(buf, &mut pos)? as usize;
    let token = match token_len {
        0 => None,
        AUDIT_TOKEN_BYTES => {
            let end = pos.checked_add(token_len)?;
            let token = buf.get(pos..end)?;
            pos = end;
            Some(token)
        }
        _ => return None,
    };
    if pos != buf.len() {
        return None;
    }
    Some(AuditConfigView { box_id, token })
}

fn parse_audit_query_version(buf: &[u8], version: u32) -> Option<AuditQueryView<'_>> {
    let mut pos = 0;
    if read_u32(buf, &mut pos)? != version {
        return None;
    }
    let box_id = read_string(buf, &mut pos)?;
    if !valid_box_id(box_id) {
        return None;
    }
    let token_end = pos.checked_add(AUDIT_TOKEN_BYTES)?;
    let token = buf.get(pos..token_end)?;
    pos = token_end;
    let after_seq = read_u64(buf, &mut pos)?;
    let max_records = read_u32(buf, &mut pos)?;
    if max_records == 0 || max_records > AUDIT_MAX_RECORDS_PER_QUERY {
        return None;
    }
    if pos != buf.len() {
        return None;
    }
    Some(AuditQueryView {
        box_id,
        token,
        after_seq,
        max_records,
    })
}

pub fn parse_audit_query(buf: &[u8]) -> Option<AuditQueryView<'_>> {
    parse_audit_query_version(buf, AUDIT_WIRE_VERSION)
}

pub fn parse_audit_detail_query(buf: &[u8]) -> Option<AuditQueryView<'_>> {
    parse_audit_query_version(buf, AUDIT_DETAIL_WIRE_VERSION)
}

pub fn tokens_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Maps a default (non-rule) file route to an audit result when it represents
/// an isolation or denial decision.
pub fn file_route_audit_result(route: virt::Route) -> Option<u32> {
    match route {
        virt::Route::VirtualWrite | virt::Route::VirtualDelete => Some(AUDIT_RESULT_ISOLATED),
        virt::Route::DenyReadOnly
        | virt::Route::DenyBoxInternal
        | virt::Route::DenySystemCritical
        | virt::Route::DenyUnmapped
        | virt::Route::Invalid => Some(AUDIT_RESULT_BLOCKED),
        virt::Route::Host
        | virt::Route::Box
        | virt::Route::VirtualRead
        | virt::Route::VirtualEnum => None,
    }
}

/// Maps a default (non-rule) registry route to an audit result when it
/// represents an isolation or denial decision.
pub fn registry_route_audit_result(route: reg_virt::RegRoute) -> Option<u32> {
    match route {
        reg_virt::RegRoute::VirtualWrite | reg_virt::RegRoute::VirtualDelete => {
            Some(AUDIT_RESULT_ISOLATED)
        }
        reg_virt::RegRoute::DenyReadOnly
        | reg_virt::RegRoute::DenySystem
        | reg_virt::RegRoute::DenyUnmapped
        | reg_virt::RegRoute::Invalid => Some(AUDIT_RESULT_BLOCKED),
        reg_virt::RegRoute::OwnHive
        | reg_virt::RegRoute::Host
        | reg_virt::RegRoute::VirtualRead
        | reg_virt::RegRoute::VirtualEnum => None,
    }
}

fn push_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn push_units(buf: &mut Vec<u8>, units: &[u16]) {
    push_u32(buf, (units.len() * 2) as u32);
    for &unit in units {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
}

fn record_wire_len(record: &AuditRecordRef<'_>) -> usize {
    // seq, timestamp, result, access, rule_index, pid + two length-prefixed strings.
    32 + 4 + record.process.len() * 2 + 4 + record.path.len() * 2
}

pub fn encode_audit_response(
    records: &[AuditRecordRef<'_>],
    after_seq: u64,
    dropped: u64,
    max_records: u32,
    output_limit: usize,
) -> Vec<u8> {
    if output_limit < AUDIT_RESPONSE_HEADER_BYTES
        || max_records == 0
        || max_records > AUDIT_MAX_RECORDS_PER_QUERY
    {
        return Vec::new();
    }
    let mut body = Vec::new();
    let mut chosen = 0u32;
    let mut next_seq = after_seq;
    for record in records.iter().take(max_records as usize) {
        let Some(total) = AUDIT_RESPONSE_HEADER_BYTES
            .checked_add(body.len())
            .and_then(|n| n.checked_add(record_wire_len(record)))
        else {
            break;
        };
        if total > output_limit {
            break;
        }
        push_u64(&mut body, record.seq);
        push_u64(&mut body, record.timestamp_ticks);
        push_u32(&mut body, record.result);
        push_u32(&mut body, record.access);
        push_u32(&mut body, record.rule_index);
        push_u32(&mut body, record.pid);
        push_units(&mut body, record.process);
        push_units(&mut body, record.path);
        next_seq = record.seq;
        chosen += 1;
    }
    let has_more = (chosen as usize) < records.len();
    let mut out = Vec::with_capacity(AUDIT_RESPONSE_HEADER_BYTES + body.len());
    push_u32(&mut out, AUDIT_WIRE_VERSION);
    push_u32(&mut out, 0);
    push_u64(&mut out, dropped);
    push_u64(&mut out, next_seq);
    push_u32(&mut out, u32::from(has_more));
    push_u32(&mut out, chosen);
    out.extend_from_slice(&body);
    out
}

fn detail_record_wire_len(record: &AuditDetailRecordRef<'_>) -> usize {
    // seq, timestamp, result, access, rule_index, pid + three strings + rule_id.
    32 + 4 + record.process.len() * 2
        + 4
        + record.path.len() * 2
        + 4
        + record.redirect.len() * 2
        + 8
}

pub fn encode_audit_detail_response(
    records: &[AuditDetailRecordRef<'_>],
    after_seq: u64,
    dropped: u64,
    max_records: u32,
    output_limit: usize,
) -> Vec<u8> {
    if output_limit < AUDIT_RESPONSE_HEADER_BYTES
        || max_records == 0
        || max_records > AUDIT_MAX_RECORDS_PER_QUERY
    {
        return Vec::new();
    }
    let mut body = Vec::new();
    let mut chosen = 0u32;
    let mut next_seq = after_seq;
    for record in records.iter().take(max_records as usize) {
        let Some(total) = AUDIT_RESPONSE_HEADER_BYTES
            .checked_add(body.len())
            .and_then(|n| n.checked_add(detail_record_wire_len(record)))
        else {
            break;
        };
        if total > output_limit {
            break;
        }
        push_u64(&mut body, record.seq);
        push_u64(&mut body, record.timestamp_ticks);
        push_u32(&mut body, record.result);
        push_u32(&mut body, record.access);
        push_u32(&mut body, record.rule_index);
        push_u32(&mut body, record.pid);
        push_units(&mut body, record.process);
        push_units(&mut body, record.path);
        push_units(&mut body, record.redirect);
        push_u64(&mut body, record.rule_id);
        next_seq = record.seq;
        chosen += 1;
    }
    let has_more = (chosen as usize) < records.len();
    let mut out = Vec::with_capacity(AUDIT_RESPONSE_HEADER_BYTES + body.len());
    push_u32(&mut out, AUDIT_DETAIL_WIRE_VERSION);
    push_u32(&mut out, 0);
    push_u64(&mut out, dropped);
    push_u64(&mut out, next_seq);
    push_u32(&mut out, u32::from(has_more));
    push_u32(&mut out, chosen);
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(buf: &mut Vec<u8>, value: u32) {
        push_u32(buf, value);
    }

    fn put_u64(buf: &mut Vec<u8>, value: u64) {
        push_u64(buf, value);
    }

    fn put_str(buf: &mut Vec<u8>, value: &str) {
        let units: Vec<u16> = value.encode_utf16().collect();
        push_units(buf, &units);
    }

    fn box_id_bytes() -> Vec<u8> {
        let mut buf = Vec::new();
        put_str(&mut buf, "ibx_0123456789ab");
        buf
    }

    fn config(token: Option<&[u8]>) -> Vec<u8> {
        let mut buf = Vec::new();
        put_u32(&mut buf, AUDIT_WIRE_VERSION);
        put_str(&mut buf, "ibx_0123456789ab");
        match token {
            Some(token) => {
                put_u32(&mut buf, token.len() as u32);
                buf.extend_from_slice(token);
            }
            None => put_u32(&mut buf, 0),
        }
        buf
    }

    fn query(token: &[u8], after_seq: u64, max_records: u32) -> Vec<u8> {
        let mut buf = Vec::new();
        put_u32(&mut buf, AUDIT_WIRE_VERSION);
        put_str(&mut buf, "ibx_0123456789ab");
        buf.extend_from_slice(token);
        put_u64(&mut buf, after_seq);
        put_u32(&mut buf, max_records);
        buf
    }

    fn record<'a>(seq: u64, process: &'a [u16], path: &'a [u16]) -> AuditRecordRef<'a> {
        AuditRecordRef {
            seq,
            timestamp_ticks: 133_000_000_000_000_000,
            result: AUDIT_RESULT_BLOCKED,
            access: AUDIT_ACCESS_WRITE,
            rule_index: 4,
            pid: 812,
            process,
            path,
        }
    }

    fn units(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn read_u64_at(buf: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
    }

    fn read_u32_at(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
    }

    #[test]
    fn parses_audit_config_and_rejects_malformed() {
        let token = [0xABu8; AUDIT_TOKEN_BYTES];
        let valid = config(Some(&token));
        let view = parse_audit_config(&valid).unwrap();
        assert_eq!(view.box_id, &box_id_bytes()[4..]);
        assert_eq!(view.token, Some(&token[..]));

        let clear = config(None);
        let view = parse_audit_config(&clear).unwrap();
        assert!(view.token.is_none());

        assert!(parse_audit_config(&[]).is_none());
        let mut bad_version = valid.clone();
        bad_version[..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse_audit_config(&bad_version).is_none());
        let mut bad_token_len = config(None);
        let tail = bad_token_len.len() - 4;
        bad_token_len[tail..].copy_from_slice(&31u32.to_le_bytes());
        assert!(parse_audit_config(&bad_token_len).is_none());
        assert!(parse_audit_config(&valid[..valid.len() - 1]).is_none());
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(parse_audit_config(&trailing).is_none());
        let mut bad_box = Vec::new();
        put_u32(&mut bad_box, AUDIT_WIRE_VERSION);
        put_str(&mut bad_box, "ibx_0123456789zz");
        put_u32(&mut bad_box, 0);
        assert!(parse_audit_config(&bad_box).is_none());
    }

    #[test]
    fn parses_audit_query_and_rejects_malformed() {
        let token = [7u8; AUDIT_TOKEN_BYTES];
        let valid = query(&token, 0x0102_0304_0506_0708, 17);
        let view = parse_audit_query(&valid).unwrap();
        assert_eq!(view.box_id, &box_id_bytes()[4..]);
        assert_eq!(view.token, &token[..]);
        assert_eq!(view.after_seq, 0x0102_0304_0506_0708);
        assert_eq!(view.max_records, 17);

        assert!(parse_audit_query(&query(&token, 0, 0)).is_none());
        assert!(parse_audit_query(&query(&token, 0, 257)).is_none());
        assert!(parse_audit_query(&valid[..valid.len() - 1]).is_none());
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(parse_audit_query(&trailing).is_none());
        let mut short_token = valid.clone();
        let token_off = 4 + 32 + 4;
        short_token.remove(token_off);
        assert!(parse_audit_query(&short_token).is_none());
    }

    #[test]
    fn token_comparison_is_exact() {
        let a = [1u8; AUDIT_TOKEN_BYTES];
        let mut b = a;
        assert!(tokens_equal(&a, &b));
        b[17] ^= 1;
        assert!(!tokens_equal(&a, &b));
        assert!(!tokens_equal(&a, &a[..31]));
    }

    #[test]
    fn encodes_audit_response_with_header_and_records() {
        let process = units("msedge.exe");
        let path = units(r"C:\Temp\file.txt");
        let records = [
            record(8, &process, &path),
            AuditRecordRef {
                seq: 9,
                timestamp_ticks: 133_000_000_000_100_000,
                result: AUDIT_RESULT_ISOLATED,
                access: AUDIT_ACCESS_DELETE,
                rule_index: u32::MAX,
                pid: 813,
                process: &process,
                path: &path,
            },
        ];
        let encoded = encode_audit_response(&records, 7, 5, 10, 4096);
        assert_eq!(read_u32_at(&encoded, 0), AUDIT_WIRE_VERSION);
        assert_eq!(read_u32_at(&encoded, 4), 0);
        assert_eq!(read_u64_at(&encoded, 8), 5);
        assert_eq!(read_u64_at(&encoded, 16), 9);
        assert_eq!(read_u32_at(&encoded, 24), 0);
        assert_eq!(read_u32_at(&encoded, 28), 2);

        let rec1 = AUDIT_RESPONSE_HEADER_BYTES;
        assert_eq!(read_u64_at(&encoded, rec1), 8);
        assert_eq!(read_u64_at(&encoded, rec1 + 8), 133_000_000_000_000_000);
        assert_eq!(read_u32_at(&encoded, rec1 + 16), AUDIT_RESULT_BLOCKED);
        assert_eq!(read_u32_at(&encoded, rec1 + 20), AUDIT_ACCESS_WRITE);
        assert_eq!(read_u32_at(&encoded, rec1 + 24), 4);
        assert_eq!(read_u32_at(&encoded, rec1 + 28), 812);
        let proc_len = read_u32_at(&encoded, rec1 + 32) as usize;
        assert_eq!(proc_len, process.len() * 2);
        let proc_off = rec1 + 36;
        let proc_units: Vec<u16> = encoded[proc_off..proc_off + proc_len]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(proc_units, process);
        let path_len_off = proc_off + proc_len;
        let path_len = read_u32_at(&encoded, path_len_off) as usize;
        assert_eq!(path_len, path.len() * 2);
        let path_off = path_len_off + 4;
        let path_units: Vec<u16> = encoded[path_off..path_off + path_len]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(path_units, path);

        let rec2 = path_off + path_len;
        assert_eq!(read_u64_at(&encoded, rec2), 9);
        assert_eq!(read_u32_at(&encoded, rec2 + 16), AUDIT_RESULT_ISOLATED);
        assert_eq!(read_u32_at(&encoded, rec2 + 20), AUDIT_ACCESS_DELETE);
        assert_eq!(read_u32_at(&encoded, rec2 + 24), u32::MAX);
        assert_eq!(read_u32_at(&encoded, rec2 + 28), 813);
    }

    #[test]
    fn truncates_audit_response_by_count_and_output_limit() {
        let process = units("a.exe");
        let path = units(r"C:\x");
        let records = [record(8, &process, &path), record(9, &process, &path)];

        let by_count = encode_audit_response(&records, 7, 0, 1, 4096);
        assert_eq!(read_u32_at(&by_count, 24), 1);
        assert_eq!(read_u32_at(&by_count, 28), 1);
        assert_eq!(read_u64_at(&by_count, 16), 8);

        let full = encode_audit_response(&records, 7, 0, 10, 4096);
        let one_record_len = full.len() - AUDIT_RESPONSE_HEADER_BYTES;
        let second_record_len = one_record_len / 2;
        let partial_limit = AUDIT_RESPONSE_HEADER_BYTES + second_record_len + 1;
        let partial = encode_audit_response(&records, 7, 0, 10, partial_limit);
        assert_eq!(read_u32_at(&partial, 28), 1);
        assert_eq!(read_u64_at(&partial, 16), 8);
        assert_eq!(read_u32_at(&partial, 24), 1);
        assert_eq!(
            partial.len(),
            AUDIT_RESPONSE_HEADER_BYTES + second_record_len
        );

        assert!(encode_audit_response(&records, 7, 0, 10, 31).is_empty());
        assert!(encode_audit_response(&records, 7, 0, 10, 0).is_empty());
        assert!(encode_audit_response(&records, 7, 0, 0, 4096).is_empty());
        assert!(encode_audit_response(&records, 7, 0, 257, 4096).is_empty());

        let empty = encode_audit_response(&[], 42, 9, 10, 4096);
        assert_eq!(empty.len(), AUDIT_RESPONSE_HEADER_BYTES);
        assert_eq!(read_u64_at(&empty, 16), 42);
        assert_eq!(read_u32_at(&empty, 24), 0);
        assert_eq!(read_u32_at(&empty, 28), 0);

        let too_small_for_one = encode_audit_response(&records, 7, 0, 10, 40);
        assert_eq!(too_small_for_one.len(), AUDIT_RESPONSE_HEADER_BYTES);
        assert_eq!(read_u32_at(&too_small_for_one, 28), 0);
        assert_eq!(read_u32_at(&too_small_for_one, 24), 1);
    }
}
