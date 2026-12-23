use isobox_driver_core::icmp::Cidr;
use isobox_driver_core::icmp_rules::{
    ICMP_RULE_ACTION_ALLOW, ICMP_RULE_ACTION_BLOCK, ICMP_RULE_WIRE_VERSION, MAX_ICMP_RULES,
    icmp_rule_matches, next_icmp_rule, parse_box_icmp_rules,
};

fn put_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn put_str(buf: &mut Vec<u8>, value: &str) {
    let units: Vec<u16> = value.encode_utf16().collect();
    put_u32(buf, (units.len() * 2) as u32);
    for unit in units {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
}

fn put_cidr(buf: &mut Vec<u8>, family: u32, prefix: u32, addr: &[u8]) {
    put_u32(buf, family);
    put_u32(buf, prefix);
    let mut bytes = [0u8; 16];
    bytes[..addr.len()].copy_from_slice(addr);
    buf.extend_from_slice(&bytes);
}

#[allow(clippy::too_many_arguments)]
fn make_rules(
    rules: &[(u32, u32, u32, u32, u32, u32, &[u8])],
) -> Vec<u8> {
    let mut buf = Vec::new();
    put_u32(&mut buf, ICMP_RULE_WIRE_VERSION);
    put_str(&mut buf, "ibx_0123456789ab");
    put_str(&mut buf, "S-1-5-21-1-2-3-1001");
    put_u32(&mut buf, rules.len() as u32);
    for (enabled, action, ty, code, family, prefix, addr) in rules {
        put_u32(&mut buf, *enabled);
        put_u32(&mut buf, *action);
        put_u32(&mut buf, *ty);
        put_u32(&mut buf, *code);
        put_cidr(&mut buf, *family, *prefix, addr);
    }
    buf
}

#[test]
fn parses_icmp_rule_wire_and_rejects_malformed() {
    assert_eq!(ICMP_RULE_WIRE_VERSION, 1);
    assert_eq!(MAX_ICMP_RULES, 256);
    let bytes = make_rules(&[
        (1, ICMP_RULE_ACTION_ALLOW, 8, 0, 4, 24, &[203, 0, 113, 0]),
        (0, ICMP_RULE_ACTION_BLOCK, u32::MAX, u32::MAX, 0, 0, &[]),
    ]);
    let view = parse_box_icmp_rules(&bytes).unwrap();
    assert_eq!(view.rule_count, 2);
    let mut cursor = view.rules;
    let first = next_icmp_rule(&mut cursor).unwrap();
    assert_eq!(first.enabled, 1);
    assert_eq!(first.action, ICMP_RULE_ACTION_ALLOW);
    assert_eq!(first.icmp_type, Some(8));
    assert_eq!(first.icmp_code, Some(0));
    let cidr = first.cidr.unwrap();
    assert!(!cidr.is_v6);
    assert_eq!(cidr.prefix, 24);
    assert_eq!(&cidr.addr[..4], &[203, 0, 113, 0]);
    let second = next_icmp_rule(&mut cursor).unwrap();
    assert_eq!(second.enabled, 0);
    assert_eq!(second.icmp_type, None);
    assert_eq!(second.icmp_code, None);
    assert!(second.cidr.is_none());
    assert!(cursor.is_empty());

    assert!(parse_box_icmp_rules(&[]).is_none());
    assert!(parse_box_icmp_rules(&bytes[..bytes.len() - 1]).is_none());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(parse_box_icmp_rules(&trailing).is_none());
    let mut bad_version = bytes.clone();
    bad_version[..4].copy_from_slice(&2u32.to_le_bytes());
    assert!(parse_box_icmp_rules(&bad_version).is_none());

    assert!(parse_box_icmp_rules(&make_rules(&[(2, 0, 8, 0, 0, 0, &[])])).is_none());
    assert!(parse_box_icmp_rules(&make_rules(&[(1, 2, 8, 0, 0, 0, &[])])).is_none());
    assert!(parse_box_icmp_rules(&make_rules(&[(1, 0, 256, 0, 0, 0, &[])])).is_none());
    assert!(parse_box_icmp_rules(&make_rules(&[(1, 0, u32::MAX, 1, 0, 0, &[])])).is_none());
    assert!(parse_box_icmp_rules(&make_rules(&[(1, 0, 8, 256, 0, 0, &[])])).is_none());
    assert!(parse_box_icmp_rules(&make_rules(&[(1, 0, 8, 0, 5, 0, &[])])).is_none());
    assert!(parse_box_icmp_rules(&make_rules(&[(1, 0, 8, 0, 4, 33, &[10, 0, 0, 0])])).is_none());
    assert!(parse_box_icmp_rules(&make_rules(&[(1, 0, 8, 0, 0, 8, &[])])).is_none());

    let mut too_many = make_rules(&[]);
    let count_off = too_many.len() - 4;
    too_many[count_off..].copy_from_slice(&((MAX_ICMP_RULES as u32) + 1).to_le_bytes());
    assert!(parse_box_icmp_rules(&too_many).is_none());
}

#[test]
fn matches_icmp_type_code_cidr_and_enabled() {
    let v4 = [203u8, 0, 113, 9];
    let v4_cidr = Cidr {
        addr: [203, 0, 113, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix: 24,
        is_v6: false,
    };
    assert!(icmp_rule_matches(1, Some(8), Some(0), Some(&v4_cidr), 8, Some(0), &v4));
    assert!(!icmp_rule_matches(1, Some(8), Some(0), Some(&v4_cidr), 8, Some(1), &v4));
    assert!(!icmp_rule_matches(1, Some(8), Some(0), Some(&v4_cidr), 13, Some(0), &v4));
    assert!(!icmp_rule_matches(1, Some(8), Some(0), Some(&v4_cidr), 8, Some(0), &[10, 0, 0, 1]));
    assert!(icmp_rule_matches(1, None, None, None, 3, Some(4), &v4));
    assert!(!icmp_rule_matches(0, None, None, None, 3, Some(4), &v4));
    assert!(icmp_rule_matches(1, Some(3), None, None, 3, Some(4), &v4));
    assert!(!icmp_rule_matches(1, Some(8), Some(0), None, 8, None, &v4));
}
