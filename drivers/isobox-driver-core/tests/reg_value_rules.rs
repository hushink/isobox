use isobox_driver_core::reg_value_rules::{
    VALUE_RULE_ACCESS_ANY, VALUE_RULE_ACCESS_READ, VALUE_RULE_ACCESS_WRITE,
    VALUE_RULE_ACTION_ALLOW, VALUE_RULE_ACTION_BLOCK, VALUE_RULE_ACTION_ISOLATE,
    VALUE_RULE_WIRE_VERSION, next_value_rule, parse_box_value_rules, value_rule_matches,
};

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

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

fn make_rules(rules: &[(u32, u32, u32, &str, &str, &str)]) -> Vec<u8> {
    let mut buf = Vec::new();
    put_u32(&mut buf, VALUE_RULE_WIRE_VERSION);
    put_str(&mut buf, "ibx_0123456789ab");
    put_u32(&mut buf, rules.len() as u32);
    for (enabled, action, access, process, path, value) in rules {
        put_u32(&mut buf, *enabled);
        put_u32(&mut buf, *action);
        put_u32(&mut buf, *access);
        put_str(&mut buf, process);
        put_str(&mut buf, path);
        put_str(&mut buf, value);
    }
    buf
}

#[test]
fn parses_value_rule_wire_and_rejects_malformed() {
    assert_eq!(VALUE_RULE_WIRE_VERSION, 1);
    let bytes = make_rules(&[
        (1, VALUE_RULE_ACTION_BLOCK, VALUE_RULE_ACCESS_WRITE, "cmd.exe", r"HKLM\Test", "Secret*"),
        (0, VALUE_RULE_ACTION_ALLOW, VALUE_RULE_ACCESS_READ, "*", r"HKCU\X", "Value"),
    ]);
    let view = parse_box_value_rules(&bytes).unwrap();
    assert_eq!(view.rule_count, 2);
    let mut cursor = view.rules;
    let first = next_value_rule(&mut cursor).unwrap();
    assert_eq!(first.enabled, 1);
    assert_eq!(first.action, VALUE_RULE_ACTION_BLOCK);
    assert_eq!(first.access, VALUE_RULE_ACCESS_WRITE);
    let second = next_value_rule(&mut cursor).unwrap();
    assert_eq!(second.enabled, 0);
    assert_eq!(second.action, VALUE_RULE_ACTION_ALLOW);
    assert!(cursor.is_empty());

    assert!(parse_box_value_rules(&[]).is_none());
    assert!(parse_box_value_rules(&bytes[..bytes.len() - 1]).is_none());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(parse_box_value_rules(&trailing).is_none());
    let mut bad_version = bytes.clone();
    bad_version[..4].copy_from_slice(&2u32.to_le_bytes());
    assert!(parse_box_value_rules(&bad_version).is_none());
    assert!(parse_box_value_rules(&make_rules(&[(2, 0, 1, "*", r"HKLM\X", "v")])).is_none());
    assert!(parse_box_value_rules(&make_rules(&[(1, 9, 1, "*", r"HKLM\X", "v")])).is_none());
    assert!(parse_box_value_rules(&make_rules(&[(1, 0, 0, "*", r"HKLM\X", "v")])).is_none());
    assert!(parse_box_value_rules(&make_rules(&[(1, 0, 1, "*", r"HKLM\X", "")])).is_none());
}

#[test]
fn matches_value_name_path_process_access_and_action() {
    let key = w(r"HKLM\Software\Test");
    let value = w("SecretValue");
    let process = w("cmd.exe");
    let any = w("*");

    assert!(value_rule_matches(
        1,
        VALUE_RULE_ACTION_BLOCK,
        VALUE_RULE_ACCESS_WRITE,
        &process,
        &w(r"HKLM\Software\Test"),
        &w("Secret*"),
        &key,
        &value,
        &process,
        VALUE_RULE_ACCESS_WRITE
    ));
    assert!(value_rule_matches(
        1,
        VALUE_RULE_ACTION_ISOLATE,
        VALUE_RULE_ACCESS_ANY,
        &any,
        &w(r"HKLM\Software\**"),
        &w("secretvalue"),
        &key,
        &value,
        &w("other.exe"),
        VALUE_RULE_ACCESS_READ
    ));
    assert!(!value_rule_matches(
        1,
        VALUE_RULE_ACTION_BLOCK,
        VALUE_RULE_ACCESS_READ,
        &any,
        &w(r"HKLM\Software\Test"),
        &w("Secret*"),
        &key,
        &value,
        &process,
        VALUE_RULE_ACCESS_WRITE
    ));
    assert!(!value_rule_matches(
        1,
        VALUE_RULE_ACTION_BLOCK,
        VALUE_RULE_ACCESS_ANY,
        &process,
        &w(r"HKLM\Software\Test"),
        &w("Other*"),
        &key,
        &value,
        &process,
        VALUE_RULE_ACCESS_ANY
    ));
    assert!(!value_rule_matches(
        0,
        VALUE_RULE_ACTION_BLOCK,
        VALUE_RULE_ACCESS_ANY,
        &any,
        &w(r"HKLM\Software\Test"),
        &w("Secret*"),
        &key,
        &value,
        &process,
        VALUE_RULE_ACCESS_ANY
    ));
}
