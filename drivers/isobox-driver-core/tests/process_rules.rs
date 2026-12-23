use isobox_driver_core::process_rules::{
    BOX_PROCESS_RULES_WIRE_VERSION, MAX_PROCESS_RULES, PROCESS_RULE_ACTION_ALLOW,
    PROCESS_RULE_ACTION_BLOCK, image_name_from_path, next_process_rule, parse_box_process_rules,
    process_rule_action,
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

fn make_rules(rules: &[(u32, u32, &str)]) -> Vec<u8> {
    let mut buf = Vec::new();
    put_u32(&mut buf, BOX_PROCESS_RULES_WIRE_VERSION);
    put_str(&mut buf, "ibx_0123456789ab");
    put_str(&mut buf, "S-1-5-21-1-2-3-1001");
    put_u32(&mut buf, rules.len() as u32);
    for (enabled, action, image) in rules {
        put_u32(&mut buf, *enabled);
        put_u32(&mut buf, *action);
        put_str(&mut buf, image);
    }
    buf
}

#[test]
fn parses_valid_process_rule_wire_and_rejects_malformed_payloads() {
    assert_eq!(BOX_PROCESS_RULES_WIRE_VERSION, 1);
    assert_eq!(MAX_PROCESS_RULES, 1024);
    assert_eq!(PROCESS_RULE_ACTION_BLOCK, 0);
    assert_eq!(PROCESS_RULE_ACTION_ALLOW, 1);

    let bytes = make_rules(&[
        (1, PROCESS_RULE_ACTION_ALLOW, "notepad.exe"),
        (1, PROCESS_RULE_ACTION_BLOCK, "*"),
        (0, PROCESS_RULE_ACTION_ALLOW, "*.exe"),
    ]);
    let view = parse_box_process_rules(&bytes).unwrap();
    let expected_box_id: Vec<u8> = "ibx_0123456789ab"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    assert_eq!(view.box_id, expected_box_id.as_slice());
    assert!(view.sid.len() > 2);
    assert_eq!(view.rule_count, 3);
    let mut cursor = view.rules;
    let first = next_process_rule(&mut cursor).unwrap();
    assert_eq!(first.enabled, 1);
    assert_eq!(first.action, PROCESS_RULE_ACTION_ALLOW);
    let second = next_process_rule(&mut cursor).unwrap();
    assert_eq!(second.action, PROCESS_RULE_ACTION_BLOCK);
    let third = next_process_rule(&mut cursor).unwrap();
    assert_eq!(third.enabled, 0);
    assert!(cursor.is_empty());

    assert!(parse_box_process_rules(&[]).is_none());
    assert!(parse_box_process_rules(&bytes[..bytes.len() - 1]).is_none());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(parse_box_process_rules(&trailing).is_none());

    let mut bad_version = bytes.clone();
    bad_version[..4].copy_from_slice(&2u32.to_le_bytes());
    assert!(parse_box_process_rules(&bad_version).is_none());

    assert!(parse_box_process_rules(&make_rules(&[(2, 0, "cmd.exe")])).is_none());
    assert!(parse_box_process_rules(&make_rules(&[(1, 2, "cmd.exe")])).is_none());
    assert!(parse_box_process_rules(&make_rules(&[(1, 0, "")])).is_none());
    assert!(parse_box_process_rules(&make_rules(&[(1, 0, r"sub\cmd.exe")])).is_none());
    assert!(parse_box_process_rules(&make_rules(&[(1, 0, "sub/cmd.exe")])).is_none());
    assert!(parse_box_process_rules(&make_rules(&[(1, 0, "bad\n.exe")])).is_none());

    let bad_box = {
        let mut buf = Vec::new();
        put_u32(&mut buf, BOX_PROCESS_RULES_WIRE_VERSION);
        put_str(&mut buf, "ibx_0123456789AB");
        put_str(&mut buf, "S-1-5-21-1-2-3-1001");
        put_u32(&mut buf, 0);
        buf
    };
    assert!(parse_box_process_rules(&bad_box).is_none());

    let bad_sid = {
        let mut buf = Vec::new();
        put_u32(&mut buf, BOX_PROCESS_RULES_WIRE_VERSION);
        put_str(&mut buf, "ibx_0123456789ab");
        put_str(&mut buf, "X-1-5-21-1");
        put_u32(&mut buf, 0);
        buf
    };
    assert!(parse_box_process_rules(&bad_sid).is_none());

    let mut too_many = make_rules(&[]);
    let count_off = too_many.len() - 4;
    too_many[count_off..].copy_from_slice(&((MAX_PROCESS_RULES as u32) + 1).to_le_bytes());
    assert!(parse_box_process_rules(&too_many).is_none());
}

#[test]
fn matches_image_names_case_insensitively_and_ordered_actions() {
    assert_eq!(image_name_from_path(&w(r"C:\Windows\System32\cmd.exe")), w("cmd.exe"));
    assert_eq!(
        image_name_from_path(&w(r"\Device\HarddiskVolume3\Program Files\App\App.EXE")),
        w("App.EXE")
    );
    assert_eq!(image_name_from_path(&w("notepad.exe")), w("notepad.exe"));
    assert!(image_name_from_path(&w(r"C:\Windows\")).is_empty());

    let cmd = w("cmd.exe");
    assert_eq!(
        process_rule_action(1, PROCESS_RULE_ACTION_BLOCK, &cmd, &w("CMD.EXE")),
        Some(PROCESS_RULE_ACTION_BLOCK)
    );
    assert_eq!(
        process_rule_action(1, PROCESS_RULE_ACTION_ALLOW, &w("*.exe"), &cmd),
        Some(PROCESS_RULE_ACTION_ALLOW)
    );
    assert_eq!(
        process_rule_action(1, PROCESS_RULE_ACTION_BLOCK, &w("c?d.exe"), &cmd),
        Some(PROCESS_RULE_ACTION_BLOCK)
    );
    assert_eq!(
        process_rule_action(0, PROCESS_RULE_ACTION_BLOCK, &cmd, &cmd),
        None
    );
    assert_eq!(
        process_rule_action(1, PROCESS_RULE_ACTION_BLOCK, &w("cmd.exe"), &w("notepad.exe")),
        None
    );
    assert_eq!(
        process_rule_action(1, PROCESS_RULE_ACTION_BLOCK, &[], &cmd),
        None
    );
    assert_eq!(
        process_rule_action(1, PROCESS_RULE_ACTION_BLOCK, &w("cmd.exe"), &[]),
        None
    );
}
