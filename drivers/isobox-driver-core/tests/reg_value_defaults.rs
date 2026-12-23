use isobox_driver_core::reg_value_rules::{
    value_hidden_from_enum, value_rule_matches, VALUE_RULE_ACCESS_ANY, VALUE_RULE_ACCESS_READ,
    VALUE_RULE_ACCESS_WRITE, VALUE_RULE_ACTION_ALLOW, VALUE_RULE_ACTION_BLOCK,
    VALUE_RULE_ACTION_ISOLATE,
};

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[test]
fn default_value_pattern_matches_only_empty_value_name() {
    let key = w(r"HKLM\Software\Test");
    let key_pattern = w(r"HKLM\Software\Test");
    let process = w("cmd.exe");
    let any = w("*");
    let default_name: Vec<u16> = Vec::new();

    assert!(value_rule_matches(
        1,
        VALUE_RULE_ACTION_BLOCK,
        VALUE_RULE_ACCESS_READ,
        &any,
        &key_pattern,
        &w("(Default)"),
        &key,
        &default_name,
        &process,
        VALUE_RULE_ACCESS_READ
    ));
    assert!(value_rule_matches(
        1,
        VALUE_RULE_ACTION_ISOLATE,
        VALUE_RULE_ACCESS_ANY,
        &any,
        &key_pattern,
        &w("(default)"),
        &key,
        &default_name,
        &process,
        VALUE_RULE_ACCESS_READ
    ));
    assert!(!value_rule_matches(
        1,
        VALUE_RULE_ACTION_BLOCK,
        VALUE_RULE_ACCESS_READ,
        &any,
        &key_pattern,
        &w("(Default)"),
        &key,
        &w("Other"),
        &process,
        VALUE_RULE_ACCESS_READ
    ));
    assert!(!value_rule_matches(
        1,
        VALUE_RULE_ACTION_BLOCK,
        VALUE_RULE_ACCESS_WRITE,
        &any,
        &key_pattern,
        &w("(Default)"),
        &key,
        &default_name,
        &process,
        VALUE_RULE_ACCESS_READ
    ));
    assert!(value_rule_matches(
        1,
        VALUE_RULE_ACTION_ALLOW,
        VALUE_RULE_ACCESS_ANY,
        &any,
        &key_pattern,
        &w("*"),
        &key,
        &default_name,
        &process,
        VALUE_RULE_ACCESS_READ
    ));
}

#[test]
fn enumeration_hiding_semantics_for_actions() {
    assert!(value_hidden_from_enum(VALUE_RULE_ACTION_BLOCK, true));
    assert!(value_hidden_from_enum(VALUE_RULE_ACTION_BLOCK, false));
    assert!(!value_hidden_from_enum(VALUE_RULE_ACTION_ISOLATE, true));
    assert!(value_hidden_from_enum(VALUE_RULE_ACTION_ISOLATE, false));
    assert!(!value_hidden_from_enum(VALUE_RULE_ACTION_ALLOW, true));
    assert!(!value_hidden_from_enum(VALUE_RULE_ACTION_ALLOW, false));
}
