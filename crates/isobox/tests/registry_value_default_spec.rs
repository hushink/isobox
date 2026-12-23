use isobox::registry_value_rules::{RegistryValueRule, RegistryValueRuleSet};
use isobox::rules::{RuleAccess, RuleAction};

fn rule(value: &str) -> RegistryValueRule {
    RegistryValueRule {
        enabled: true,
        action: RuleAction::Block,
        access: RuleAccess::Read,
        path: r"HKLM\Software\Test".to_string(),
        value: value.to_string(),
        process: None,
    }
}

#[test]
fn default_value_pattern_is_canonicalized() {
    let rules = RegistryValueRuleSet {
        rules: vec![rule("(default)"), rule("(Default)"), rule("Normal")],
    };
    let expanded = rules.expanded().unwrap();
    assert_eq!(expanded.rules[0].value, "(Default)");
    assert_eq!(expanded.rules[1].value, "(Default)");
    assert_eq!(expanded.rules[2].value, "Normal");
    let value = serde_json::to_value(&expanded).unwrap();
    assert_eq!(value["rules"][0]["value"], "(Default)");
    assert_eq!(expanded.rules[0].value, "(Default)");
}
