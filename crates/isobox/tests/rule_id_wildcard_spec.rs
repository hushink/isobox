use isobox::{FileRule, RegistryRule, RuleAccess, RuleAction};

#[test]
fn omitted_and_wildcard_process_share_a_stable_rule_id() {
    let omitted = FileRule {
        enabled: true,
        action: RuleAction::Block,
        access: RuleAccess::Write,
        path: r"C:\Temp\App.exe".to_string(),
        process: None,
    };
    let wildcard = FileRule {
        process: Some("*".to_string()),
        ..omitted.clone()
    };
    assert_eq!(omitted.rule_id().unwrap(), wildcard.rule_id().unwrap());

    let registry_omitted = RegistryRule {
        enabled: true,
        action: RuleAction::Block,
        access: RuleAccess::Write,
        path: r"HKLM\Software\Example".to_string(),
        process: None,
    };
    let registry_wildcard = RegistryRule {
        process: Some("*".to_string()),
        ..registry_omitted.clone()
    };
    assert_eq!(
        registry_omitted.rule_id().unwrap(),
        registry_wildcard.rule_id().unwrap()
    );
}
