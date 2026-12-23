use std::path::PathBuf;
use std::sync::Arc;

use isobox::api::{Isobox, IsoboxError};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::inbound_rules::{InboundRule, InboundRuleSet};
use isobox::net_rules::{
    NetworkProtocol, NetworkRule, NetworkRuleAction, NetworkRuleMode, NetworkRuleSet,
};
use isobox::process_rules::{ProcessRule, ProcessRuleAction, ProcessRuleSet};
use isobox::registry_rules::{RegistryRule, RegistryRuleSet};
use isobox::registry_value_rules::{RegistryValueRule, RegistryValueRuleSet};
use isobox::rule_pack::{RulePack, RulePackImportMode, RULE_PACK_VERSION};
use isobox::rules::{FileRule, RuleAccess, RuleAction, RuleSet};
use isobox::{BoxId, Policy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-rulepack-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

fn sample_sets() -> (
    RuleSet,
    RegistryRuleSet,
    ProcessRuleSet,
    InboundRuleSet,
    RegistryValueRuleSet,
    isobox::IcmpRuleSet,
    NetworkRuleSet,
) {
    let rules = RuleSet {
        rules: vec![FileRule {
            enabled: true,
            action: RuleAction::Block,
            access: RuleAccess::Write,
            path: r"C:\Temp\secret.txt".to_string(),
            process: Some("cmd.exe".to_string()),
        }],
    };
    let registry = RegistryRuleSet {
        rules: vec![RegistryRule {
            enabled: true,
            action: RuleAction::Isolate,
            access: RuleAccess::Write,
            path: r"HKLM\Software\Demo".to_string(),
            process: None,
        }],
    };
    let process = ProcessRuleSet {
        rules: vec![ProcessRule {
            enabled: true,
            action: ProcessRuleAction::Block,
            image: "bad.exe".to_string(),
        }],
    };
    let inbound = InboundRuleSet {
        rules: vec![InboundRule {
            enabled: true,
            action: NetworkRuleAction::Allow,
            protocol: NetworkProtocol::Tcp,
            port: Some(8080),
            port_end: None,
            cidr: None,
        }],
    };
    let registry_values = RegistryValueRuleSet {
        rules: vec![RegistryValueRule {
            enabled: true,
            action: RuleAction::Block,
            access: RuleAccess::Read,
            path: r"HKLM\Software\Demo".to_string(),
            value: "(Default)".to_string(),
            process: None,
        }],
    };
    let icmp = isobox::IcmpRuleSet {
        rules: vec![isobox::IcmpRule {
            enabled: true,
            action: NetworkRuleAction::Block,
            icmp_type: Some(8),
            icmp_code: Some(0),
            cidr: None,
        }],
    };
    let network = NetworkRuleSet {
        mode: NetworkRuleMode::AllowList,
        rules: vec![NetworkRule {
            enabled: true,
            action: NetworkRuleAction::Allow,
            protocol: NetworkProtocol::Tcp,
            port: Some(443),
            cidr: None,
            domain: Some("example.com".to_string()),
        }],
    };
    (
        rules,
        registry,
        process,
        inbound,
        registry_values,
        icmp,
        network,
    )
}

#[test]
fn export_and_replace_import_rule_pack_roundtrip() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let source = api.store().create("Source", &Policy::default()).unwrap();
    let (
        rules,
        registry,
        process,
        inbound,
        registry_values,
        icmp,
        network,
    ) = sample_sets();
    api.set_box_rules(&source.id, &rules).unwrap();
    api.set_box_registry_rules(&source.id, &registry).unwrap();
    api.set_box_process_rules(&source.id, &process).unwrap();
    api.set_box_inbound_rules(&source.id, &inbound).unwrap();
    api.set_box_registry_value_rules(&source.id, &registry_values)
        .unwrap();
    api.set_box_icmp_rules(&source.id, &icmp).unwrap();
    api.set_box_network_rules(&source.id, &network).unwrap();

    let pack_path = tmp.0.join("rules.isopack.json");
    let info = api.export_rule_pack(&source.id, &pack_path).unwrap();
    assert_eq!(info.path, pack_path);
    assert_eq!(info.version, RULE_PACK_VERSION);
    assert_eq!(info.total_rules, 7);
    let text = std::fs::read_to_string(&pack_path).unwrap();
    let parsed: RulePack = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed.version, RULE_PACK_VERSION);
    assert_eq!(parsed.rules, rules);
    assert_eq!(parsed.registry_rules, registry);
    assert_eq!(parsed.process_rules, process);
    assert_eq!(parsed.inbound_rules, inbound);
    assert_eq!(parsed.registry_value_rules, registry_values);
    assert_eq!(parsed.icmp_rules, icmp);
    assert_eq!(parsed.network_rules, network);
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["version"], 1);
    assert_eq!(value["rules"]["rules"][0]["action"], "block");

    let target = api.store().create("Target", &Policy::default()).unwrap();
    let outcome = api
        .import_rule_pack(&target.id, &pack_path, RulePackImportMode::Replace)
        .unwrap();
    assert_eq!(outcome.version, RULE_PACK_VERSION);
    assert_eq!(outcome.mode, RulePackImportMode::Replace);
    assert_eq!(outcome.imported_rules, 7);
    assert_eq!(outcome.total_rules, 7);
    assert_eq!(api.box_rules(&target.id).unwrap(), rules);
    assert_eq!(api.box_registry_rules(&target.id).unwrap(), registry);
    assert_eq!(api.box_process_rules(&target.id).unwrap(), process);
    assert_eq!(api.box_inbound_rules(&target.id).unwrap(), inbound);
    assert_eq!(
        api.box_registry_value_rules(&target.id).unwrap(),
        registry_values
    );
    assert_eq!(api.box_icmp_rules(&target.id).unwrap(), icmp);
    assert_eq!(api.box_network_rules(&target.id).unwrap(), network);

    assert!(matches!(
        api.export_rule_pack(&source.id, &pack_path),
        Err(IsoboxError::RulePack(_))
    ));
    assert!(matches!(
        api.export_rule_pack(&BoxId::generate(), &tmp.0.join("x.json")),
        Err(IsoboxError::Store(_))
    ));
}

#[test]
fn merge_import_appends_rules_and_combines_network_modes() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let target = api.store().create("Target", &Policy::default()).unwrap();
    let target_rule = RuleSet {
        rules: vec![FileRule {
            enabled: true,
            action: RuleAction::Block,
            access: RuleAccess::Read,
            path: r"C:\Temp\a.txt".to_string(),
            process: None,
        }],
    };
    let target_network = NetworkRuleSet {
        mode: NetworkRuleMode::Extend,
        rules: vec![NetworkRule {
            enabled: true,
            action: NetworkRuleAction::Block,
            protocol: NetworkProtocol::Tcp,
            port: Some(80),
            cidr: None,
            domain: None,
        }],
    };
    api.set_box_rules(&target.id, &target_rule).unwrap();
    api.set_box_network_rules(&target.id, &target_network)
        .unwrap();

    let source = api.store().create("Source", &Policy::default()).unwrap();
    let (_, _, _, _, _, _, network) = sample_sets();
    let source_rule = RuleSet {
        rules: vec![FileRule {
            enabled: true,
            action: RuleAction::Allow,
            access: RuleAccess::Write,
            path: r"C:\Temp\b.txt".to_string(),
            process: None,
        }],
    };
    api.set_box_rules(&source.id, &source_rule).unwrap();
    api.set_box_network_rules(&source.id, &network).unwrap();
    let pack_path = tmp.0.join("merge.json");
    api.export_rule_pack(&source.id, &pack_path).unwrap();

    let outcome = api
        .import_rule_pack(&target.id, &pack_path, RulePackImportMode::Merge)
        .unwrap();
    assert_eq!(outcome.mode, RulePackImportMode::Merge);
    assert_eq!(outcome.imported_rules, 2);
    assert_eq!(outcome.total_rules, 4);
    let mut expected_files = target_rule.rules;
    expected_files.extend(source_rule.rules);
    assert_eq!(api.box_rules(&target.id).unwrap().rules, expected_files);
    let merged_network = api.box_network_rules(&target.id).unwrap();
    assert_eq!(merged_network.mode, NetworkRuleMode::AllowList);
    assert_eq!(merged_network.rules.len(), 2);
    assert_eq!(merged_network.rules[0].port, Some(80));
    assert_eq!(merged_network.rules[1].port, Some(443));
}

#[test]
fn invalid_rule_packs_are_rejected() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let target = api.store().create("A", &Policy::default()).unwrap();
    let path = tmp.0.join("bad.json");
    std::fs::write(&path, r#"{"version":99}"#).unwrap();
    assert!(matches!(
        api.import_rule_pack(&target.id, &path, RulePackImportMode::Replace),
        Err(IsoboxError::RulePack(_))
    ));
    std::fs::write(&path, r#"{"version":1,"unknown":true}"#).unwrap();
    assert!(matches!(
        api.import_rule_pack(&target.id, &path, RulePackImportMode::Replace),
        Err(IsoboxError::RulePack(_))
    ));
    std::fs::write(
        &path,
        r#"{"version":1,"rules":{"rules":[{"action":"block","access":"write","path":"relative.txt"}]}}"#,
    )
    .unwrap();
    assert!(matches!(
        api.import_rule_pack(&target.id, &path, RulePackImportMode::Replace),
        Err(IsoboxError::RulePack(_))
    ));
    std::fs::write(&path, "not json").unwrap();
    assert!(matches!(
        api.import_rule_pack(&target.id, &path, RulePackImportMode::Replace),
        Err(IsoboxError::RulePack(_))
    ));
    assert!(api.box_rules(&target.id).unwrap().is_empty());
    assert!(matches!(
        api.import_rule_pack(
            &BoxId::generate(),
            &path,
            RulePackImportMode::Replace
        ),
        Err(IsoboxError::Store(_))
    ));
}
