use std::net::IpAddr;
use std::sync::Arc;

use isobox::api::Isobox;
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::inbound_rules::{InboundRule, InboundRuleSet};
use isobox::net_rules::{
    NetworkProtocol, NetworkRule, NetworkRuleAction, NetworkRuleMode, NetworkRuleSet,
};
use isobox::process_rules::{ProcessRule, ProcessRuleAction, ProcessRuleSet};
use isobox::registry_rules::{RegistryRule, RegistryRuleSet};
use isobox::registry_value_rules::{RegistryValueRule, RegistryValueRuleSet};
use isobox::rule_pack::RulePack;
use isobox::rule_sim::{
    SimulationAction, SimulationCategory, SimulationDecision, SimulationError, SimulationRequest,
    simulate_rules,
};
use isobox::rules::{FileRule, RuleAccess, RuleAction, RuleSet};
use isobox::{BoxId, Policy};

struct TempRoot(std::path::PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-rulesim-{}", BoxId::generate()));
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

fn base_pack() -> RulePack {
    RulePack {
        version: 1,
        name: None,
        exported_at_ms: 0,
        rules: RuleSet {
            rules: vec![
                FileRule {
                    enabled: false,
                    action: RuleAction::Allow,
                    access: RuleAccess::Write,
                    path: r"C:\Temp\ignored.txt".to_string(),
                    process: None,
                },
                FileRule {
                    enabled: true,
                    action: RuleAction::Block,
                    access: RuleAccess::Write,
                    path: r"C:\Temp\secret*.txt".to_string(),
                    process: Some("cmd.exe".to_string()),
                },
            ],
        },
        registry_rules: RegistryRuleSet {
            rules: vec![RegistryRule {
                enabled: true,
                action: RuleAction::Isolate,
                access: RuleAccess::Write,
                path: r"HKLM\Software\Demo".to_string(),
                process: None,
            }],
        },
        process_rules: ProcessRuleSet {
            rules: vec![
                ProcessRule {
                    enabled: true,
                    action: ProcessRuleAction::Block,
                    image: "bad.exe".to_string(),
                },
                ProcessRule {
                    enabled: true,
                    action: ProcessRuleAction::Allow,
                    image: "ok*.exe".to_string(),
                },
            ],
        },
        inbound_rules: InboundRuleSet {
            rules: vec![InboundRule {
                enabled: true,
                action: NetworkRuleAction::Allow,
                protocol: NetworkProtocol::Tcp,
                port: Some(8000),
                port_end: Some(9000),
                cidr: None,
            }],
        },
        registry_value_rules: RegistryValueRuleSet {
            rules: vec![RegistryValueRule {
                enabled: true,
                action: RuleAction::Block,
                access: RuleAccess::Read,
                path: r"HKLM\Software\Demo".to_string(),
                value: "(Default)".to_string(),
                process: None,
            }],
        },
        icmp_rules: isobox::IcmpRuleSet {
            rules: vec![
                isobox::IcmpRule {
                    enabled: true,
                    action: NetworkRuleAction::Block,
                    icmp_type: Some(8),
                    icmp_code: Some(0),
                    cidr: Some("203.0.113.0/24".parse().unwrap()),
                },
                isobox::IcmpRule {
                    enabled: true,
                    action: NetworkRuleAction::Allow,
                    icmp_type: Some(128),
                    icmp_code: None,
                    cidr: None,
                },
            ],
        },
        network_rules: NetworkRuleSet {
            mode: NetworkRuleMode::AllowList,
            rules: vec![
                NetworkRule {
                    enabled: true,
                    action: NetworkRuleAction::Allow,
                    protocol: NetworkProtocol::Tcp,
                    port: Some(443),
                    cidr: None,
                    domain: Some("example.com".to_string()),
                },
                NetworkRule {
                    enabled: true,
                    action: NetworkRuleAction::Block,
                    protocol: NetworkProtocol::Tcp,
                    port: Some(80),
                    cidr: Some("198.51.100.0/24".parse().unwrap()),
                    domain: None,
                },
            ],
        },
    }
}

#[test]
fn simulator_matches_file_registry_process_and_network_rules() {
    let pack = base_pack();
    let file_id = pack.rules.rules[1].rule_id().unwrap();
    let decision = simulate_rules(
        &pack,
        &SimulationRequest::File {
            path: r"c:\temp\secret-1.TXT".to_string(),
            access: RuleAccess::Write,
            process: Some("CMD.EXE".to_string()),
        },
    )
    .unwrap();
    assert_eq!(
        decision,
        SimulationDecision {
            action: SimulationAction::Block,
            category: SimulationCategory::File,
            matched_rule_index: Some(1),
            matched_rule_id: Some(file_id),
            reason: "file-rule".to_string(),
        }
    );
    let allow_disabled = simulate_rules(
        &pack,
        &SimulationRequest::File {
            path: r"C:\Temp\ignored.txt".to_string(),
            access: RuleAccess::Write,
            process: None,
        },
    )
    .unwrap();
    assert_eq!(allow_disabled.action, SimulationAction::Unmatched);
    let read_mismatch = simulate_rules(
        &pack,
        &SimulationRequest::File {
            path: r"C:\Temp\secret.txt".to_string(),
            access: RuleAccess::Read,
            process: Some("cmd.exe".to_string()),
        },
    )
    .unwrap();
    assert_eq!(read_mismatch.action, SimulationAction::Unmatched);

    let registry_id = pack.registry_rules.rules[0].rule_id().unwrap();
    let registry = simulate_rules(
        &pack,
        &SimulationRequest::Registry {
            path: r"HKLM\Software\Demo".to_string(),
            access: RuleAccess::Write,
            process: None,
        },
    )
    .unwrap();
    assert_eq!(registry.action, SimulationAction::Isolate);
    assert_eq!(registry.category, SimulationCategory::Registry);
    assert_eq!(registry.matched_rule_index, Some(0));
    assert_eq!(registry.matched_rule_id, Some(registry_id));

    let value = simulate_rules(
        &pack,
        &SimulationRequest::RegistryValue {
            path: r"HKLM\Software\Demo".to_string(),
            value: String::new(),
            access: RuleAccess::Read,
            process: None,
        },
    )
    .unwrap();
    assert_eq!(value.action, SimulationAction::Block);
    assert_eq!(value.category, SimulationCategory::RegistryValue);
    let value_other = simulate_rules(
        &pack,
        &SimulationRequest::RegistryValue {
            path: r"HKLM\Software\Demo".to_string(),
            value: "Other".to_string(),
            access: RuleAccess::Read,
            process: None,
        },
    )
    .unwrap();
    assert_eq!(value_other.action, SimulationAction::Unmatched);

    let process = simulate_rules(
        &pack,
        &SimulationRequest::Process {
            image: r"C:\Windows\System32\BAD.EXE".to_string(),
        },
    )
    .unwrap();
    assert_eq!(process.action, SimulationAction::Block);
    assert_eq!(process.matched_rule_index, Some(0));
    let process_allow = simulate_rules(
        &pack,
        &SimulationRequest::Process {
            image: "ok-tool.exe".to_string(),
        },
    )
    .unwrap();
    assert_eq!(process_allow.action, SimulationAction::Allow);
    assert_eq!(process_allow.matched_rule_index, Some(1));
    assert_eq!(
        simulate_rules(
            &pack,
            &SimulationRequest::Process {
                image: "other.exe".to_string()
            }
        )
        .unwrap()
        .action,
        SimulationAction::Unmatched
    );

    let network_allow = simulate_rules(
        &pack,
        &SimulationRequest::Network {
            protocol: NetworkProtocol::Tcp,
            remote_port: Some(443),
            remote: None,
            domain: Some("EXAMPLE.com".to_string()),
        },
    )
    .unwrap();
    assert_eq!(network_allow.action, SimulationAction::Allow);
    assert_eq!(network_allow.matched_rule_index, Some(0));
    let network_block = simulate_rules(
        &pack,
        &SimulationRequest::Network {
            protocol: NetworkProtocol::Tcp,
            remote_port: Some(80),
            remote: Some("198.51.100.7".parse::<IpAddr>().unwrap()),
            domain: None,
        },
    )
    .unwrap();
    assert_eq!(network_block.action, SimulationAction::Block);
    assert_eq!(network_block.matched_rule_index, Some(1));
    let network_default = simulate_rules(
        &pack,
        &SimulationRequest::Network {
            protocol: NetworkProtocol::Tcp,
            remote_port: Some(444),
            remote: Some("203.0.113.1".parse::<IpAddr>().unwrap()),
            domain: None,
        },
    )
    .unwrap();
    assert_eq!(network_default.action, SimulationAction::Block);
    assert_eq!(network_default.matched_rule_index, None);
    assert_eq!(network_default.reason, "network-allow-list-default");

    let inbound = simulate_rules(
        &pack,
        &SimulationRequest::Inbound {
            protocol: NetworkProtocol::Tcp,
            local_port: Some(8080),
            remote: None,
        },
    )
    .unwrap();
    assert_eq!(inbound.action, SimulationAction::Allow);
    assert_eq!(inbound.category, SimulationCategory::Inbound);
    assert_eq!(inbound.matched_rule_index, Some(0));
    assert_eq!(
        simulate_rules(
            &pack,
            &SimulationRequest::Inbound {
                protocol: NetworkProtocol::Tcp,
                local_port: Some(7000),
                remote: None
            }
        )
        .unwrap()
        .action,
        SimulationAction::Unmatched
    );

    let icmp = simulate_rules(
        &pack,
        &SimulationRequest::Icmp {
            icmp_type: 8,
            icmp_code: Some(0),
            remote: Some("203.0.113.9".parse::<IpAddr>().unwrap()),
        },
    )
    .unwrap();
    assert_eq!(icmp.action, SimulationAction::Block);
    assert_eq!(icmp.category, SimulationCategory::Icmp);
    let icmp_other_remote = simulate_rules(
        &pack,
        &SimulationRequest::Icmp {
            icmp_type: 8,
            icmp_code: Some(0),
            remote: Some("198.51.100.1".parse::<IpAddr>().unwrap()),
        },
    )
    .unwrap();
    assert_eq!(icmp_other_remote.action, SimulationAction::Unmatched);
    let icmp6 = simulate_rules(
        &pack,
        &SimulationRequest::Icmp {
            icmp_type: 128,
            icmp_code: Some(0),
            remote: Some("::1".parse::<IpAddr>().unwrap()),
        },
    )
    .unwrap();
    assert_eq!(icmp6.action, SimulationAction::Allow);
    assert_eq!(icmp6.matched_rule_index, Some(1));
}

#[test]
fn simulator_serde_and_invalid_requests() {
    let request = SimulationRequest::File {
        path: r"C:\a.txt".to_string(),
        access: RuleAccess::Write,
        process: None,
    };
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["kind"], "file");
    let parsed: SimulationRequest = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, request);

    let decision = SimulationDecision {
        action: SimulationAction::Unmatched,
        category: SimulationCategory::Network,
        matched_rule_index: None,
        matched_rule_id: None,
        reason: "network-extend".to_string(),
    };
    let value = serde_json::to_value(&decision).unwrap();
    assert_eq!(value["action"], "unmatched");
    assert_eq!(value["category"], "network");

    let pack = base_pack();
    let default_block = simulate_rules(
        &pack,
        &SimulationRequest::Network {
            protocol: NetworkProtocol::Tcp,
            remote_port: Some(443),
            remote: None,
            domain: None,
        },
    )
    .unwrap();
    assert_eq!(default_block.action, SimulationAction::Block);
    assert_eq!(default_block.matched_rule_index, None);
    assert_eq!(default_block.reason, "network-allow-list-default");

    let mut bad = base_pack();
    bad.rules.rules.push(FileRule {
        enabled: true,
        action: RuleAction::Block,
        access: RuleAccess::Any,
        path: "relative.txt".to_string(),
        process: None,
    });
    assert!(matches!(
        simulate_rules(
            &bad,
            &SimulationRequest::Process {
                image: "x.exe".to_string()
            }
        ),
        Err(SimulationError::Rules(_))
    ));
}

#[test]
fn isobox_simulate_rules_uses_effective_stored_rules() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    api.set_box_rules(
        &rec.id,
        &RuleSet {
            rules: vec![FileRule {
                enabled: true,
                action: RuleAction::Block,
                access: RuleAccess::Write,
                path: r"C:\Temp\x.txt".to_string(),
                process: None,
            }],
        },
    )
    .unwrap();
    let decision = api
        .simulate_rules(
            &rec.id,
            &SimulationRequest::File {
                path: r"C:\Temp\x.txt".to_string(),
                access: RuleAccess::Write,
                process: None,
            },
        )
        .unwrap();
    assert_eq!(decision.action, SimulationAction::Block);
    assert!(
        api.simulate_rules(
            &rec.id,
            &SimulationRequest::File {
                path: r"C:\Temp\x.txt".to_string(),
                access: RuleAccess::Write,
                process: None,
            }
        )
        .is_ok()
    );
    assert!(
        api.simulate_rules(
            &BoxId::generate(),
            &SimulationRequest::Process {
                image: "x.exe".to_string()
            }
        )
        .is_err()
    );
}
