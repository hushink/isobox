use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::elevated_helper::{ElevatedHelper, LaunchMode};
use isobox::helper::{
    HelperClient, HelperCommand, HelperError, HelperResponse, NetworkRulesRequest,
};
use isobox::net_rules::{
    FileNetworkRuleStore, MAX_NETWORK_RULES, NetworkProtocol, NetworkRule, NetworkRuleAction,
    NetworkRuleError, NetworkRuleMode, NetworkRuleSet, NetworkRuleStore,
};
use isobox::netplan::{RemoteAddr, plan_network_rule_filters};
use isobox::persistence::MetadataStoreError;
use isobox::platform::crypto::generate_nonce;
use isobox::platform::pipe::listen_once;
use isobox::{BoxId, Cidr, Policy};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-netrules-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn box_id() -> BoxId {
    BoxId::parse("ibx_0123456789ab").unwrap()
}

fn rule(action: NetworkRuleAction, protocol: NetworkProtocol, port: Option<u16>) -> NetworkRule {
    NetworkRule {
        enabled: true,
        action,
        protocol,
        port,
        cidr: None,
        domain: None,
    }
}

#[test]
fn network_rules_validate_and_serialize() {
    let rules = NetworkRuleSet {
        mode: Default::default(),
        rules: vec![
            NetworkRule {
                cidr: Some("203.0.113.0/24".parse::<Cidr>().unwrap()),
                ..rule(NetworkRuleAction::Block, NetworkProtocol::Tcp, Some(443))
            },
            NetworkRule {
                domain: Some("example.com".to_string()),
                ..rule(NetworkRuleAction::Allow, NetworkProtocol::Udp, Some(53))
            },
            rule(NetworkRuleAction::Allow, NetworkProtocol::Any, None),
        ],
    };
    rules.validate().unwrap();
    let value = serde_json::to_value(&rules).unwrap();
    assert_eq!(value["rules"][0]["action"], "block");
    assert_eq!(value["rules"][0]["protocol"], "tcp");
    assert_eq!(value["rules"][0]["port"], 443);
    assert_eq!(value["rules"][0]["cidr"], "203.0.113.0/24");
    assert_eq!(value["rules"][1]["domain"], "example.com");
    assert_eq!(value["rules"][1]["protocol"], "udp");
    assert_eq!(value["rules"][2]["protocol"], "any");
    let parsed: NetworkRuleSet = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, rules);

    let too_many = NetworkRuleSet {
        mode: Default::default(),
        rules: vec![
            rule(NetworkRuleAction::Block, NetworkProtocol::Tcp, None);
            MAX_NETWORK_RULES + 1
        ],
    };
    assert!(matches!(
        too_many.validate(),
        Err(NetworkRuleError::InvalidRule(_))
    ));
    assert!(
        NetworkRuleSet {
            mode: Default::default(),
            rules: vec![rule(
                NetworkRuleAction::Block,
                NetworkProtocol::Tcp,
                Some(0)
            )],
        }
        .validate()
        .is_err()
    );
    assert!(
        NetworkRuleSet {
            mode: Default::default(),
            rules: vec![NetworkRule {
                cidr: Some("10.0.0.0/8".parse().unwrap()),
                domain: Some("example.com".to_string()),
                ..rule(NetworkRuleAction::Block, NetworkProtocol::Tcp, None)
            }],
        }
        .validate()
        .is_err()
    );
    for bad_domain in ["", "bad domain", "*.example.com", "1.2.3.4"] {
        assert!(
            NetworkRuleSet {
                mode: Default::default(),
                rules: vec![NetworkRule {
                    domain: Some(bad_domain.to_string()),
                    ..rule(NetworkRuleAction::Allow, NetworkProtocol::Tcp, Some(443))
                }],
            }
            .validate()
            .is_err()
        );
    }
}

#[test]
fn network_rule_plan_maps_ports_protocols_remotes_and_priority() {
    let domain_ips = vec![(
        "example.com".to_string(),
        vec![
            "93.184.216.34".parse::<IpAddr>().unwrap(),
            "2606:2800:220:1:248:1893:25c8:1946"
                .parse::<IpAddr>()
                .unwrap(),
        ],
    )];
    let rules = NetworkRuleSet {
        mode: Default::default(),
        rules: vec![
            NetworkRule {
                cidr: Some("203.0.113.0/24".parse().unwrap()),
                ..rule(NetworkRuleAction::Block, NetworkProtocol::Tcp, Some(443))
            },
            NetworkRule {
                domain: Some("example.com".to_string()),
                ..rule(NetworkRuleAction::Allow, NetworkProtocol::Tcp, Some(443))
            },
            rule(NetworkRuleAction::Allow, NetworkProtocol::Any, Some(80)),
            NetworkRule {
                enabled: false,
                cidr: Some("198.51.100.0/24".parse().unwrap()),
                ..rule(NetworkRuleAction::Block, NetworkProtocol::Udp, Some(53))
            },
        ],
    };
    let filters = plan_network_rule_filters(&rules, &domain_ips);
    assert_eq!(filters.len(), 5);

    assert!(!filters[0].permit && !filters[0].ipv6 && !filters[0].inbound);
    assert_eq!(filters[0].protocol, Some(6));
    assert_eq!(filters[0].remote_port, Some(443));
    assert_eq!(
        filters[0].remote,
        Some(RemoteAddr::V4 {
            addr: u32::from(std::net::Ipv4Addr::new(203, 0, 113, 0)),
            mask: u32::from(std::net::Ipv4Addr::new(255, 255, 255, 0)),
        })
    );

    assert!(filters[1].permit && !filters[1].ipv6);
    assert_eq!(filters[1].protocol, Some(6));
    assert_eq!(filters[1].remote_port, Some(443));
    assert!(filters[2].permit && filters[2].ipv6);
    assert_eq!(filters[2].protocol, Some(6));
    assert_eq!(filters[2].remote_port, Some(443));
    assert!(filters[1].weight > 10);
    assert!(filters[0].weight > filters[1].weight);

    assert!(filters[3].permit && !filters[3].ipv6);
    assert_eq!(filters[3].protocol, None);
    assert_eq!(filters[3].remote_port, Some(80));
    assert_eq!(filters[3].remote, None);
    assert!(filters[4].permit && filters[4].ipv6);
    assert_eq!(filters[4].protocol, None);
    assert_eq!(filters[4].remote_port, Some(80));
    assert_eq!(filters[4].remote, None);
}

#[test]
fn allow_list_mode_adds_default_block_below_rule_permits_and_above_base_permits() {
    let empty_allow_list = NetworkRuleSet {
        mode: NetworkRuleMode::AllowList,
        rules: Vec::new(),
    };
    assert!(!empty_allow_list.is_empty());
    let blocked = plan_network_rule_filters(&empty_allow_list, &[]);
    assert_eq!(blocked.len(), 2);
    assert!(
        blocked
            .iter()
            .all(|rule| !rule.permit && !rule.inbound && rule.remote.is_none())
    );
    assert!(!blocked[0].ipv6 && blocked[1].ipv6);
    assert_eq!(blocked[0].protocol, None);
    assert_eq!(blocked[0].remote_port, None);
    assert!(blocked[0].weight > 10);

    let mixed = NetworkRuleSet {
        mode: NetworkRuleMode::AllowList,
        rules: vec![
            rule(NetworkRuleAction::Allow, NetworkProtocol::Tcp, Some(443)),
            NetworkRule {
                cidr: Some("203.0.113.0/24".parse().unwrap()),
                ..rule(NetworkRuleAction::Block, NetworkProtocol::Tcp, Some(443))
            },
        ],
    };
    let filters = plan_network_rule_filters(&mixed, &[]);
    assert_eq!(filters.len(), 5);
    let default_block = &filters[0];
    let allow = &filters[2];
    let explicit_block = &filters[4];
    assert!(!default_block.permit && allow.permit && !explicit_block.permit);
    assert!(default_block.weight > 10);
    assert!(allow.weight > default_block.weight);
    assert!(explicit_block.weight > allow.weight);
}

struct MemoryNetworkRuleStore {
    items: Mutex<Vec<(BoxId, NetworkRuleSet)>>,
}

impl NetworkRuleStore for MemoryNetworkRuleStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<NetworkRuleSet>, MetadataStoreError> {
        Ok(self
            .items
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == box_id)
            .map(|(_, rules)| rules.clone()))
    }

    fn put(&self, box_id: &BoxId, rules: &NetworkRuleSet) -> Result<(), MetadataStoreError> {
        let mut items = self.items.lock().unwrap();
        items.retain(|(id, _)| id != box_id);
        if !rules.is_empty() {
            items.push((box_id.clone(), rules.clone()));
        }
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        self.items.lock().unwrap().retain(|(id, _)| id != box_id);
        Ok(())
    }
}

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

#[test]
fn network_rule_store_is_injectable_and_cleaned_on_delete() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryNetworkRuleStore {
        items: Mutex::new(Vec::new()),
    });
    let api = Isobox::with_network_rule_store(&tmp.0, Arc::new(NoopHelper), memory.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = NetworkRuleSet {
        mode: Default::default(),
        rules: vec![rule(
            NetworkRuleAction::Allow,
            NetworkProtocol::Tcp,
            Some(443),
        )],
    };
    api.set_box_network_rules(&rec.id, &rules).unwrap();
    assert_eq!(api.box_network_rules(&rec.id).unwrap(), rules);
    api.delete_box(&rec.id).unwrap();
    assert!(api.box_network_rules(&rec.id).is_err());

    let bad = NetworkRuleSet {
        mode: Default::default(),
        rules: vec![rule(
            NetworkRuleAction::Block,
            NetworkProtocol::Tcp,
            Some(0),
        )],
    };
    let rec2 = api.store().create("B", &Policy::default()).unwrap();
    let err = api.set_box_network_rules(&rec2.id, &bad).unwrap_err();
    assert!(matches!(err, IsoboxError::NetworkRules(_)), "{err:?}");
}

#[test]
fn default_network_rule_store_writes_box_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = NetworkRuleSet {
        mode: Default::default(),
        rules: vec![NetworkRule {
            cidr: Some("10.0.0.0/8".parse().unwrap()),
            ..rule(NetworkRuleAction::Block, NetworkProtocol::Tcp, Some(443))
        }],
    };
    api.set_box_network_rules(&rec.id, &rules).unwrap();
    let path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("network_rules.json");
    assert!(path.is_file());
    let parsed: NetworkRuleSet =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed, rules);
    let store = FileNetworkRuleStore::new(tmp.0.clone());
    assert_eq!(store.get(&rec.id).unwrap(), Some(rules));
}

#[test]
fn network_rules_request_uses_stable_json() {
    let request = NetworkRulesRequest::new(
        NONCE.to_string(),
        box_id(),
        NetworkRuleSet {
            mode: Default::default(),
            rules: vec![NetworkRule {
                cidr: Some("203.0.113.0/24".parse().unwrap()),
                ..rule(NetworkRuleAction::Block, NetworkProtocol::Tcp, Some(443))
            }],
        },
    );
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["v"], 1);
    assert_eq!(value["nonce"], NONCE);
    assert_eq!(value["box_id"], "ibx_0123456789ab");
    assert_eq!(value["rules"]["rules"][0]["action"], "block");
    assert_eq!(value["rules"]["rules"][0]["port"], 443);

    let line = request.to_line().unwrap();
    assert_eq!(NetworkRulesRequest::from_line(&line).unwrap(), request);
}

#[test]
fn helper_rejects_network_rules_for_missing_account_or_invalid_rule() {
    let missing = NetworkRuleSet {
        mode: Default::default(),
        rules: vec![NetworkRule {
            cidr: Some("203.0.113.0/24".parse().unwrap()),
            ..rule(NetworkRuleAction::Block, NetworkProtocol::Tcp, Some(443))
        }],
    };
    let client = ElevatedHelper::new(
        PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")),
        LaunchMode::Direct,
    );
    let err = client.apply_network_rules(&box_id(), &missing).unwrap_err();
    match err {
        HelperError::Rejected(msg) => assert!(msg.contains("account not found"), "{msg}"),
        other => panic!("expected Rejected, got {other:?}"),
    }

    let invalid = NetworkRuleSet {
        mode: Default::default(),
        rules: vec![rule(
            NetworkRuleAction::Block,
            NetworkProtocol::Tcp,
            Some(0),
        )],
    };
    let err = client.apply_network_rules(&box_id(), &invalid).unwrap_err();
    match err {
        HelperError::Rejected(msg) => assert!(msg.contains("port"), "{msg}"),
        other => panic!("expected Rejected, got {other:?}"),
    }
}

#[test]
fn helper_bin_handles_network_rules_request_over_pipe() {
    let nonce = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
    let server_name = pipe_name.clone();
    let server_nonce = nonce.clone();

    let server = thread::spawn(move || {
        let mut conn = listen_once(&server_name, Duration::from_secs(10)).unwrap();
        let req = NetworkRulesRequest::new(
            server_nonce.clone(),
            box_id(),
            NetworkRuleSet {
                mode: Default::default(),
                rules: vec![NetworkRule {
                    cidr: Some("203.0.113.0/24".parse().unwrap()),
                    ..rule(NetworkRuleAction::Block, NetworkProtocol::Tcp, Some(443))
                }],
            },
        );
        conn.write_line(&req.to_line().unwrap()).unwrap();
        let line = conn.read_line(65536).unwrap();
        HelperResponse::from_line(&line, &server_nonce).unwrap()
    });

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_isobox-helper"))
        .arg("--pipe")
        .arg(&pipe_name)
        .arg("--network-rules")
        .status()
        .unwrap();
    assert!(status.success());
    match server.join().unwrap() {
        HelperResponse::Err { message, .. } => {
            assert!(message.contains("account not found"), "{message}")
        }
        other => panic!("expected error response, got {other:?}"),
    }
}

#[derive(Default)]
struct RecordingHelper {
    commands: Mutex<Vec<HelperCommand>>,
    network_rules: Mutex<Vec<(BoxId, NetworkRuleSet)>>,
}

impl HelperClient for RecordingHelper {
    fn execute(&self, command: HelperCommand) -> Result<(), HelperError> {
        self.commands.lock().unwrap().push(command);
        Ok(())
    }

    fn apply_network_rules(
        &self,
        box_id: &BoxId,
        rules: &NetworkRuleSet,
    ) -> Result<(), HelperError> {
        self.network_rules
            .lock()
            .unwrap()
            .push((box_id.clone(), rules.clone()));
        Ok(())
    }
}

#[test]
fn start_session_applies_saved_network_rules_through_helper() {
    let tmp = TempRoot::new();
    let helper = Arc::new(RecordingHelper::default());
    let api = Isobox::with_helper(&tmp.0, helper.clone());
    let rec = api.create_box("A", &Policy::default()).unwrap();
    let rules = NetworkRuleSet {
        mode: Default::default(),
        rules: vec![NetworkRule {
            cidr: Some("203.0.113.0/24".parse().unwrap()),
            ..rule(NetworkRuleAction::Block, NetworkProtocol::Tcp, Some(443))
        }],
    };
    api.set_box_network_rules(&rec.id, &rules).unwrap();
    let _ = api.start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"));
    let applied = helper.network_rules.lock().unwrap().clone();
    assert_eq!(applied, vec![(rec.id.clone(), rules)]);
}
