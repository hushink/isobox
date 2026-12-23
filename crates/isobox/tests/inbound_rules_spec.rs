use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::elevated_helper::{ElevatedHelper, LaunchMode};
use isobox::helper::{
    HelperClient, HelperCommand, HelperError, HelperResponse, InboundRulesRequest,
};
use isobox::inbound_rules::{
    InboundRule, InboundRuleError, InboundRuleSet, MAX_INBOUND_RULES,
};
use isobox::net_rules::{NetworkProtocol, NetworkRuleAction};
use isobox::netplan::{
    RemoteAddr, plan_inbound_rule_filters, plan_network_filters,
};
use isobox::persistence::MetadataStoreError;
use isobox::platform::crypto::generate_nonce;
use isobox::platform::pipe::listen_once;
use isobox::policy::{InboundPolicy, NetworkMode, NetworkPolicy};
use isobox::registry_rules::RegistryRuleSet;
use isobox::rules::{RuleSet, RuleStore};
use isobox::{BoxId, Cidr, Policy};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("isobox-inbound-test-{}", BoxId::generate()));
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

fn rule(
    action: NetworkRuleAction,
    protocol: NetworkProtocol,
    port: Option<u16>,
    port_end: Option<u16>,
) -> InboundRule {
    InboundRule {
        enabled: true,
        action,
        protocol,
        port,
        port_end,
        cidr: None,
    }
}

#[test]
fn inbound_rules_validate_and_serialize() {
    let rules = InboundRuleSet {
        rules: vec![
            rule(
                NetworkRuleAction::Allow,
                NetworkProtocol::Tcp,
                Some(8080),
                None,
            ),
            InboundRule {
                cidr: Some("203.0.113.0/24".parse::<Cidr>().unwrap()),
                ..rule(
                    NetworkRuleAction::Block,
                    NetworkProtocol::Udp,
                    Some(1000),
                    Some(2000),
                )
            },
            rule(NetworkRuleAction::Allow, NetworkProtocol::Any, None, None),
        ],
    };
    rules.validate().unwrap();
    assert!(!rules.is_empty());
    let value = serde_json::to_value(&rules).unwrap();
    assert_eq!(value["rules"][0]["action"], "allow");
    assert_eq!(value["rules"][0]["protocol"], "tcp");
    assert_eq!(value["rules"][0]["port"], 8080);
    assert_eq!(value["rules"][1]["action"], "block");
    assert_eq!(value["rules"][1]["protocol"], "udp");
    assert_eq!(value["rules"][1]["port"], 1000);
    assert_eq!(value["rules"][1]["port_end"], 2000);
    assert_eq!(value["rules"][1]["cidr"], "203.0.113.0/24");
    assert_eq!(value["rules"][2]["protocol"], "any");
    let parsed: InboundRuleSet = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, rules);
    assert!(InboundRuleSet::default().is_empty());

    let too_many = InboundRuleSet {
        rules: vec![rule(NetworkRuleAction::Block, NetworkProtocol::Any, None, None); MAX_INBOUND_RULES + 1],
    };
    assert!(matches!(
        too_many.validate(),
        Err(InboundRuleError::InvalidRule(_))
    ));
    for bad in [
        rule(
            NetworkRuleAction::Allow,
            NetworkProtocol::Tcp,
            Some(0),
            None,
        ),
        rule(
            NetworkRuleAction::Allow,
            NetworkProtocol::Tcp,
            None,
            Some(9000),
        ),
        rule(
            NetworkRuleAction::Allow,
            NetworkProtocol::Tcp,
            Some(2000),
            Some(1000),
        ),
    ] {
        assert!(
            matches!(
                InboundRuleSet { rules: vec![bad] }.validate(),
                Err(InboundRuleError::InvalidRule(_))
            ),
            "expected invalid inbound rule"
        );
    }
}

#[test]
fn inbound_rule_plan_maps_ports_ranges_protocols_and_remotes() {
    let rules = InboundRuleSet {
        rules: vec![
            rule(
                NetworkRuleAction::Allow,
                NetworkProtocol::Tcp,
                Some(8080),
                None,
            ),
            InboundRule {
                cidr: Some("203.0.113.0/24".parse::<Cidr>().unwrap()),
                ..rule(
                    NetworkRuleAction::Block,
                    NetworkProtocol::Udp,
                    Some(1000),
                    Some(2000),
                )
            },
            rule(NetworkRuleAction::Allow, NetworkProtocol::Any, Some(443), None),
            InboundRule {
                enabled: false,
                ..rule(
                    NetworkRuleAction::Block,
                    NetworkProtocol::Tcp,
                    Some(80),
                    None,
                )
            },
        ],
    };
    let filters = plan_inbound_rule_filters(&rules);
    assert_eq!(filters.len(), 5);
    assert!(filters.iter().all(|f| f.inbound));

    assert!(filters[0].permit && !filters[0].ipv6);
    assert_eq!(filters[0].protocol, Some(6));
    assert_eq!(filters[0].local_port_range, Some((8080, 8080)));
    assert!(filters[0].remote.is_none());
    assert!(filters[1].permit && filters[1].ipv6);
    assert_eq!(filters[1].local_port_range, Some((8080, 8080)));

    assert!(!filters[2].permit && !filters[2].ipv6);
    assert_eq!(filters[2].protocol, Some(17));
    assert_eq!(filters[2].local_port_range, Some((1000, 2000)));
    assert_eq!(
        filters[2].remote,
        Some(RemoteAddr::V4 {
            addr: u32::from(std::net::Ipv4Addr::new(203, 0, 113, 0)),
            mask: u32::from(std::net::Ipv4Addr::new(255, 255, 255, 0)),
        })
    );
    assert!(filters[2].weight > filters[0].weight);

    assert!(filters[3].permit && !filters[3].ipv6 && filters[3].protocol.is_none());
    assert_eq!(filters[3].local_port_range, Some((443, 443)));
    assert!(filters[4].permit && filters[4].ipv6 && filters[4].protocol.is_none());

    let base = plan_network_filters(&NetworkPolicy {
        inbound: InboundPolicy {
            mode: NetworkMode::AllowList,
            cidrs: vec!["10.0.0.0/8".parse().unwrap()],
        },
        ..NetworkPolicy::default()
    });
    let base_permit = base.iter().find(|f| f.inbound && f.permit).unwrap();
    assert!(filters[0].weight > base_permit.weight);
    assert!(filters[2].weight > filters[0].weight);
    assert!(plan_inbound_rule_filters(&InboundRuleSet::default()).is_empty());
}

#[derive(Default)]
struct MemoryInboundRuleStore {
    files: Mutex<Vec<(BoxId, RuleSet)>>,
    registry: Mutex<Vec<(BoxId, RegistryRuleSet)>>,
    inbound: Mutex<Vec<(BoxId, InboundRuleSet)>>,
}

impl RuleStore for MemoryInboundRuleStore {
    fn get(&self, _box_id: &BoxId) -> Result<Option<RuleSet>, MetadataStoreError> {
        Ok(None)
    }

    fn put(&self, box_id: &BoxId, rules: &RuleSet) -> Result<(), MetadataStoreError> {
        self.files.lock().unwrap().push((box_id.clone(), rules.clone()));
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        self.files.lock().unwrap().retain(|(id, _)| id != box_id);
        self.registry
            .lock()
            .unwrap()
            .retain(|(id, _)| id != box_id);
        self.inbound
            .lock()
            .unwrap()
            .retain(|(id, _)| id != box_id);
        Ok(())
    }

    fn get_registry(
        &self,
        _box_id: &BoxId,
    ) -> Result<Option<RegistryRuleSet>, MetadataStoreError> {
        Ok(None)
    }

    fn put_registry(
        &self,
        box_id: &BoxId,
        rules: &RegistryRuleSet,
    ) -> Result<(), MetadataStoreError> {
        self.registry
            .lock()
            .unwrap()
            .push((box_id.clone(), rules.clone()));
        Ok(())
    }

    fn get_inbound(
        &self,
        box_id: &BoxId,
    ) -> Result<Option<InboundRuleSet>, MetadataStoreError> {
        Ok(self
            .inbound
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(id, _)| id == box_id)
            .map(|(_, rules)| rules.clone()))
    }

    fn put_inbound(
        &self,
        box_id: &BoxId,
        rules: &InboundRuleSet,
    ) -> Result<(), MetadataStoreError> {
        let mut items = self.inbound.lock().unwrap();
        items.retain(|(id, _)| id != box_id);
        if !rules.is_empty() {
            items.push((box_id.clone(), rules.clone()));
        }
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
fn inbound_rule_store_is_injectable_and_cleaned_on_delete() {
    let tmp = TempRoot::new();
    let store = Arc::new(MemoryInboundRuleStore::default());
    let api = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), store.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = InboundRuleSet {
        rules: vec![rule(
            NetworkRuleAction::Allow,
            NetworkProtocol::Tcp,
            Some(8080),
            None,
        )],
    };
    api.set_box_inbound_rules(&rec.id, &rules).unwrap();
    assert_eq!(api.box_inbound_rules(&rec.id).unwrap(), rules);
    api.delete_box(&rec.id).unwrap();
    assert!(store.get_inbound(&rec.id).unwrap().is_none());
    assert!(api.box_inbound_rules(&rec.id).is_err());

    let bad = InboundRuleSet {
        rules: vec![rule(
            NetworkRuleAction::Allow,
            NetworkProtocol::Tcp,
            Some(0),
            None,
        )],
    };
    let rec2 = api.store().create("B", &Policy::default()).unwrap();
    let err = api.set_box_inbound_rules(&rec2.id, &bad).unwrap_err();
    assert!(matches!(err, IsoboxError::InboundRules(_)), "{err:?}");
}

#[test]
fn default_rule_store_writes_inbound_rules_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = InboundRuleSet {
        rules: vec![rule(
            NetworkRuleAction::Block,
            NetworkProtocol::Udp,
            Some(5353),
            None,
        )],
    };
    api.set_box_inbound_rules(&rec.id, &rules).unwrap();
    let path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("inbound_rules.json");
    assert!(path.is_file());
    let parsed: InboundRuleSet =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed, rules);
}

#[test]
fn inbound_rules_request_uses_stable_json() {
    let request = InboundRulesRequest::new(
        NONCE.to_string(),
        box_id(),
        InboundRuleSet {
            rules: vec![rule(
                NetworkRuleAction::Allow,
                NetworkProtocol::Tcp,
                Some(8080),
                None,
            )],
        },
    );
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["v"], 1);
    assert_eq!(value["nonce"], NONCE);
    assert_eq!(value["box_id"], "ibx_0123456789ab");
    assert_eq!(value["rules"]["rules"][0]["action"], "allow");
    assert_eq!(value["rules"]["rules"][0]["port"], 8080);
    let line = request.to_line().unwrap();
    assert_eq!(InboundRulesRequest::from_line(&line).unwrap(), request);
}

#[test]
fn helper_rejects_inbound_rules_for_missing_account_or_invalid_rule() {
    let client = ElevatedHelper::new(
        PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")),
        LaunchMode::Direct,
    );
    let missing = InboundRuleSet {
        rules: vec![rule(
            NetworkRuleAction::Allow,
            NetworkProtocol::Tcp,
            Some(8080),
            None,
        )],
    };
    let err = client.apply_inbound_rules(&box_id(), &missing).unwrap_err();
    match err {
        HelperError::Rejected(msg) => assert!(msg.contains("account not found"), "{msg}"),
        other => panic!("expected Rejected, got {other:?}"),
    }
    let invalid = InboundRuleSet {
        rules: vec![rule(
            NetworkRuleAction::Allow,
            NetworkProtocol::Tcp,
            None,
            Some(9000),
        )],
    };
    let err = client
        .apply_inbound_rules(&box_id(), &invalid)
        .unwrap_err();
    match err {
        HelperError::Rejected(msg) => assert!(msg.contains("invalid inbound rule"), "{msg}"),
        other => panic!("expected Rejected, got {other:?}"),
    }
}

#[test]
fn helper_bin_handles_inbound_rules_request_over_pipe() {
    let nonce = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
    let server_name = pipe_name.clone();
    let server_nonce = nonce.clone();

    let server = thread::spawn(move || {
        let mut conn = listen_once(&server_name, Duration::from_secs(10)).unwrap();
        let req = InboundRulesRequest::new(
            server_nonce.clone(),
            box_id(),
            InboundRuleSet {
                rules: vec![rule(
                    NetworkRuleAction::Allow,
                    NetworkProtocol::Tcp,
                    Some(8080),
                    None,
                )],
            },
        );
        conn.write_line(&req.to_line().unwrap()).unwrap();
        let line = conn.read_line(65536).unwrap();
        HelperResponse::from_line(&line, &server_nonce).unwrap()
    });

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_isobox-helper"))
        .arg("--pipe")
        .arg(&pipe_name)
        .arg("--inbound-rules")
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
    inbound_rules: Mutex<Vec<(BoxId, InboundRuleSet)>>,
}

impl HelperClient for RecordingHelper {
    fn execute(&self, command: HelperCommand) -> Result<(), HelperError> {
        self.commands.lock().unwrap().push(command);
        Ok(())
    }

    fn apply_inbound_rules(
        &self,
        box_id: &BoxId,
        rules: &InboundRuleSet,
    ) -> Result<(), HelperError> {
        self.inbound_rules
            .lock()
            .unwrap()
            .push((box_id.clone(), rules.clone()));
        Ok(())
    }
}

#[test]
fn start_session_applies_saved_inbound_rules_through_helper() {
    let tmp = TempRoot::new();
    let helper = Arc::new(RecordingHelper::default());
    let api = Isobox::with_helper(&tmp.0, helper.clone());
    let rec = api.create_box("A", &Policy::default()).unwrap();
    let rules = InboundRuleSet {
        rules: vec![rule(
            NetworkRuleAction::Allow,
            NetworkProtocol::Tcp,
            Some(8080),
            None,
        )],
    };
    api.set_box_inbound_rules(&rec.id, &rules).unwrap();
    let _ = api.start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"));
    let applied = helper.inbound_rules.lock().unwrap().clone();
    assert_eq!(applied, vec![(rec.id.clone(), rules)]);
}
