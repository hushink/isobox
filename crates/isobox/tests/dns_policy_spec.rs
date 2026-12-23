use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::dns_policy::{
    DnsPolicy, DnsPolicyError, DnsPolicyMode, DnsPolicyStore, FileDnsPolicyStore, MAX_DNS_SERVERS,
};
use isobox::elevated_helper::{ElevatedHelper, LaunchMode};
use isobox::helper::{DnsPolicyRequest, HelperClient, HelperCommand, HelperError, HelperResponse};
use isobox::net_rules::{NetworkProtocol, NetworkRule, NetworkRuleAction, NetworkRuleSet};
use isobox::netplan::{RemoteAddr, plan_dns_policy_filters, plan_network_rule_filters};
use isobox::persistence::MetadataStoreError;
use isobox::platform::crypto::generate_nonce;
use isobox::platform::pipe::listen_once;
use isobox::{BoxId, Policy};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-dnspolicy-test-{}", BoxId::generate()));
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

fn allow_list(servers: &[&str]) -> DnsPolicy {
    DnsPolicy {
        mode: DnsPolicyMode::AllowList,
        servers: servers
            .iter()
            .map(|s| s.parse::<IpAddr>().unwrap())
            .collect(),
        block_dot: false,
    }
}

#[test]
fn dns_policy_validates_and_serializes() {
    let policy = DnsPolicy {
        mode: DnsPolicyMode::AllowList,
        servers: vec![
            "1.1.1.1".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
        ],
        block_dot: true,
    };
    policy.validate().unwrap();
    let value = serde_json::to_value(&policy).unwrap();
    assert_eq!(value["mode"], "allow-list");
    assert_eq!(value["servers"][0], "1.1.1.1");
    assert_eq!(value["servers"][1], "2606:4700:4700::1111");
    assert_eq!(value["block_dot"], true);
    let parsed: DnsPolicy = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, policy);

    let defaults: DnsPolicy = serde_json::from_str("{}").unwrap();
    assert_eq!(defaults.mode, DnsPolicyMode::AllowAll);
    assert!(defaults.servers.is_empty());
    assert!(!defaults.block_dot);
    assert!(defaults.is_empty());

    assert!(
        DnsPolicy {
            mode: DnsPolicyMode::AllowAll,
            servers: vec!["1.1.1.1".parse().unwrap()],
            block_dot: false,
        }
        .validate()
        .is_err()
    );
    assert!(
        DnsPolicy {
            mode: DnsPolicyMode::DenyAll,
            servers: vec!["1.1.1.1".parse().unwrap()],
            block_dot: false,
        }
        .validate()
        .is_err()
    );
    assert!(allow_list(&[]).validate().is_err());

    for bad in [
        "0.0.0.0",
        "::",
        "224.0.0.251",
        "ff02::fb",
        "255.255.255.255",
    ] {
        let bad_policy = allow_list(&[bad]);
        assert!(
            matches!(bad_policy.validate(), Err(DnsPolicyError::InvalidPolicy(_))),
            "{bad}"
        );
    }
    let too_many: Vec<IpAddr> = (0..=MAX_DNS_SERVERS)
        .map(|i| IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + i as u32)))
        .collect();
    assert!(
        DnsPolicy {
            mode: DnsPolicyMode::AllowList,
            servers: too_many,
            block_dot: false,
        }
        .validate()
        .is_err()
    );

    let deny_dot = DnsPolicy {
        mode: DnsPolicyMode::DenyAll,
        servers: Vec::new(),
        block_dot: true,
    };
    deny_dot.validate().unwrap();
    assert!(!deny_dot.is_empty());
    let allow_dot_only = DnsPolicy {
        mode: DnsPolicyMode::AllowAll,
        servers: Vec::new(),
        block_dot: true,
    };
    allow_dot_only.validate().unwrap();
    assert!(!allow_dot_only.is_empty());
}

#[test]
fn dns_plan_blocks_dns_and_853_and_allows_resolver_exceptions() {
    let policy = DnsPolicy {
        mode: DnsPolicyMode::AllowList,
        servers: vec![
            "1.1.1.1".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
        ],
        block_dot: true,
    };
    let filters = plan_dns_policy_filters(&policy);
    assert_eq!(filters.len(), 12);
    assert!(
        filters[..6]
            .iter()
            .all(|f| !f.permit && !f.inbound && f.remote.is_none())
    );
    for expected in [
        (false, Some(6u8), Some(53u16)),
        (true, Some(6u8), Some(53u16)),
        (false, Some(17u8), Some(53u16)),
        (true, Some(17u8), Some(53u16)),
        (false, Some(6u8), Some(853u16)),
        (true, Some(6u8), Some(853u16)),
    ] {
        assert!(
            filters[..6]
                .iter()
                .any(|f| (f.ipv6, f.protocol, f.remote_port) == expected),
            "missing block rule {expected:?}"
        );
    }
    assert!(
        filters[6..]
            .iter()
            .all(|f| f.permit && !f.inbound && f.remote.is_some())
    );
    let v4_allow = filters
        .iter()
        .find(|f| f.permit && !f.ipv6 && f.protocol == Some(6) && f.remote_port == Some(53))
        .unwrap();
    assert_eq!(
        v4_allow.remote,
        Some(RemoteAddr::V4 {
            addr: u32::from(Ipv4Addr::new(1, 1, 1, 1)),
            mask: u32::MAX,
        })
    );
    let v6_allow = filters
        .iter()
        .find(|f| f.permit && f.ipv6 && f.remote_port == Some(853))
        .unwrap();
    assert_eq!(v6_allow.protocol, Some(6));
    assert!(
        filters
            .iter()
            .any(|f| f.permit && !f.ipv6 && f.protocol == Some(17) && f.remote_port == Some(53))
    );

    let dns_block = &filters[0];
    let dns_allow = &v4_allow;
    let rule_allow = plan_network_rule_filters(
        &NetworkRuleSet {
            mode: Default::default(),
            rules: vec![NetworkRule {
                enabled: true,
                action: NetworkRuleAction::Allow,
                protocol: NetworkProtocol::Tcp,
                port: Some(53),
                cidr: None,
                domain: None,
            }],
        },
        &[],
    );
    let rule_block = plan_network_rule_filters(
        &NetworkRuleSet {
            mode: Default::default(),
            rules: vec![NetworkRule {
                enabled: true,
                action: NetworkRuleAction::Block,
                protocol: NetworkProtocol::Tcp,
                port: Some(53),
                cidr: None,
                domain: None,
            }],
        },
        &[],
    );
    assert!(dns_block.weight > rule_allow[0].weight);
    assert!(dns_allow.weight > dns_block.weight);
    assert!(rule_block[0].weight > dns_allow.weight);

    let deny = DnsPolicy {
        mode: DnsPolicyMode::DenyAll,
        servers: Vec::new(),
        block_dot: false,
    };
    let deny_filters = plan_dns_policy_filters(&deny);
    assert_eq!(deny_filters.len(), 4);
    assert!(
        deny_filters
            .iter()
            .all(|f| !f.permit && f.remote_port == Some(53) && f.remote.is_none())
    );
    assert!(plan_dns_policy_filters(&DnsPolicy::default()).is_empty());
    let dot_only = DnsPolicy {
        mode: DnsPolicyMode::AllowAll,
        servers: Vec::new(),
        block_dot: true,
    };
    let dot_filters = plan_dns_policy_filters(&dot_only);
    assert_eq!(dot_filters.len(), 2);
    assert!(
        dot_filters
            .iter()
            .all(|f| !f.permit && f.protocol == Some(6) && f.remote_port == Some(853))
    );
    let list_no_dot = plan_dns_policy_filters(&allow_list(&["1.1.1.1"]));
    assert_eq!(list_no_dot.len(), 6);
}

struct MemoryDnsPolicyStore {
    items: Mutex<Vec<(BoxId, DnsPolicy)>>,
}

impl DnsPolicyStore for MemoryDnsPolicyStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<DnsPolicy>, MetadataStoreError> {
        Ok(self
            .items
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == box_id)
            .map(|(_, policy)| policy.clone()))
    }

    fn put(&self, box_id: &BoxId, policy: &DnsPolicy) -> Result<(), MetadataStoreError> {
        let mut items = self.items.lock().unwrap();
        items.retain(|(id, _)| id != box_id);
        if !policy.is_empty() {
            items.push((box_id.clone(), policy.clone()));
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
fn dns_policy_store_is_injectable_and_cleaned_on_delete() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryDnsPolicyStore {
        items: Mutex::new(Vec::new()),
    });
    let api = Isobox::with_dns_policy_store(&tmp.0, Arc::new(NoopHelper), memory.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let policy = allow_list(&["1.1.1.1"]);
    api.set_box_dns_policy(&rec.id, &policy).unwrap();
    assert_eq!(api.box_dns_policy(&rec.id).unwrap(), policy);
    api.delete_box(&rec.id).unwrap();
    assert!(memory.get(&rec.id).unwrap().is_none());
    assert!(api.box_dns_policy(&rec.id).is_err());

    let bad = allow_list(&[]);
    let rec2 = api.store().create("B", &Policy::default()).unwrap();
    let err = api.set_box_dns_policy(&rec2.id, &bad).unwrap_err();
    assert!(matches!(err, IsoboxError::DnsPolicy(_)), "{err:?}");
}

#[test]
fn default_dns_policy_store_writes_box_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let policy = allow_list(&["1.1.1.1"]);
    api.set_box_dns_policy(&rec.id, &policy).unwrap();
    let path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("dns_policy.json");
    assert!(path.is_file());
    let parsed: DnsPolicy = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed, policy);
    let store = FileDnsPolicyStore::new(tmp.0.clone());
    assert_eq!(store.get(&rec.id).unwrap(), Some(policy));
}

#[test]
fn dns_policy_request_uses_stable_json() {
    let request = DnsPolicyRequest::new(
        NONCE.to_string(),
        box_id(),
        DnsPolicy {
            mode: DnsPolicyMode::DenyAll,
            servers: Vec::new(),
            block_dot: true,
        },
    );
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["v"], 1);
    assert_eq!(value["nonce"], NONCE);
    assert_eq!(value["box_id"], "ibx_0123456789ab");
    assert_eq!(value["policy"]["mode"], "deny-all");
    assert_eq!(value["policy"]["block_dot"], true);
    let line = request.to_line().unwrap();
    assert_eq!(DnsPolicyRequest::from_line(&line).unwrap(), request);
}

#[test]
fn helper_rejects_dns_policy_for_missing_account_or_invalid_policy() {
    let client = ElevatedHelper::new(
        PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")),
        LaunchMode::Direct,
    );
    let err = client
        .apply_dns_policy(&box_id(), &allow_list(&["203.0.113.53"]))
        .unwrap_err();
    match err {
        HelperError::Rejected(msg) => assert!(msg.contains("account not found"), "{msg}"),
        other => panic!("expected Rejected, got {other:?}"),
    }

    let err = client
        .apply_dns_policy(&box_id(), &allow_list(&[]))
        .unwrap_err();
    match err {
        HelperError::Rejected(msg) => assert!(msg.contains("invalid DNS policy"), "{msg}"),
        other => panic!("expected Rejected, got {other:?}"),
    }
}

#[test]
fn helper_bin_handles_dns_policy_request_over_pipe() {
    let nonce = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
    let server_name = pipe_name.clone();
    let server_nonce = nonce.clone();

    let server = thread::spawn(move || {
        let mut conn = listen_once(&server_name, Duration::from_secs(10)).unwrap();
        let req = DnsPolicyRequest::new(
            server_nonce.clone(),
            box_id(),
            allow_list(&["203.0.113.53"]),
        );
        conn.write_line(&req.to_line().unwrap()).unwrap();
        let line = conn.read_line(65536).unwrap();
        HelperResponse::from_line(&line, &server_nonce).unwrap()
    });

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_isobox-helper"))
        .arg("--pipe")
        .arg(&pipe_name)
        .arg("--dns-policy")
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
    dns_policies: Mutex<Vec<(BoxId, DnsPolicy)>>,
}

impl HelperClient for RecordingHelper {
    fn execute(&self, command: HelperCommand) -> Result<(), HelperError> {
        self.commands.lock().unwrap().push(command);
        Ok(())
    }

    fn apply_dns_policy(&self, box_id: &BoxId, policy: &DnsPolicy) -> Result<(), HelperError> {
        self.dns_policies
            .lock()
            .unwrap()
            .push((box_id.clone(), policy.clone()));
        Ok(())
    }
}

#[test]
fn start_session_applies_saved_dns_policy_through_helper() {
    let tmp = TempRoot::new();
    let helper = Arc::new(RecordingHelper::default());
    let memory = Arc::new(MemoryDnsPolicyStore {
        items: Mutex::new(Vec::new()),
    });
    let api = Isobox::with_dns_policy_store(&tmp.0, helper.clone(), memory);
    let rec = api.create_box("A", &Policy::default()).unwrap();
    let policy = allow_list(&["1.1.1.1"]);
    api.set_box_dns_policy(&rec.id, &policy).unwrap();
    let _ = api.start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"));
    let applied = helper.dns_policies.lock().unwrap().clone();
    assert_eq!(applied, vec![(rec.id.clone(), policy)]);
}
