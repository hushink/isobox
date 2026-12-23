use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use isobox::api::{Isobox, StartSpec};
use isobox::dns_policy::{DnsPolicy, DnsPolicyMode};
use isobox::elevated_helper::{ElevatedHelper, LaunchMode};
use isobox::helper::{
    HelperClient, HelperCommand, HelperError, HelperResponse, ProxyPolicyRequest,
};
use isobox::net_rules::{NetworkProtocol, NetworkRule, NetworkRuleAction, NetworkRuleSet};
use isobox::netplan::{
    RemoteAddr, plan_dns_policy_filters, plan_network_rule_filters, plan_proxy_policy_filters,
};
use isobox::persistence::MetadataStoreError;
use isobox::platform::crypto::generate_nonce;
use isobox::platform::pipe::listen_once;
use isobox::proxy::{
    DEFAULT_PROXY_PORT, FileProxyPolicyStore, ProxyInfo, ProxyPolicy, ProxyPolicyMode,
    ProxyPolicyStore, ProxyStats, Socks5Proxy, proxy_env_vars,
};
use isobox::{BoxId, Policy};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-proxy-test-{}", BoxId::generate()));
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

fn local_proxy(port: u16) -> ProxyPolicy {
    ProxyPolicy {
        mode: ProxyPolicyMode::LocalSocks5,
        port,
    }
}

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

#[test]
fn proxy_policy_validates_and_serializes() {
    let default = ProxyPolicy::default();
    assert_eq!(default.mode, ProxyPolicyMode::Direct);
    assert_eq!(default.port, DEFAULT_PROXY_PORT);
    assert!(default.is_empty());
    default.validate().unwrap();

    let policy = local_proxy(10809);
    policy.validate().unwrap();
    let value = serde_json::to_value(&policy).unwrap();
    assert_eq!(value["mode"], "local-socks5");
    assert_eq!(value["port"], 10809);
    let parsed: ProxyPolicy = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, policy);

    let env = proxy_env_vars("127.0.0.1:10809".parse().unwrap());
    assert_eq!(env.get("ALL_PROXY").unwrap(), "socks5h://127.0.0.1:10809");
    assert_eq!(env.get("all_proxy").unwrap(), "socks5h://127.0.0.1:10809");
    assert_eq!(
        env.get("ISOBOX_PROXY").unwrap(),
        "socks5h://127.0.0.1:10809"
    );
}

#[test]
fn proxy_plan_blocks_direct_outbound_and_allows_only_proxy_endpoint() {
    assert!(plan_proxy_policy_filters(&ProxyPolicy::default()).is_empty());

    let policy = local_proxy(10808);
    let filters = plan_proxy_policy_filters(&policy);
    assert_eq!(filters.len(), 3);
    assert!(filters[..2].iter().all(|f| !f.permit
        && !f.inbound
        && f.remote.is_none()
        && f.protocol.is_none()
        && f.remote_port.is_none()));
    assert!(!filters[0].ipv6 && filters[1].ipv6);
    let allow = &filters[2];
    assert!(allow.permit && !allow.ipv6 && !allow.inbound);
    assert_eq!(
        allow.remote,
        Some(RemoteAddr::V4 {
            addr: u32::from(Ipv4Addr::LOCALHOST),
            mask: u32::MAX,
        })
    );
    assert_eq!(allow.protocol, Some(6));
    assert_eq!(allow.remote_port, Some(10808));

    let proxy_block = &filters[0];
    let proxy_allow = allow;
    let rule_allow = plan_network_rule_filters(
        &NetworkRuleSet {
            mode: Default::default(),
            rules: vec![NetworkRule {
                enabled: true,
                action: NetworkRuleAction::Allow,
                protocol: NetworkProtocol::Tcp,
                port: Some(443),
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
                port: Some(443),
                cidr: None,
                domain: None,
            }],
        },
        &[],
    );
    let dns_allow = plan_dns_policy_filters(&DnsPolicy {
        mode: DnsPolicyMode::AllowList,
        servers: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
        block_dot: false,
    });
    let dns_allow = dns_allow.iter().find(|f| f.permit).unwrap();
    assert!(proxy_block.weight > rule_allow[0].weight);
    assert!(proxy_block.weight > dns_allow.weight);
    assert!(proxy_allow.weight > proxy_block.weight);
    assert!(rule_block[0].weight > proxy_allow.weight);
}

struct MemoryProxyPolicyStore {
    items: Mutex<Vec<(BoxId, ProxyPolicy)>>,
}

impl ProxyPolicyStore for MemoryProxyPolicyStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<ProxyPolicy>, MetadataStoreError> {
        Ok(self
            .items
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == box_id)
            .map(|(_, policy)| policy.clone()))
    }

    fn put(&self, box_id: &BoxId, policy: &ProxyPolicy) -> Result<(), MetadataStoreError> {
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

#[test]
fn proxy_policy_store_is_injectable_and_cleaned_on_delete() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryProxyPolicyStore {
        items: Mutex::new(Vec::new()),
    });
    let api = Isobox::with_proxy_policy_store(&tmp.0, Arc::new(NoopHelper), memory.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let policy = local_proxy(10808);
    api.set_box_proxy_policy(&rec.id, &policy).unwrap();
    assert_eq!(api.box_proxy_policy(&rec.id).unwrap(), policy);
    api.delete_box(&rec.id).unwrap();
    assert!(memory.get(&rec.id).unwrap().is_none());
    assert!(api.box_proxy_policy(&rec.id).is_err());
    assert_eq!(
        api.proxy_status(&rec.id)
            .unwrap_err()
            .to_string()
            .is_empty(),
        false
    );
}

#[test]
fn default_proxy_policy_store_writes_box_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let policy = local_proxy(10808);
    api.set_box_proxy_policy(&rec.id, &policy).unwrap();
    let path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("proxy_policy.json");
    assert!(path.is_file());
    let parsed: ProxyPolicy =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed, policy);
    let store = FileProxyPolicyStore::new(tmp.0.clone());
    assert_eq!(store.get(&rec.id).unwrap(), Some(policy));
}

#[test]
fn proxy_policy_request_uses_stable_json() {
    let request = ProxyPolicyRequest::new(NONCE.to_string(), box_id(), local_proxy(10808));
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["v"], 1);
    assert_eq!(value["nonce"], NONCE);
    assert_eq!(value["box_id"], "ibx_0123456789ab");
    assert_eq!(value["policy"]["mode"], "local-socks5");
    assert_eq!(value["policy"]["port"], 10808);
    let line = request.to_line().unwrap();
    assert_eq!(ProxyPolicyRequest::from_line(&line).unwrap(), request);
}

#[test]
fn helper_rejects_proxy_policy_for_missing_account_or_invalid_port() {
    let client = ElevatedHelper::new(
        PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")),
        LaunchMode::Direct,
    );
    let err = client
        .apply_proxy_policy(&box_id(), &local_proxy(10808))
        .unwrap_err();
    match err {
        HelperError::Rejected(msg) => assert!(msg.contains("account not found"), "{msg}"),
        other => panic!("expected Rejected, got {other:?}"),
    }
    let err = client
        .apply_proxy_policy(&box_id(), &local_proxy(0))
        .unwrap_err();
    match err {
        HelperError::Rejected(msg) => assert!(msg.contains("invalid proxy policy"), "{msg}"),
        other => panic!("expected Rejected, got {other:?}"),
    }
}

#[test]
fn helper_bin_handles_proxy_policy_request_over_pipe() {
    let nonce = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
    let server_name = pipe_name.clone();
    let server_nonce = nonce.clone();

    let server = thread::spawn(move || {
        let mut conn = listen_once(&server_name, Duration::from_secs(10)).unwrap();
        let req = ProxyPolicyRequest::new(server_nonce.clone(), box_id(), local_proxy(10808));
        conn.write_line(&req.to_line().unwrap()).unwrap();
        let line = conn.read_line(65536).unwrap();
        HelperResponse::from_line(&line, &server_nonce).unwrap()
    });

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_isobox-helper"))
        .arg("--pipe")
        .arg(&pipe_name)
        .arg("--proxy-policy")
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

fn wait_for_stats(proxy: &Socks5Proxy, predicate: impl Fn(&ProxyStats) -> bool) -> ProxyStats {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let stats = proxy.stats();
        if predicate(&stats) || Instant::now() >= deadline {
            return stats;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn socks5_connect_request(addr: SocketAddr) -> Vec<u8> {
    let mut req = vec![5, 1, 0];
    match addr.ip() {
        IpAddr::V4(ip) => {
            req.push(1);
            req.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            req.push(4);
            req.extend_from_slice(&ip.octets());
        }
    }
    req.extend_from_slice(&addr.port().to_be_bytes());
    req
}

fn socks5_greeting(stream: &mut TcpStream) {
    stream.write_all(&[5, 1, 0]).unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 0]);
}

#[test]
fn socks5_proxy_forwards_ipv4_and_records_stats() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_addr = target.local_addr().unwrap();
    let target_thread = thread::spawn(move || {
        let (mut conn, _) = target.accept().unwrap();
        let mut buf = [0u8; 4];
        conn.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        conn.write_all(b"pong").unwrap();
        let _ = conn.shutdown(Shutdown::Both);
    });

    let proxy = Socks5Proxy::bind(0).unwrap();
    assert_eq!(proxy.local_addr().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_ne!(proxy.local_addr().port(), 0);
    let mut client = TcpStream::connect(proxy.local_addr()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socks5_greeting(&mut client);
    client
        .write_all(&socks5_connect_request(target_addr))
        .unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 5);
    assert_eq!(reply[1], 0);
    client.write_all(b"ping").unwrap();
    let mut echoed = [0u8; 4];
    client.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"pong");
    drop(client);
    target_thread.join().unwrap();

    let stats = wait_for_stats(&proxy, |s| {
        s.total_connections >= 1
            && s.bytes_uploaded >= 4
            && s.bytes_downloaded >= 4
            && s.active_connections == 0
    });
    assert_eq!(stats.total_connections, 1);
    assert!(stats.bytes_uploaded >= 4, "{stats:?}");
    assert!(stats.bytes_downloaded >= 4, "{stats:?}");
    assert_eq!(stats.active_connections, 0);
}

#[test]
fn socks5_proxy_resolves_domain_targets_and_rejects_bad_requests() {
    let target = TcpListener::bind(("localhost", 0)).unwrap();
    let target_port = target.local_addr().unwrap().port();
    let target_thread = thread::spawn(move || {
        let (mut conn, _) = target.accept().unwrap();
        conn.write_all(b"ok").unwrap();
        let _ = conn.shutdown(Shutdown::Both);
    });

    let proxy = Socks5Proxy::bind(0).unwrap();
    let mut client = TcpStream::connect(proxy.local_addr()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socks5_greeting(&mut client);
    let domain = b"localhost";
    let mut req = vec![5, 1, 0, 3, domain.len() as u8];
    req.extend_from_slice(domain);
    req.extend_from_slice(&target_port.to_be_bytes());
    client.write_all(&req).unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 5);
    assert_eq!(reply[1], 0);
    let mut data = [0u8; 2];
    client.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"ok");
    drop(client);
    target_thread.join().unwrap();

    let mut bad_client = TcpStream::connect(proxy.local_addr()).unwrap();
    bad_client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socks5_greeting(&mut bad_client);
    // BIND command is not supported.
    bad_client
        .write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut reply = [0u8; 10];
    bad_client.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 5);
    assert_eq!(reply[1], 7);

    let mut no_auth_client = TcpStream::connect(proxy.local_addr()).unwrap();
    no_auth_client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    no_auth_client.write_all(&[5, 1, 2]).unwrap();
    let mut reply = [0u8; 2];
    no_auth_client.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 0xFF]);
}

#[test]
fn proxy_info_serializes_as_ui_contract() {
    let info = ProxyInfo {
        local_addr: "127.0.0.1:10808".parse().unwrap(),
        stats: ProxyStats {
            active_connections: 2,
            total_connections: 9,
            bytes_uploaded: 100,
            bytes_downloaded: 250,
        },
    };
    let value = serde_json::to_value(&info).unwrap();
    assert_eq!(value["local_addr"], "127.0.0.1:10808");
    assert_eq!(value["stats"]["active_connections"], 2);
    assert_eq!(value["stats"]["total_connections"], 9);
    assert_eq!(value["stats"]["bytes_uploaded"], 100);
    assert_eq!(value["stats"]["bytes_downloaded"], 250);
}

#[derive(Default)]
struct RecordingHelper {
    commands: Mutex<Vec<HelperCommand>>,
    proxy_policies: Mutex<Vec<(BoxId, ProxyPolicy)>>,
}

impl HelperClient for RecordingHelper {
    fn execute(&self, command: HelperCommand) -> Result<(), HelperError> {
        self.commands.lock().unwrap().push(command);
        Ok(())
    }

    fn apply_proxy_policy(&self, box_id: &BoxId, policy: &ProxyPolicy) -> Result<(), HelperError> {
        self.proxy_policies
            .lock()
            .unwrap()
            .push((box_id.clone(), policy.clone()));
        Ok(())
    }
}

#[test]
fn start_session_binds_proxy_and_applies_effective_port_through_helper() {
    let tmp = TempRoot::new();
    let helper = Arc::new(RecordingHelper::default());
    let memory = Arc::new(MemoryProxyPolicyStore {
        items: Mutex::new(Vec::new()),
    });
    let api = Isobox::with_proxy_policy_store(&tmp.0, helper.clone(), memory);
    let rec = api.create_box("A", &Policy::default()).unwrap();
    api.set_box_proxy_policy(&rec.id, &local_proxy(0)).unwrap();
    let _ = api.start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"));
    let applied = helper.proxy_policies.lock().unwrap().clone();
    assert_eq!(applied.len(), 1, "{applied:?}");
    assert_eq!(applied[0].0, rec.id);
    assert_eq!(applied[0].1.mode, ProxyPolicyMode::LocalSocks5);
    assert_ne!(applied[0].1.port, 0);
}
