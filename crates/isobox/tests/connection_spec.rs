use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;

use isobox::api::{Isobox, IsoboxError};
use isobox::connection::{ConnectionInfo, ConnectionProtocol, TcpConnectionState};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::platform::net::list_connections_for_pids;
use isobox::{BoxId, Policy};

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("isobox-conn-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn connections_require_active_session() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    assert!(matches!(
        api.list_connections(&rec.id),
        Err(IsoboxError::SessionNotActive(_))
    ));
}

#[test]
fn connection_models_serialize_as_ui_contract_json() {
    let info = ConnectionInfo {
        protocol: ConnectionProtocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        local_port: 51234,
        remote_addr: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        remote_port: Some(443),
        state: Some(TcpConnectionState::Established),
        pid: 812,
    };
    let value = serde_json::to_value(&info).unwrap();
    assert_eq!(value["protocol"], "tcp");
    assert_eq!(value["local_addr"], "127.0.0.1");
    assert_eq!(value["local_port"], 51234);
    assert_eq!(value["remote_addr"], "93.184.216.34");
    assert_eq!(value["remote_port"], 443);
    assert_eq!(value["state"], "established");
    assert_eq!(value["pid"], 812);

    let udp = ConnectionInfo {
        protocol: ConnectionProtocol::Udp,
        remote_addr: None,
        remote_port: None,
        state: None,
        ..info
    };
    let value = serde_json::to_value(&udp).unwrap();
    assert_eq!(value["protocol"], "udp");
    assert!(value["remote_addr"].is_null());
    assert!(value["remote_port"].is_null());
    assert!(value["state"].is_null());
}

#[test]
fn platform_lists_own_tcp_and_udp_connections() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let listen_port = listener.local_addr().unwrap().port();
    let udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let stream = TcpStream::connect(("127.0.0.1", listen_port)).unwrap();
    let (_accepted, _) = listener.accept().unwrap();
    let client_port = stream.local_addr().unwrap().port();
    let pid = std::process::id();

    let connections = list_connections_for_pids(&[pid]).unwrap();

    let listen = connections
        .iter()
        .find(|c| {
            c.protocol == ConnectionProtocol::Tcp
                && c.local_port == listen_port
                && c.pid == pid
        })
        .unwrap_or_else(|| panic!("listener missing from {connections:?}"));
    assert_eq!(listen.local_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(listen.state, Some(TcpConnectionState::Listen));
    assert_eq!(listen.remote_addr, None);
    assert_eq!(listen.remote_port, None);

    let established = connections
        .iter()
        .find(|c| {
            c.protocol == ConnectionProtocol::Tcp
                && c.local_port == client_port
                && c.pid == pid
        })
        .unwrap_or_else(|| panic!("client connection missing from {connections:?}"));
    assert_eq!(established.local_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(established.remote_addr, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(established.remote_port, Some(listen_port));
    assert_eq!(
        established.state,
        Some(TcpConnectionState::Established)
    );

    let udp_entry = connections
        .iter()
        .find(|c| {
            c.protocol == ConnectionProtocol::Udp && c.local_port == udp_port && c.pid == pid
        })
        .unwrap_or_else(|| panic!("udp socket missing from {connections:?}"));
    assert_eq!(udp_entry.local_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(udp_entry.remote_addr, None);
    assert_eq!(udp_entry.remote_port, None);
    assert_eq!(udp_entry.state, None);

    assert!(list_connections_for_pids(&[u32::MAX]).unwrap().is_empty());
}
