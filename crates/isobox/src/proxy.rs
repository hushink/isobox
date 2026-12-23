//! Local SOCKS5 proxy and per-box forced-proxy policy (WFP fail-closed).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::layout::Layout;
use crate::persistence::MetadataStoreError;

pub const DEFAULT_PROXY_PORT: u16 = 10808;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyPolicy {
    pub mode: ProxyPolicyMode,
    pub port: u16,
}

impl Default for ProxyPolicy {
    fn default() -> Self {
        ProxyPolicy {
            mode: ProxyPolicyMode::Direct,
            port: DEFAULT_PROXY_PORT,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ProxyPolicyMode {
    #[default]
    Direct,
    LocalSocks5,
}

#[derive(Debug)]
pub enum ProxyPolicyError {
    InvalidPolicy(String),
    Io(io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for ProxyPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyPolicyError::InvalidPolicy(msg) => write!(f, "invalid proxy policy: {msg}"),
            ProxyPolicyError::Io(e) => write!(f, "proxy policy i/o: {e}"),
            ProxyPolicyError::Json(e) => write!(f, "proxy policy json: {e}"),
        }
    }
}

impl std::error::Error for ProxyPolicyError {}

impl From<io::Error> for ProxyPolicyError {
    fn from(e: io::Error) -> Self {
        ProxyPolicyError::Io(e)
    }
}

impl From<serde_json::Error> for ProxyPolicyError {
    fn from(e: serde_json::Error) -> Self {
        ProxyPolicyError::Json(e)
    }
}

impl From<ProxyPolicyError> for MetadataStoreError {
    fn from(e: ProxyPolicyError) -> Self {
        match e {
            ProxyPolicyError::Io(e) => e.into(),
            ProxyPolicyError::Json(e) => e.into(),
            other => MetadataStoreError::Backend(other.to_string()),
        }
    }
}

impl ProxyPolicy {
    pub fn is_empty(&self) -> bool {
        self.mode == ProxyPolicyMode::Direct
    }

    /// Port 0 means the session binds an ephemeral loopback port; the effective
    /// (non-zero) port is what gets applied to WFP and injected into the
    /// session environment.
    pub fn validate(&self) -> Result<(), ProxyPolicyError> {
        Ok(())
    }

    pub(crate) fn validate_for_apply(&self) -> Result<(), ProxyPolicyError> {
        if self.mode == ProxyPolicyMode::LocalSocks5 && self.port == 0 {
            return Err(ProxyPolicyError::InvalidPolicy(
                "port must be 1..=65535 when applying a proxy policy".to_string(),
            ));
        }
        Ok(())
    }
}

/// Application-provided persistence for per-box proxy policy.
pub trait ProxyPolicyStore: Send + Sync {
    fn get(&self, box_id: &BoxId) -> Result<Option<ProxyPolicy>, MetadataStoreError>;
    fn put(&self, box_id: &BoxId, policy: &ProxyPolicy) -> Result<(), MetadataStoreError>;
    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError>;
}

/// Default standalone store writing `<box_dir>/proxy_policy.json`.
pub struct FileProxyPolicyStore {
    root: PathBuf,
}

impl FileProxyPolicyStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FileProxyPolicyStore { root: root.into() }
    }

    fn path(&self, id: &BoxId) -> PathBuf {
        Layout::new(self.root.clone())
            .box_dir(id)
            .join("proxy_policy.json")
    }
}

impl ProxyPolicyStore for FileProxyPolicyStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<ProxyPolicy>, MetadataStoreError> {
        match fs::read_to_string(self.path(box_id)) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put(&self, box_id: &BoxId, policy: &ProxyPolicy) -> Result<(), MetadataStoreError> {
        let path = self.path(box_id);
        if policy.is_empty() {
            return match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.into()),
            };
        }
        write_policy_file(&path, policy)
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        match fs::remove_file(self.path(box_id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

fn write_policy_file(path: &Path, policy: &ProxyPolicy) -> Result<(), MetadataStoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(policy)?;
    let tmp = path.with_file_name(format!(".proxy_policy.tmp-{}", BoxId::generate().as_str()));
    fs::write(&tmp, &bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Environment variables that point proxy-aware sandbox processes at the
/// loopback SOCKS5 endpoint. `socks5h://` requests DNS resolution on the proxy
/// side.
pub fn proxy_env_vars(local_addr: SocketAddr) -> BTreeMap<String, String> {
    let url = format!("socks5h://{local_addr}");
    let mut env = BTreeMap::new();
    env.insert("ALL_PROXY".to_string(), url.clone());
    env.insert("all_proxy".to_string(), url.clone());
    env.insert("ISOBOX_PROXY".to_string(), url);
    env
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStats {
    pub active_connections: u64,
    pub total_connections: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyInfo {
    pub local_addr: SocketAddr,
    pub stats: ProxyStats,
}

#[derive(Debug)]
pub enum ProxyError {
    Io(io::Error),
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyError::Io(e) => write!(f, "local proxy i/o: {e}"),
        }
    }
}

impl std::error::Error for ProxyError {}

impl From<io::Error> for ProxyError {
    fn from(e: io::Error) -> Self {
        ProxyError::Io(e)
    }
}

#[derive(Default)]
struct ProxyCounters {
    active: AtomicU64,
    total: AtomicU64,
    uploaded: AtomicU64,
    downloaded: AtomicU64,
}

/// Loopback-only SOCKS5 CONNECT proxy used by the forced-proxy session policy.
/// It supports no-auth CONNECT to IPv4, IPv6 and domain targets (domains are
/// resolved on the host/proxy side).
pub struct Socks5Proxy {
    local_addr: SocketAddr,
    counters: Arc<ProxyCounters>,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Socks5Proxy {
    pub fn bind(port: u16) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let counters = Arc::new(ProxyCounters::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let counters_thread = Arc::clone(&counters);
        let shutdown_thread = Arc::clone(&shutdown);
        let thread = thread::Builder::new()
            .name("isobox-socks5".to_string())
            .spawn(move || accept_loop(listener, counters_thread, shutdown_thread))?;
        Ok(Socks5Proxy {
            local_addr,
            counters,
            shutdown,
            thread: Some(thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stats(&self) -> ProxyStats {
        ProxyStats {
            active_connections: self.counters.active.load(Ordering::Relaxed),
            total_connections: self.counters.total.load(Ordering::Relaxed),
            bytes_uploaded: self.counters.uploaded.load(Ordering::Relaxed),
            bytes_downloaded: self.counters.downloaded.load(Ordering::Relaxed),
        }
    }

    pub fn info(&self) -> ProxyInfo {
        ProxyInfo {
            local_addr: self.local_addr,
            stats: self.stats(),
        }
    }

    pub fn env_vars(&self) -> BTreeMap<String, String> {
        proxy_env_vars(self.local_addr)
    }
}

impl Drop for Socks5Proxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn accept_loop(listener: TcpListener, counters: Arc<ProxyCounters>, shutdown: Arc<AtomicBool>) {
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                counters.total.fetch_add(1, Ordering::Relaxed);
                counters.active.fetch_add(1, Ordering::Relaxed);
                let connection_counters = Arc::clone(&counters);
                let spawn = thread::Builder::new()
                    .name("isobox-socks5-conn".to_string())
                    .spawn(move || {
                        let _ = handle_client(stream, &connection_counters);
                        connection_counters.active.fetch_sub(1, Ordering::Relaxed);
                    });
                if spawn.is_err() {
                    counters.active.fetch_sub(1, Ordering::Relaxed);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn send_reply(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
}

fn connect_error_code(error: &io::Error) -> u8 {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => return 0x05,
        io::ErrorKind::TimedOut => return 0x04,
        _ => {}
    }
    match error.raw_os_error() {
        Some(10061) => 0x05,
        Some(10051) | Some(10065) => 0x03,
        Some(10060) => 0x04,
        _ => 0x01,
    }
}

fn read_u8(stream: &mut TcpStream) -> io::Result<u8> {
    let mut byte = [0u8; 1];
    stream.read_exact(&mut byte)?;
    Ok(byte[0])
}

fn read_port(stream: &mut TcpStream) -> io::Result<u16> {
    let mut bytes = [0u8; 2];
    stream.read_exact(&mut bytes)?;
    Ok(u16::from_be_bytes(bytes))
}

fn handle_client(mut client: TcpStream, counters: &Arc<ProxyCounters>) -> io::Result<()> {
    client.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    client.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;

    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting)?;
    if greeting[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    client.read_exact(&mut methods)?;
    if !methods.contains(&0) {
        client.write_all(&[5, 0xFF])?;
        return Ok(());
    }
    client.write_all(&[5, 0])?;

    let mut header = [0u8; 4];
    client.read_exact(&mut header)?;
    if header[0] != 5 {
        return Ok(());
    }
    let command = header[1];
    let port = match header[3] {
        1 => {
            let mut addr = [0u8; 4];
            client.read_exact(&mut addr)?;
            let port = read_port(&mut client)?;
            (IpAddr::V4(Ipv4Addr::from(addr)), port)
        }
        4 => {
            let mut addr = [0u8; 16];
            client.read_exact(&mut addr)?;
            let port = read_port(&mut client)?;
            (IpAddr::V6(Ipv6Addr::from(addr)), port)
        }
        3 => {
            let len = read_u8(&mut client)? as usize;
            if len == 0 {
                send_reply(&mut client, 0x08)?;
                return Ok(());
            }
            let mut domain = vec![0u8; len];
            client.read_exact(&mut domain)?;
            let port = read_port(&mut client)?;
            let Ok(domain) = String::from_utf8(domain) else {
                send_reply(&mut client, 0x08)?;
                return Ok(());
            };
            if command != 1 {
                send_reply(&mut client, 0x07)?;
                return Ok(());
            }
            return connect_and_relay_domain(&mut client, &domain, port, counters);
        }
        _ => {
            send_reply(&mut client, 0x08)?;
            return Ok(());
        }
    };
    if command != 1 {
        send_reply(&mut client, 0x07)?;
        return Ok(());
    }
    let (ip, port) = port;
    connect_and_relay_ip(&mut client, ip, port, counters)
}

fn connect_and_relay_domain(
    client: &mut TcpStream,
    domain: &str,
    port: u16,
    counters: &Arc<ProxyCounters>,
) -> io::Result<()> {
    let addresses: Vec<SocketAddr> = match (domain, port).to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(_) => {
            send_reply(client, 0x04)?;
            return Ok(());
        }
    };
    connect_addresses(client, &addresses, counters)
}

fn connect_and_relay_ip(
    client: &mut TcpStream,
    ip: IpAddr,
    port: u16,
    counters: &Arc<ProxyCounters>,
) -> io::Result<()> {
    let addresses = [SocketAddr::new(ip, port)];
    connect_addresses(client, &addresses, counters)
}

fn connect_addresses(
    client: &mut TcpStream,
    addresses: &[SocketAddr],
    counters: &Arc<ProxyCounters>,
) -> io::Result<()> {
    if addresses.is_empty() {
        send_reply(client, 0x04)?;
        return Ok(());
    }
    let mut target = None;
    let mut last_error = None;
    for addr in addresses {
        match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                target = Some(stream);
                break;
            }
            Err(e) => last_error = Some(e),
        }
    }
    let Some(mut target) = target else {
        let code = last_error.as_ref().map(connect_error_code).unwrap_or(0x01);
        send_reply(client, code)?;
        return Ok(());
    };
    send_reply(client, 0x00)?;
    client.set_read_timeout(None)?;
    client.set_write_timeout(None)?;
    target.set_read_timeout(None)?;
    target.set_write_timeout(None)?;

    let mut client_reader = client.try_clone()?;
    let mut target_reader = target.try_clone()?;
    thread::scope(|scope| {
        let downloaded =
            scope.spawn(|| copy_count(&mut target_reader, client, &counters.downloaded));
        let uploaded = copy_count(&mut client_reader, &mut target, &counters.uploaded);
        let _ = target.shutdown(Shutdown::Write);
        let downloaded = downloaded.join().unwrap_or(Ok(()));
        uploaded?;
        downloaded?;
        Ok(())
    })
}

fn copy_count(
    reader: &mut TcpStream,
    writer: &mut TcpStream,
    counter: &AtomicU64,
) -> io::Result<()> {
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => {
                writer.write_all(&buffer[..read])?;
                counter.fetch_add(read as u64, Ordering::Relaxed);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
