use std::collections::BTreeSet;
use std::ffi::c_void;
use std::io;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use super::PlatformError;
use crate::connection::{ConnectionInfo, ConnectionProtocol, TcpConnectionState};

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Resolve exact hostnames to IP addresses using the host resolver.
/// Returns a sorted, de-duplicated list; any failed lookup fails the whole
/// operation so a malformed policy cannot silently weaken filtering.
pub fn resolve_domains(domains: &[String]) -> Result<Vec<IpAddr>, String> {
    let mut out = BTreeSet::new();
    for domain in domains {
        if domain.is_empty() || domain.chars().any(char::is_whitespace) {
            return Err(format!("invalid domain {domain:?}"));
        }
        let addrs = (domain.as_str(), 0u16)
            .to_socket_addrs()
            .map_err(|e| format!("resolve domain {domain:?}: {e}"))?;
        let mut found = false;
        for addr in addrs {
            found = true;
            out.insert(addr.ip());
        }
        if !found {
            return Err(format!("domain {domain:?} resolved to no addresses"));
        }
    }
    Ok(out.into_iter().collect())
}

/// Snapshot active TCP/UDP endpoints owned by `pids`, using the Windows IP
/// Helper owner-PID tables. IPv6 table failures are ignored (IPv6 may be
/// disabled); IPv4 failures are returned.
pub fn list_connections_for_pids(pids: &[u32]) -> Result<Vec<ConnectionInfo>, PlatformError> {
    let wanted: BTreeSet<u32> = pids.iter().copied().filter(|pid| *pid != 0).collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let ipv4 = AF_INET.0 as u32;
    let ipv6 = AF_INET6.0 as u32;

    let tcp4 = fetch_table(|ptr, size| unsafe {
        GetExtendedTcpTable(ptr, size, false, ipv4, TCP_TABLE_OWNER_PID_ALL, 0)
    })?;
    parse_tcp4(&tcp4, &wanted, &mut out);
    if let Ok(tcp6) = fetch_table(|ptr, size| unsafe {
        GetExtendedTcpTable(ptr, size, false, ipv6, TCP_TABLE_OWNER_PID_ALL, 0)
    }) {
        parse_tcp6(&tcp6, &wanted, &mut out);
    }

    let udp4 = fetch_table(|ptr, size| unsafe {
        GetExtendedUdpTable(ptr, size, false, ipv4, UDP_TABLE_OWNER_PID, 0)
    })?;
    parse_udp4(&udp4, &wanted, &mut out);
    if let Ok(udp6) = fetch_table(|ptr, size| unsafe {
        GetExtendedUdpTable(ptr, size, false, ipv6, UDP_TABLE_OWNER_PID, 0)
    }) {
        parse_udp6(&udp6, &wanted, &mut out);
    }
    out.sort();
    Ok(out)
}

fn fetch_table(
    mut call: impl FnMut(Option<*mut c_void>, &mut u32) -> u32,
) -> Result<Vec<u8>, PlatformError> {
    let mut size = 0u32;
    let status = call(None, &mut size);
    if status != 0 && status != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::from_raw_os_error(status as i32).into());
    }
    if size < 4 {
        return Ok(Vec::new());
    }
    for _ in 0..8 {
        let mut buf = vec![0u8; size as usize];
        let mut needed = size;
        let status = call(Some(buf.as_mut_ptr() as *mut c_void), &mut needed);
        if status == 0 {
            if needed as usize > buf.len() {
                return Err(PlatformError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IP Helper table size mismatch",
                )));
            }
            buf.truncate(needed as usize);
            return Ok(buf);
        }
        if status == ERROR_INSUFFICIENT_BUFFER && needed > size {
            size = needed;
            continue;
        }
        return Err(io::Error::from_raw_os_error(status as i32).into());
    }
    Err(PlatformError::Io(io::Error::new(
        io::ErrorKind::Other,
        "IP Helper table kept growing",
    )))
}

fn row_count(buf: &[u8], offset: usize, row_size: usize) -> usize {
    if buf.len() < 4 || row_size == 0 || buf.len() < offset {
        return 0;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    count.min((buf.len() - offset) / row_size)
}

fn tcp_state(raw: u32) -> TcpConnectionState {
    match raw {
        1 => TcpConnectionState::Closed,
        2 => TcpConnectionState::Listen,
        3 => TcpConnectionState::SynSent,
        4 => TcpConnectionState::SynReceived,
        5 => TcpConnectionState::Established,
        6 => TcpConnectionState::FinWait1,
        7 => TcpConnectionState::FinWait2,
        8 => TcpConnectionState::CloseWait,
        9 => TcpConnectionState::Closing,
        10 => TcpConnectionState::LastAck,
        11 => TcpConnectionState::TimeWait,
        12 => TcpConnectionState::DeleteTcb,
        _ => TcpConnectionState::Unknown,
    }
}

fn port_from_dword(value: u32) -> u16 {
    u16::from_be((value & 0xFFFF) as u16)
}

fn parse_tcp4(buf: &[u8], wanted: &BTreeSet<u32>, out: &mut Vec<ConnectionInfo>) {
    let offset = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let row_size = size_of::<MIB_TCPROW_OWNER_PID>();
    let count = row_count(buf, offset, row_size);
    let base = buf.as_ptr();
    for i in 0..count {
        let row = unsafe {
            std::ptr::read_unaligned(base.add(offset + i * row_size) as *const MIB_TCPROW_OWNER_PID)
        };
        if !wanted.contains(&row.dwOwningPid) {
            continue;
        }
        let remote_port = port_from_dword(row.dwRemotePort);
        let remote_addr = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
        out.push(ConnectionInfo {
            protocol: ConnectionProtocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
            local_port: port_from_dword(row.dwLocalPort),
            remote_addr: (remote_port != 0).then_some(IpAddr::V4(remote_addr)),
            remote_port: (remote_port != 0).then_some(remote_port),
            state: Some(tcp_state(row.dwState)),
            pid: row.dwOwningPid,
        });
    }
}

fn parse_tcp6(buf: &[u8], wanted: &BTreeSet<u32>, out: &mut Vec<ConnectionInfo>) {
    let offset = offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    let row_size = size_of::<MIB_TCP6ROW_OWNER_PID>();
    let count = row_count(buf, offset, row_size);
    let base = buf.as_ptr();
    for i in 0..count {
        let row = unsafe {
            std::ptr::read_unaligned(base.add(offset + i * row_size) as *const MIB_TCP6ROW_OWNER_PID)
        };
        if !wanted.contains(&row.dwOwningPid) {
            continue;
        }
        let remote_port = port_from_dword(row.dwRemotePort);
        out.push(ConnectionInfo {
            protocol: ConnectionProtocol::Tcp,
            local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            local_port: port_from_dword(row.dwLocalPort),
            remote_addr: (remote_port != 0).then_some(IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr))),
            remote_port: (remote_port != 0).then_some(remote_port),
            state: Some(tcp_state(row.dwState)),
            pid: row.dwOwningPid,
        });
    }
}

fn parse_udp4(buf: &[u8], wanted: &BTreeSet<u32>, out: &mut Vec<ConnectionInfo>) {
    let offset = offset_of!(MIB_UDPTABLE_OWNER_PID, table);
    let row_size = size_of::<MIB_UDPROW_OWNER_PID>();
    let count = row_count(buf, offset, row_size);
    let base = buf.as_ptr();
    for i in 0..count {
        let row = unsafe {
            std::ptr::read_unaligned(base.add(offset + i * row_size) as *const MIB_UDPROW_OWNER_PID)
        };
        if !wanted.contains(&row.dwOwningPid) {
            continue;
        }
        out.push(ConnectionInfo {
            protocol: ConnectionProtocol::Udp,
            local_addr: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
            local_port: port_from_dword(row.dwLocalPort),
            remote_addr: None,
            remote_port: None,
            state: None,
            pid: row.dwOwningPid,
        });
    }
}

fn parse_udp6(buf: &[u8], wanted: &BTreeSet<u32>, out: &mut Vec<ConnectionInfo>) {
    let offset = offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
    let row_size = size_of::<MIB_UDP6ROW_OWNER_PID>();
    let count = row_count(buf, offset, row_size);
    let base = buf.as_ptr();
    for i in 0..count {
        let row = unsafe {
            std::ptr::read_unaligned(base.add(offset + i * row_size) as *const MIB_UDP6ROW_OWNER_PID)
        };
        if !wanted.contains(&row.dwOwningPid) {
            continue;
        }
        out.push(ConnectionInfo {
            protocol: ConnectionProtocol::Udp,
            local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            local_port: port_from_dword(row.dwLocalPort),
            remote_addr: None,
            remote_port: None,
            state: None,
            pid: row.dwOwningPid,
        });
    }
}
