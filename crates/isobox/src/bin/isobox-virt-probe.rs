//! Sandbox-side probe for the file-virtualization os-test. Built as a GUI
//! subsystem binary so it can be launched via `CreateProcessWithLogonW` in
//! headless test sessions without a console.
#![windows_subsystem = "windows"]

use std::ffi::c_void;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

#[repr(C)]
struct SockaddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn IcmpCreateFile() -> *mut c_void;
    fn IcmpCloseHandle(handle: *mut c_void) -> i32;
    fn IcmpSendEcho(
        handle: *mut c_void,
        dest: u32,
        request: *const c_void,
        request_size: u16,
        options: *const c_void,
        reply: *mut c_void,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
    fn Icmp6CreateFile() -> *mut c_void;
    fn Icmp6SendEcho2(
        handle: *mut c_void,
        event: *mut c_void,
        apc: *const c_void,
        apc_ctx: *mut c_void,
        source: *const SockaddrIn6,
        dest: *const SockaddrIn6,
        request: *const c_void,
        request_size: u16,
        options: *const c_void,
        reply: *mut c_void,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
}

fn ping_v4(target: &str, timeout_ms: u32) -> bool {
    let Ok(ip) = Ipv4Addr::from_str(target) else {
        return false;
    };
    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle == (-1isize as *mut c_void) {
        return false;
    }
    let request = b"isobox-icmp-probe";
    let mut reply = [0u8; 512];
    let rc = unsafe {
        IcmpSendEcho(
            handle,
            u32::from_ne_bytes(ip.octets()),
            request.as_ptr() as *const c_void,
            request.len() as u16,
            std::ptr::null(),
            reply.as_mut_ptr() as *mut c_void,
            reply.len() as u32,
            timeout_ms,
        )
    };
    unsafe {
        IcmpCloseHandle(handle);
    }
    rc != 0
}

fn ping_v6(target: &str, timeout_ms: u32) -> bool {
    let Ok(ip) = Ipv6Addr::from_str(target) else {
        return false;
    };
    let handle = unsafe { Icmp6CreateFile() };
    if handle.is_null() || handle == (-1isize as *mut c_void) {
        return false;
    }
    let source = SockaddrIn6 {
        sin6_family: 23,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: [0u8; 16],
        sin6_scope_id: 0,
    };
    let dest = SockaddrIn6 {
        sin6_family: 23,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: ip.octets(),
        sin6_scope_id: 0,
    };
    let request = b"isobox-icmp6-probe";
    let mut reply = [0u8; 512];
    let rc = unsafe {
        Icmp6SendEcho2(
            handle,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            &source,
            &dest,
            request.as_ptr() as *const c_void,
            request.len() as u16,
            std::ptr::null(),
            reply.as_mut_ptr() as *mut c_void,
            reply.len() as u32,
            timeout_ms,
        )
    };
    unsafe {
        IcmpCloseHandle(handle);
    }
    rc != 0
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}

fn run(args: &[String]) -> std::io::Result<()> {
    match args {
        [mode, target, value] if mode == "write" => {
            let mut file = fs::File::create(target)?;
            file.write_all(value.as_bytes())?;
            file.sync_all()
        }
        [mode, target, out] if mode == "read-to" => {
            let mut data = Vec::new();
            fs::File::open(target)?.read_to_end(&mut data)?;
            fs::write(out, data)
        }
        [mode, target, out] if mode == "delete-probe" => {
            let deleted = fs::remove_file(target).is_ok();
            let exists = fs::metadata(target).is_ok();
            let result = if deleted && !exists { "GONE" } else { "STILL" };
            fs::write(out, result)
        }
        [mode, source, target, out] if mode == "rename" => {
            let result = match fs::rename(source, target) {
                Ok(()) => "ok".to_string(),
                Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
            };
            fs::write(out, result)
        }
        [mode, target, out] if mode == "rmdir" => {
            let result = match fs::remove_dir(target) {
                Ok(()) => "ok".to_string(),
                Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
            };
            fs::write(out, result)
        }
        [mode, target, out] if mode == "mkdir" => {
            let result = match fs::create_dir(target) {
                Ok(()) => "ok".to_string(),
                Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
            };
            fs::write(out, result)
        }
        [mode, target, out] if mode == "list" => {
            let result = match fs::read_dir(target) {
                Ok(entries) => {
                    let mut names: Vec<String> = entries
                        .filter_map(|entry| entry.ok())
                        .map(|entry| entry.file_name().to_string_lossy().into_owned())
                        .collect();
                    names.sort();
                    names.join("\n")
                }
                Err(e) => format!("err:{:?}", e.kind()),
            };
            fs::write(out, result)
        }
        [mode, target, out] if mode == "ping-v4" => {
            fs::write(out, if ping_v4(target, 600) { "ok" } else { "blocked" })
        }
        [mode, target, out] if mode == "ping-v6" => {
            fs::write(out, if ping_v6(target, 600) { "ok" } else { "blocked" })
        }
        [mode, target, port, out] if mode == "tcp-v4" => {
            let ip = Ipv4Addr::from_str(target).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad address")
            })?;
            let port: u16 = port.parse().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad port")
            })?;
            let addr = SocketAddr::from((ip, port));
            let ok = TcpStream::connect_timeout(&addr, Duration::from_millis(600)).is_ok();
            fs::write(out, if ok { "ok" } else { "blocked" })
        }
        [mode, target, port, out] if mode == "udp-v4" => {
            let ip = Ipv4Addr::from_str(target).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad address")
            })?;
            let port: u16 = port.parse().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad port")
            })?;
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            let ok = socket
                .send_to(b"isobox-udp-probe", SocketAddr::from((ip, port)))
                .is_ok();
            fs::write(out, if ok { "ok" } else { "blocked" })
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "usage: write <path> <text> | read-to <path> <out> | delete-probe <path> <out> | ping-v4 | ping-v6",
        )),
    }
}
