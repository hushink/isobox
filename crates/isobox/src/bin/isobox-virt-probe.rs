//! Sandbox-side probe for the file-virtualization os-test. Built as a GUI
//! subsystem binary so it can be launched via `CreateProcessWithLogonW` in
//! headless test sessions without a console.
#![windows_subsystem = "windows"]

use std::ffi::c_void;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateDirectoryW(path: *const u16, security: *const c_void) -> i32;
    fn CreateFileW(
        path: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
    fn DeviceIoControl(
        handle: *mut c_void,
        code: u32,
        input: *const c_void,
        input_len: u32,
        output: *mut c_void,
        output_len: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn CreateFileMappingW(
        file: *mut c_void,
        attributes: *const c_void,
        protect: u32,
        max_high: u32,
        max_low: u32,
        name: *const u16,
    ) -> *mut c_void;
    fn MapViewOfFile(
        mapping: *mut c_void,
        access: u32,
        offset_high: u32,
        offset_low: u32,
        bytes: usize,
    ) -> *mut c_void;
    fn UnmapViewOfFile(address: *const c_void) -> i32;
    fn FlushViewOfFile(address: *const c_void, bytes: usize) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetFileAttributesW(path: *const u16) -> u32;
    fn SetFileAttributesW(path: *const u16, attributes: u32) -> i32;
    fn CreateEventW(
        attributes: *const c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn GetOverlappedResult(
        handle: *mut c_void,
        overlapped: *mut Overlapped,
        transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn WriteFile(
        handle: *mut c_void,
        buffer: *const c_void,
        bytes: u32,
        written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn CreateFileTransactedW(
        path: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: *mut c_void,
        transaction: *mut c_void,
        mini_version: *mut u16,
        extended_parameter: *mut c_void,
    ) -> *mut c_void;
}

#[link(name = "ktmw32")]
unsafe extern "system" {
    fn CreateTransaction(
        security: *const c_void,
        guid: *const c_void,
        options: u32,
        isolation_level: u32,
        isolation_flags: u32,
        timeout: u32,
        description: *const u16,
    ) -> *mut c_void;
    fn CommitTransaction(transaction: *mut c_void) -> i32;
    fn RollbackTransaction(transaction: *mut c_void) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegCreateKeyExW(
        hkey: *mut c_void,
        subkey: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        access: u32,
        security: *const c_void,
        result: *mut *mut c_void,
        disposition: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        hkey: *mut c_void,
        subkey: *const u16,
        options: u32,
        access: u32,
        result: *mut *mut c_void,
    ) -> i32;
    fn RegSetValueExW(
        hkey: *mut c_void,
        name: *const u16,
        reserved: u32,
        typ: u32,
        data: *const u8,
        bytes: u32,
    ) -> i32;
    fn RegQueryValueExW(
        hkey: *mut c_void,
        name: *const u16,
        reserved: *mut u32,
        typ: *mut u32,
        data: *mut u8,
        bytes: *mut u32,
    ) -> i32;
    fn RegEnumValueW(
        hkey: *mut c_void,
        index: u32,
        name: *mut u16,
        name_len: *mut u32,
        reserved: *mut u32,
        typ: *mut u32,
        data: *mut u8,
        data_len: *mut u32,
    ) -> i32;
    fn RegDeleteValueW(hkey: *mut c_void, name: *const u16) -> i32;
    fn RegDeleteKeyW(hkey: *mut c_void, subkey: *const u16) -> i32;
    fn RegCloseKey(hkey: *mut c_void) -> i32;
    fn GetNamedSecurityInfoW(
        object_name: *const u16,
        object_type: u32,
        security_info: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        security_descriptor: *mut *mut c_void,
    ) -> u32;
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        security_descriptor: *mut c_void,
        revision: u32,
        security_info: u32,
        string: *mut *mut u16,
        string_len: *mut u32,
    ) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002usize as *mut c_void;
const KEY_ALL_ACCESS: u32 = 0x000F_003F;
const KEY_READ: u32 = 0x0002_0019;
const REG_SZ: u32 = 1;
const REG_KEY_PATH: &str = r"SOFTWARE\IsBoxRegMultibox";

unsafe fn reg_set_sz(hkey: *mut c_void, name: &str, value: &str) -> i32 {
    let name_w = to_wide(name);
    let value_w = to_wide(value);
    unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_SZ,
            value_w.as_ptr() as *const u8,
            ((value_w.len() - 1) * 2) as u32,
        )
    }
}

unsafe fn reg_get_sz(hkey: *mut c_void, name: &str) -> Result<String, i32> {
    let name_w = to_wide(name);
    let mut typ = 0u32;
    let mut size = 512u32;
    let mut buffer = vec![0u16; 256];
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            buffer.as_mut_ptr() as *mut u8,
            &mut size,
        )
    };
    if rc != 0 {
        return Err(rc);
    }
    if typ != REG_SZ {
        return Err(-1);
    }
    let units = (size as usize / 2).min(buffer.len());
    let mut len = units;
    while len > 0 && buffer[len - 1] == 0 {
        len -= 1;
    }
    Ok(String::from_utf16_lossy(&buffer[..len]))
}

fn reg_open_root(access: u32) -> Result<*mut c_void, i32> {
    let path_w = to_wide(REG_KEY_PATH);
    let mut hkey = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path_w.as_ptr(), 0, access, &mut hkey) };
    if rc != 0 { Err(rc) } else { Ok(hkey) }
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAStartup(version: u16, data: *mut c_void) -> i32;
    fn WSACleanup() -> i32;
    fn socket(af: i32, kind: i32, protocol: i32) -> usize;
    fn sendto(
        socket: usize,
        buffer: *const u8,
        len: i32,
        flags: i32,
        address: *const u8,
        address_len: i32,
    ) -> i32;
    fn closesocket(socket: usize) -> i32;
}

fn send_raw_icmp_v4(icmp_type: u8, target: &str) -> String {
    let Ok(ip) = Ipv4Addr::from_str(target) else {
        return "err:parse".to_string();
    };
    let mut wsa = [0u8; 512];
    let rc = unsafe { WSAStartup(0x0202, wsa.as_mut_ptr() as *mut c_void) };
    if rc != 0 {
        return format!("err:wsa={rc}");
    }
    let sock = unsafe { socket(2, 3, 1) };
    if sock == usize::MAX {
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        unsafe { WSACleanup() };
        return format!("err:socket={err}");
    }
    let mut packet = [0u8; 16];
    packet[0] = icmp_type;
    packet[1] = 0;
    packet[4] = 0x12;
    packet[5] = 0x34;
    packet[6] = 0x00;
    packet[7] = 0x01;
    let mut sum = 0u32;
    for chunk in packet.chunks(2) {
        let word = ((chunk[0] as u32) << 8) | chunk.get(1).copied().unwrap_or(0) as u32;
        sum = sum.wrapping_add(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    let mut addr = [0u8; 16];
    addr[0..2].copy_from_slice(&2u16.to_ne_bytes());
    addr[2..4].copy_from_slice(&0u16.to_be_bytes());
    addr[4..8].copy_from_slice(&ip.octets());
    let sent = unsafe {
        sendto(
            sock,
            packet.as_ptr(),
            packet.len() as i32,
            0,
            addr.as_ptr(),
            16,
        )
    };
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
    unsafe {
        closesocket(sock);
        WSACleanup();
    }
    if sent < 0 {
        format!("err={err}")
    } else {
        format!("ok={sent}")
    }
}

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: *mut c_void,
}

fn to_wide(text: &str) -> Vec<u16> {
    std::ffi::OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn create_junction(link: &str, target: &str) -> std::io::Result<()> {
    let link_w = to_wide(link);
    if unsafe { CreateDirectoryW(link_w.as_ptr(), std::ptr::null()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let open = unsafe {
        CreateFileW(
            link_w.as_ptr(),
            0x4000_0000, // GENERIC_WRITE
            7,           // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            std::ptr::null(),
            3,                         // OPEN_EXISTING
            0x0200_0000 | 0x0020_0000, // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
            std::ptr::null_mut(),
        )
    };
    if open == (-1isize as *mut c_void) {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_dir(link);
        return Err(err);
    }
    let substitute: Vec<u16> = format!(r"\??\{target}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let print: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let sub_bytes = (substitute.len() - 1) * 2;
    let print_bytes = (print.len() - 1) * 2;
    let print_offset = substitute.len() * 2;
    let data_len = 8 + substitute.len() * 2 + print.len() * 2;
    let mut buffer = vec![0u8; 8 + data_len];
    buffer[0..4].copy_from_slice(&0xA000_0003u32.to_le_bytes());
    buffer[4..6].copy_from_slice(&(data_len as u16).to_le_bytes());
    buffer[8..10].copy_from_slice(&0u16.to_le_bytes());
    buffer[10..12].copy_from_slice(&(sub_bytes as u16).to_le_bytes());
    buffer[12..14].copy_from_slice(&(print_offset as u16).to_le_bytes());
    buffer[14..16].copy_from_slice(&(print_bytes as u16).to_le_bytes());
    let mut offset = 16;
    for unit in substitute.iter().chain(print.iter()) {
        buffer[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
        offset += 2;
    }
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            open,
            0x0009_00A4, // FSCTL_SET_REPARSE_POINT
            buffer.as_ptr() as *const c_void,
            buffer.len() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    let err = if ok == 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        CloseHandle(open);
    }
    if let Some(err) = err {
        let _ = fs::remove_dir(link);
        return Err(err);
    }
    Ok(())
}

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

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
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
        [mode, base, tag, out] if mode == "long-path" => {
            let result = (|| -> std::io::Result<String> {
                let mut path = std::path::PathBuf::from(base);
                for index in 0..15usize {
                    path.push(format!("seg-{tag}-{index:02}-{}", "x".repeat(30)));
                }
                fs::create_dir_all(&path)?;
                let file = path.join("deep.txt");
                fs::write(&file, tag.as_str())?;
                let got = fs::read_to_string(&file)?;
                if got != tag.as_str() {
                    return Ok(format!("mismatch:{got}"));
                }
                fs::remove_file(&file)?;
                Ok(format!("ok:len={}", path.as_os_str().len()))
            })();
            fs::write(
                out,
                match result {
                    Ok(text) => text,
                    Err(e) => format!("err={}", e.raw_os_error().unwrap_or(-1)),
                },
            )
        }
        [mode, base, tag, count, out] if mode == "soak" => {
            let iterations = count.parse::<usize>().unwrap_or(0);
            let start = std::time::Instant::now();
            let result = (|| -> std::io::Result<String> {
                let dir = std::path::PathBuf::from(base);
                let a = dir.join(format!("soak-{tag}-a.txt"));
                let b = dir.join(format!("soak-{tag}-b.txt"));
                for index in 0..iterations {
                    let data = format!("{tag}-{index}");
                    fs::write(&a, &data)?;
                    let got = fs::read_to_string(&a)?;
                    if got != data {
                        return Ok(format!("mismatch-write:{got}"));
                    }
                    fs::rename(&a, &b)?;
                    let got = fs::read_to_string(&b)?;
                    if got != data {
                        return Ok(format!("mismatch-rename:{got}"));
                    }
                    fs::remove_file(&b)?;
                }
                Ok(format!("ok:{iterations}:{}", start.elapsed().as_millis()))
            })();
            fs::write(
                out,
                match result {
                    Ok(text) => text,
                    Err(e) => format!("err={}", e.raw_os_error().unwrap_or(-1)),
                },
            )
        }
        [mode, target, tag, out] if mode == "burst" => {
            let result = (|| -> Result<(), String> {
                let base = std::path::PathBuf::from(target);
                let tag_owned = tag.to_string();
                let mut workers = Vec::new();
                for tid in 0..5usize {
                    let dir = base.clone();
                    let worker_tag = tag_owned.clone();
                    workers.push(std::thread::spawn(move || -> Result<(), String> {
                        let unique = dir.join(format!("f-{worker_tag}-{tid}.txt"));
                        let shared = dir.join(format!("shared-{worker_tag}-{tid}.txt"));
                        for iter in 0..20usize {
                            let expect = format!("{worker_tag}-{tid}-{iter}");
                            fs::write(&unique, &expect).map_err(|e| {
                                format!("write-unique:{e:?}:{:?}", e.raw_os_error())
                            })?;
                            let got = fs::read_to_string(&unique)
                                .map_err(|e| format!("read-unique:{e:?}:{:?}", e.raw_os_error()))?;
                            if got != expect {
                                return Err(format!("unique-mismatch:{got}"));
                            }
                            fs::remove_file(&unique).map_err(|e| {
                                format!("delete-unique:{e:?}:{:?}", e.raw_os_error())
                            })?;
                            fs::write(&shared, &worker_tag).map_err(|e| {
                                format!("write-shared:{e:?}:{:?}", e.raw_os_error())
                            })?;
                            let got = fs::read_to_string(&shared)
                                .map_err(|e| format!("read-shared:{e:?}:{:?}", e.raw_os_error()))?;
                            if got != worker_tag {
                                return Err(format!("shared-mismatch:{got}"));
                            }
                        }
                        Ok(())
                    }));
                }
                for worker in workers {
                    match worker.join() {
                        Ok(Ok(())) => {}
                        Ok(Err(message)) => return Err(message),
                        Err(_) => return Err("worker-panicked".to_string()),
                    }
                }
                fs::write(base.join(format!("only-{tag}.txt")), tag)
                    .map_err(|e| format!("write-only:{e:?}:{:?}", e.raw_os_error()))?;
                fs::write(base.join("persist.txt"), tag)
                    .map_err(|e| format!("write-persist:{e:?}:{:?}", e.raw_os_error()))?;
                Ok(())
            })();
            let text = match result {
                Ok(()) => "ok".to_string(),
                Err(message) => format!("err:{message}"),
            };
            fs::write(out, text)
        }
        [mode, target, out] if mode == "sparse-allocated" => {
            let result = (|| -> std::io::Result<String> {
                let file = fs::File::open(target)?;
                let len = file.metadata()?.len();
                let input = [0i64.to_le_bytes(), (len.max(1) as i64).to_le_bytes()].concat();
                let mut output = vec![0u8; 16 * 1024];
                let mut returned = 0u32;
                let ok = unsafe {
                    DeviceIoControl(
                        file.as_raw_handle(),
                        0x0009_40CF, // FSCTL_QUERY_ALLOCATED_RANGES
                        input.as_ptr() as *const c_void,
                        input.len() as u32,
                        output.as_mut_ptr() as *mut c_void,
                        output.len() as u32,
                        &mut returned,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    return Ok(format!(
                        "err={}",
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    ));
                }
                let mut total = 0u64;
                let mut count = 0u32;
                let entries = returned as usize / 16;
                for index in 0..entries.min(output.len() / 16) {
                    let off = index * 16;
                    let start = i64::from_le_bytes(output[off..off + 8].try_into().unwrap());
                    let length = i64::from_le_bytes(output[off + 8..off + 16].try_into().unwrap());
                    if start < 0 || length <= 0 {
                        break;
                    }
                    total = total.saturating_add(length as u64);
                    count += 1;
                }
                Ok(format!("count={count} total={total} size={len}"))
            })();
            let text = match result {
                Ok(text) => text,
                Err(e) => format!("err={}", e.raw_os_error().unwrap_or(-1)),
            };
            fs::write(out, text)
        }
        [mode, target, out] if mode == "dacl" => {
            let path_w = to_wide(target);
            let mut owner = std::ptr::null_mut();
            let mut group = std::ptr::null_mut();
            let mut dacl = std::ptr::null_mut();
            let mut sacl = std::ptr::null_mut();
            let mut sd = std::ptr::null_mut();
            let rc = unsafe {
                GetNamedSecurityInfoW(
                    path_w.as_ptr(),
                    1, // SE_FILE_OBJECT
                    7, // OWNER | GROUP | DACL
                    &mut owner,
                    &mut group,
                    &mut dacl,
                    &mut sacl,
                    &mut sd,
                )
            };
            let text = if rc != 0 {
                format!("err={rc}")
            } else {
                let mut wide = std::ptr::null_mut();
                let mut len = 0u32;
                let ok = unsafe {
                    ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        sd, 1, // SDDL_REVISION_1
                        7, &mut wide, &mut len,
                    )
                };
                let text = if ok == 0 || wide.is_null() {
                    format!(
                        "err={}",
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    )
                } else {
                    let mut units = Vec::new();
                    let mut index = 0usize;
                    loop {
                        let unit = unsafe { *wide.add(index) };
                        if unit == 0 {
                            break;
                        }
                        units.push(unit);
                        index += 1;
                    }
                    String::from_utf16_lossy(&units)
                };
                if !wide.is_null() {
                    unsafe { LocalFree(wide as *mut c_void) };
                }
                unsafe { LocalFree(sd) };
                text
            };
            fs::write(out, text)
        }
        [mode, target, out] if mode == "attrs" => {
            let path_w = to_wide(target);
            let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
            fs::write(out, format!("{attrs:#x}"))
        }
        [mode, target, value, out] if mode == "set-attrs" => {
            let path_w = to_wide(target);
            let attrs = value
                .strip_prefix("0x")
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| value.parse::<u32>().ok());
            let text = match attrs {
                Some(attrs) => {
                    if unsafe { SetFileAttributesW(path_w.as_ptr(), attrs) } == 0 {
                        format!(
                            "err={}",
                            std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                        )
                    } else {
                        "ok".to_string()
                    }
                }
                None => "err=parse".to_string(),
            };
            fs::write(out, text)
        }
        [mode, target, out] if mode == "sparse-create" => {
            let result = match fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(target)
            {
                Ok(mut file) => {
                    let set = 1u8;
                    let mut returned = 0u32;
                    let ok = unsafe {
                        DeviceIoControl(
                            file.as_raw_handle(),
                            0x0009_00C4, // FSCTL_SET_SPARSE
                            &set as *const u8 as *const c_void,
                            1,
                            std::ptr::null_mut(),
                            0,
                            &mut returned,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok == 0 {
                        format!(
                            "err={}",
                            std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                        )
                    } else {
                        let written = file
                            .seek(SeekFrom::Start(1_048_576))
                            .and_then(|_| file.write_all(b"tail"))
                            .and_then(|_| file.seek(SeekFrom::Start(0)))
                            .and_then(|_| file.write_all(b"head"))
                            .and_then(|_| file.sync_all());
                        match written {
                            Ok(()) => {
                                let path_w = to_wide(target);
                                let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
                                format!("ok:sparse={}", u8::from((attrs & 0x200) != 0))
                            }
                            Err(e) => {
                                format!("werr={}", e.raw_os_error().unwrap_or(-1))
                            }
                        }
                    }
                }
                Err(e) => format!("oerr={}", e.raw_os_error().unwrap_or(-1)),
            };
            fs::write(out, result)
        }
        [mode, target, out] if mode == "sparse-check" => {
            let result = (|| -> std::io::Result<String> {
                let mut file = fs::File::open(target)?;
                let len = file.metadata()?.len();
                let mut first = [0u8; 4];
                file.read_exact(&mut first)?;
                let mut mid = [0u8; 4];
                file.seek(SeekFrom::Start(65_536))?;
                file.read_exact(&mut mid)?;
                let mut last = [0u8; 4];
                file.seek(SeekFrom::Start(len.saturating_sub(4)))?;
                file.read_exact(&mut last)?;
                let path_w = to_wide(target);
                let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
                Ok(format!(
                    "{}:{}:{}:{}:{}",
                    len,
                    hex_bytes(&first),
                    hex_bytes(&mid),
                    hex_bytes(&last),
                    u8::from((attrs & 0x200) != 0)
                ))
            })();
            let text = match result {
                Ok(value) => value,
                Err(e) => format!("err={}", e.raw_os_error().unwrap_or(-1)),
            };
            fs::write(out, text)
        }
        [mode, level, target, out] if mode == "oplock-legacy" => {
            let request_code = match level.as_str() {
                "l1" => 0x0009_0000u32,
                "batch" => 0x0009_0008u32,
                "filter" => 0x0009_005Cu32,
                _ => 0,
            };
            let result = (|| -> Result<(), String> {
                if request_code == 0 {
                    return Err("level".to_string());
                }
                let path_w = to_wide(target);
                let access = if level == "filter" {
                    0x80 | 0x0010_0000 // FILE_READ_ATTRIBUTES | SYNCHRONIZE
                } else {
                    0xC000_0000 // GENERIC_READ | GENERIC_WRITE
                };
                let handle = unsafe {
                    CreateFileW(
                        path_w.as_ptr(),
                        access,
                        7,
                        std::ptr::null(),
                        3,
                        0x4000_0000, // FILE_FLAG_OVERLAPPED
                        std::ptr::null_mut(),
                    )
                };
                if handle == (-1isize as *mut c_void) {
                    return Err(format!(
                        "open={}",
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    ));
                }
                let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
                let ack_event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
                if event.is_null() || ack_event.is_null() {
                    unsafe {
                        CloseHandle(event);
                        CloseHandle(ack_event);
                        CloseHandle(handle);
                    }
                    return Err("event".to_string());
                }
                let mut overlapped = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    event,
                };
                let mut returned = 0u32;
                let request = unsafe {
                    DeviceIoControl(
                        handle,
                        request_code,
                        std::ptr::null(),
                        0,
                        std::ptr::null_mut(),
                        0,
                        &mut returned,
                        &mut overlapped as *mut Overlapped as *mut c_void,
                    )
                };
                let request_error = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
                if request == 0 && request_error != 997 {
                    unsafe {
                        CloseHandle(event);
                        CloseHandle(ack_event);
                        CloseHandle(handle);
                    }
                    return Err(format!("oplock={request_error}"));
                }
                let target_owned = target.to_string();
                let trigger = std::thread::spawn(move || -> Result<(), String> {
                    let path_w = to_wide(&target_owned);
                    let trigger = unsafe {
                        CreateFileW(
                            path_w.as_ptr(),
                            0xC000_0000,
                            7,
                            std::ptr::null(),
                            3,
                            0,
                            std::ptr::null_mut(),
                        )
                    };
                    if trigger == (-1isize as *mut c_void) {
                        return Err(format!(
                            "trigger={}",
                            std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                        ));
                    }
                    unsafe { CloseHandle(trigger) };
                    Ok(())
                });
                let wait = unsafe { WaitForSingleObject(event, 3000) };
                if wait != 0 {
                    unsafe {
                        CloseHandle(event);
                        CloseHandle(ack_event);
                        CloseHandle(handle);
                    }
                    let _ = trigger.join();
                    return Err(format!("wait={wait}"));
                }
                if request == 0 {
                    let mut transferred = 0u32;
                    let _ = unsafe {
                        GetOverlappedResult(handle, &mut overlapped, &mut transferred, 0)
                    };
                }
                let mut ack_overlapped = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    event: ack_event,
                };
                let ack = unsafe {
                    DeviceIoControl(
                        handle,
                        0x0009_000C, // FSCTL_OPLOCK_BREAK_ACKNOWLEDGE
                        std::ptr::null(),
                        0,
                        std::ptr::null_mut(),
                        0,
                        &mut returned,
                        &mut ack_overlapped as *mut Overlapped as *mut c_void,
                    )
                };
                if ack == 0 {
                    let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
                    if error != 997 {
                        unsafe {
                            CloseHandle(event);
                            CloseHandle(ack_event);
                            CloseHandle(handle);
                        }
                        let _ = trigger.join();
                        return Err(format!("ack={error}"));
                    }
                }
                let trigger_result = trigger.join().map_err(|_| "trigger-panic".to_string())?;
                unsafe {
                    CloseHandle(event);
                    CloseHandle(ack_event);
                    CloseHandle(handle);
                }
                trigger_result
            })();
            fs::write(
                out,
                match result {
                    Ok(()) => "ok".to_string(),
                    Err(message) => format!("err:{message}"),
                },
            )
        }
        [mode, tag, out] if mode == "reg-burst" => {
            let result = (|| -> Result<(), String> {
                let path_w = to_wide(REG_KEY_PATH);
                let mut hkey = std::ptr::null_mut();
                let mut disp = 0u32;
                let rc = unsafe {
                    RegCreateKeyExW(
                        HKEY_LOCAL_MACHINE,
                        path_w.as_ptr(),
                        0,
                        std::ptr::null(),
                        0,
                        KEY_ALL_ACCESS,
                        std::ptr::null(),
                        &mut hkey,
                        &mut disp,
                    )
                };
                if rc != 0 {
                    return Err(format!("create={rc}"));
                }
                unsafe { RegCloseKey(hkey) };
                let tag_owned = tag.to_string();
                let mut workers = Vec::new();
                for tid in 0..4usize {
                    let worker_tag = tag_owned.clone();
                    workers.push(std::thread::spawn(move || -> Result<(), String> {
                        let key_w = to_wide(REG_KEY_PATH);
                        for iter in 0..15usize {
                            let mut h = std::ptr::null_mut();
                            let mut disp = 0u32;
                            let rc = unsafe {
                                RegCreateKeyExW(
                                    HKEY_LOCAL_MACHINE,
                                    key_w.as_ptr(),
                                    0,
                                    std::ptr::null(),
                                    0,
                                    KEY_ALL_ACCESS,
                                    std::ptr::null(),
                                    &mut h,
                                    &mut disp,
                                )
                            };
                            if rc != 0 {
                                return Err(format!("open={rc}"));
                            }
                            let name = format!("Val-{worker_tag}-{tid}");
                            let value = format!("{worker_tag}-{tid}-{iter}");
                            if unsafe { reg_set_sz(h, &name, &value) } != 0 {
                                unsafe { RegCloseKey(h) };
                                return Err("set".to_string());
                            }
                            let got = unsafe { reg_get_sz(h, &name) };
                            if got.as_deref() != Ok(value.as_str()) {
                                unsafe { RegCloseKey(h) };
                                return Err(format!("get={got:?}"));
                            }
                            let shared = format!("Shared-{worker_tag}");
                            if unsafe { reg_set_sz(h, &shared, &worker_tag) } != 0 {
                                unsafe { RegCloseKey(h) };
                                return Err("set-shared".to_string());
                            }
                            let got = unsafe { reg_get_sz(h, &shared) };
                            if got.as_deref() != Ok(worker_tag.as_str()) {
                                unsafe { RegCloseKey(h) };
                                return Err(format!("get-shared={got:?}"));
                            }
                            let sub_name = format!("Sub-{worker_tag}-{tid}");
                            let sub_w = to_wide(&sub_name);
                            let mut sub = std::ptr::null_mut();
                            let mut disp2 = 0u32;
                            let rc = unsafe {
                                RegCreateKeyExW(
                                    h,
                                    sub_w.as_ptr(),
                                    0,
                                    std::ptr::null(),
                                    0,
                                    KEY_ALL_ACCESS,
                                    std::ptr::null(),
                                    &mut sub,
                                    &mut disp2,
                                )
                            };
                            if rc != 0 {
                                unsafe { RegCloseKey(h) };
                                return Err(format!("sub-create={rc}"));
                            }
                            if unsafe { reg_set_sz(sub, "SubVal", &worker_tag) } != 0 {
                                unsafe {
                                    RegCloseKey(sub);
                                    RegCloseKey(h);
                                }
                                return Err("sub-set".to_string());
                            }
                            unsafe { RegCloseKey(sub) };
                            let rc = unsafe { RegDeleteKeyW(h, sub_w.as_ptr()) };
                            if rc != 0 {
                                unsafe { RegCloseKey(h) };
                                return Err(format!("sub-delete={rc}"));
                            }
                            let del_w = to_wide(&name);
                            let rc = unsafe { RegDeleteValueW(h, del_w.as_ptr()) };
                            if rc != 0 {
                                unsafe { RegCloseKey(h) };
                                return Err(format!("del={rc}"));
                            }
                            unsafe { RegCloseKey(h) };
                        }
                        Ok(())
                    }));
                }
                for worker in workers {
                    match worker.join() {
                        Ok(Ok(())) => {}
                        Ok(Err(message)) => return Err(message),
                        Err(_) => return Err("worker-panicked".to_string()),
                    }
                }
                let mut h = std::ptr::null_mut();
                let mut disp = 0u32;
                let rc = unsafe {
                    RegCreateKeyExW(
                        HKEY_LOCAL_MACHINE,
                        path_w.as_ptr(),
                        0,
                        std::ptr::null(),
                        0,
                        KEY_ALL_ACCESS,
                        std::ptr::null(),
                        &mut h,
                        &mut disp,
                    )
                };
                if rc != 0 {
                    return Err(format!("final-open={rc}"));
                }
                let rc = unsafe { reg_set_sz(h, "Persist", &tag_owned) };
                if rc != 0 {
                    unsafe { RegCloseKey(h) };
                    return Err(format!("persist={rc}"));
                }
                let only_name = format!("Only-{}", tag_owned);
                let rc = unsafe { reg_set_sz(h, &only_name, &tag_owned) };
                unsafe { RegCloseKey(h) };
                if rc != 0 {
                    return Err(format!("only={rc}"));
                }
                Ok(())
            })();
            fs::write(
                out,
                match result {
                    Ok(()) => "ok".to_string(),
                    Err(message) => format!("err:{message}"),
                },
            )
        }
        [mode, name, out] if mode == "reg-get" => {
            let text = match reg_open_root(KEY_READ) {
                Ok(h) => {
                    let result = unsafe { reg_get_sz(h, name) };
                    unsafe { RegCloseKey(h) };
                    match result {
                        Ok(value) => value,
                        Err(rc) => format!("err={rc}"),
                    }
                }
                Err(rc) => format!("err={rc}"),
            };
            fs::write(out, text)
        }
        [mode, name, value, out] if mode == "reg-set" => {
            let result = (|| -> Result<(), i32> {
                let path_w = to_wide(REG_KEY_PATH);
                let mut h = std::ptr::null_mut();
                let mut disp = 0u32;
                let rc = unsafe {
                    RegCreateKeyExW(
                        HKEY_LOCAL_MACHINE,
                        path_w.as_ptr(),
                        0,
                        std::ptr::null(),
                        0,
                        KEY_ALL_ACCESS,
                        std::ptr::null(),
                        &mut h,
                        &mut disp,
                    )
                };
                if rc != 0 {
                    return Err(rc);
                }
                let rc = unsafe { reg_set_sz(h, name, value) };
                unsafe { RegCloseKey(h) };
                if rc != 0 { Err(rc) } else { Ok(()) }
            })();
            let text = match result {
                Ok(()) => "ok".to_string(),
                Err(rc) => format!("err={rc}"),
            };
            fs::write(out, text)
        }
        [mode, out] if mode == "reg-enum" => {
            let mut lines = Vec::new();
            let text = match reg_open_root(KEY_READ) {
                Ok(h) => {
                    let mut rc = 0i32;
                    for index in 0..256u32 {
                        let mut name = [0u16; 256];
                        let mut name_len = 256u32;
                        let mut typ = 0u32;
                        let mut data = [0u8; 2048];
                        let mut data_len = 2048u32;
                        let result = unsafe {
                            RegEnumValueW(
                                h,
                                index,
                                name.as_mut_ptr(),
                                &mut name_len,
                                std::ptr::null_mut(),
                                &mut typ,
                                data.as_mut_ptr(),
                                &mut data_len,
                            )
                        };
                        if result == 259 {
                            break;
                        }
                        if result != 0 {
                            rc = result;
                            break;
                        }
                        let value_name = String::from_utf16_lossy(&name[..name_len as usize]);
                        let label = if value_name.is_empty() {
                            "(Default)".to_string()
                        } else {
                            value_name
                        };
                        let value = if typ == REG_SZ {
                            let units = (data_len as usize / 2).min(1024);
                            let wide: Vec<u16> = data[..units * 2]
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .map(|pair| u16::from_le_bytes(*pair))
                                .collect();
                            let mut text = String::from_utf16_lossy(&wide);
                            while text.ends_with('\0') {
                                text.pop();
                            }
                            text
                        } else {
                            format!("type={typ}")
                        };
                        lines.push(format!("{label}={value}"));
                    }
                    unsafe { RegCloseKey(h) };
                    if rc != 0 {
                        format!("err={rc}")
                    } else {
                        lines.join("\n")
                    }
                }
                Err(rc) => format!("err={rc}"),
            };
            fs::write(out, text)
        }
        [mode, exe, target, out] if mode == "spawn-child-write" => {
            let text = match std::process::Command::new(exe)
                .arg("write")
                .arg(target)
                .arg("child-ok")
                .output()
            {
                Ok(output) if output.status.success() => "ok".to_string(),
                Ok(output) => format!("exit={}", output.status.code().unwrap_or(-1)),
                Err(e) => format!("err={}", e.raw_os_error().unwrap_or(-1)),
            };
            fs::write(out, text)
        }
        [mode, target, out] if mode == "oplock-l2" => {
            let result = (|| -> Result<(), String> {
                let path_w = to_wide(target);
                let handle = unsafe {
                    CreateFileW(
                        path_w.as_ptr(),
                        0xC000_0000, // GENERIC_READ | GENERIC_WRITE
                        7,
                        std::ptr::null(),
                        3,           // OPEN_EXISTING
                        0x4000_0000, // FILE_FLAG_OVERLAPPED
                        std::ptr::null_mut(),
                    )
                };
                if handle == (-1isize as *mut c_void) {
                    return Err(format!(
                        "open={}",
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    ));
                }
                let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
                if event.is_null() {
                    unsafe { CloseHandle(handle) };
                    return Err(format!(
                        "event={}",
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    ));
                }
                let mut overlapped = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    event,
                };
                let mut returned = 0u32;
                let request = unsafe {
                    DeviceIoControl(
                        handle,
                        0x0009_0004, // FSCTL_REQUEST_OPLOCK_LEVEL_2
                        std::ptr::null(),
                        0,
                        std::ptr::null_mut(),
                        0,
                        &mut returned,
                        &mut overlapped as *mut Overlapped as *mut c_void,
                    )
                };
                let request_error = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
                if request == 0 && request_error != 997 {
                    unsafe {
                        CloseHandle(event);
                        CloseHandle(handle);
                    }
                    return Err(format!("oplock={request_error}"));
                }
                if request != 0 {
                    unsafe {
                        CloseHandle(event);
                        CloseHandle(handle);
                    }
                    return Ok(());
                }
                let mut writer = fs::OpenOptions::new()
                    .write(true)
                    .open(target)
                    .map_err(|e| format!("writer-open={:?}", e.raw_os_error().unwrap_or(-1)))?;
                let write_result = writer
                    .write_all(b"x")
                    .map_err(|e| format!("writer-write={:?}", e.raw_os_error().unwrap_or(-1)));
                drop(writer);
                if let Err(error) = write_result {
                    unsafe {
                        CloseHandle(event);
                        CloseHandle(handle);
                    }
                    return Err(error);
                }
                let wait = unsafe { WaitForSingleObject(event, 3000) };
                let mut transferred = 0u32;
                let _ =
                    unsafe { GetOverlappedResult(handle, &mut overlapped, &mut transferred, 0) };
                unsafe {
                    CloseHandle(event);
                    CloseHandle(handle);
                }
                if wait != 0 {
                    return Err(format!("wait={wait}"));
                }
                Ok(())
            })();
            fs::write(
                out,
                match result {
                    Ok(()) => "ok".to_string(),
                    Err(message) => format!("err:{message}"),
                },
            )
        }
        [mode, target, value, out] if mode == "open-write" => {
            let result = match fs::OpenOptions::new().write(true).open(target) {
                Ok(mut file) => match file
                    .write_all(value.as_bytes())
                    .and_then(|_| file.sync_all())
                {
                    Ok(()) => "ok".to_string(),
                    Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
                },
                Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
            };
            fs::write(out, result)
        }
        [mode, target, value, out] if mode == "create-write" => {
            let result = match fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(target)
            {
                Ok(mut file) => match file
                    .write_all(value.as_bytes())
                    .and_then(|_| file.sync_all())
                {
                    Ok(()) => "ok".to_string(),
                    Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
                },
                Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
            };
            fs::write(out, result)
        }
        [mode, target, value, out] if mode == "txf-create-write" => {
            let invalid = -1isize as *mut c_void;
            let transaction = unsafe {
                CreateTransaction(
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            let result = if transaction.is_null() || transaction == invalid {
                format!(
                    "txerr={}",
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                )
            } else {
                let path_w = to_wide(target);
                let handle = unsafe {
                    CreateFileTransactedW(
                        path_w.as_ptr(),
                        0x4000_0000, // GENERIC_WRITE
                        7,
                        std::ptr::null(),
                        2, // CREATE_ALWAYS
                        0x80,
                        std::ptr::null_mut(),
                        transaction,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                let result = if handle.is_null() || handle == invalid {
                    unsafe {
                        RollbackTransaction(transaction);
                    }
                    format!(
                        "err={}",
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    )
                } else {
                    let mut written = 0u32;
                    let write_ok = unsafe {
                        WriteFile(
                            handle,
                            value.as_ptr() as *const c_void,
                            value.len() as u32,
                            &mut written,
                            std::ptr::null_mut(),
                        )
                    };
                    let write_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
                    unsafe {
                        CloseHandle(handle);
                    }
                    if write_ok == 0 {
                        unsafe {
                            RollbackTransaction(transaction);
                        }
                        format!("werr={write_err}")
                    } else if unsafe { CommitTransaction(transaction) } == 0 {
                        format!(
                            "cerr={}",
                            std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                        )
                    } else {
                        "ok".to_string()
                    }
                };
                unsafe {
                    CloseHandle(transaction);
                }
                result
            };
            fs::write(out, result)
        }
        [mode, target, value, out] if mode == "mmap-write" => {
            let path_w = to_wide(target);
            let handle = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    0xC000_0000, // GENERIC_READ | GENERIC_WRITE
                    7,
                    std::ptr::null(),
                    3, // OPEN_EXISTING
                    0x80,
                    std::ptr::null_mut(),
                )
            };
            let result = if handle == (-1isize as *mut c_void) {
                let e = std::io::Error::last_os_error();
                format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1))
            } else {
                let mapping = unsafe {
                    CreateFileMappingW(
                        handle,
                        std::ptr::null(),
                        0x04, // PAGE_READWRITE
                        0,
                        0,
                        std::ptr::null(),
                    )
                };
                if mapping.is_null() {
                    let e = std::io::Error::last_os_error();
                    unsafe { CloseHandle(handle) };
                    format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1))
                } else {
                    let view = unsafe {
                        MapViewOfFile(mapping, 0x02, 0, 0, value.len()) // FILE_MAP_WRITE
                    };
                    let result = if view.is_null() {
                        let e = std::io::Error::last_os_error();
                        format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1))
                    } else {
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                value.as_ptr(),
                                view as *mut u8,
                                value.len(),
                            );
                            FlushViewOfFile(view, value.len());
                            UnmapViewOfFile(view);
                        }
                        "ok".to_string()
                    };
                    unsafe {
                        CloseHandle(mapping);
                        CloseHandle(handle);
                    }
                    result
                }
            };
            fs::write(out, result)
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
        [mode, link, target, out] if mode == "junction" => {
            let result = match create_junction(link, target) {
                Ok(()) => "ok".to_string(),
                Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
            };
            fs::write(out, result)
        }
        [mode, target, out] if mode == "mtime-to" => {
            let secs = fs::metadata(target)
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(|time| {
                    time.duration_since(std::time::UNIX_EPOCH)
                        .ok()
                        .map(|d| d.as_secs().to_string())
                });
            fs::write(out, secs.unwrap_or_else(|| "err".to_string()))
        }
        [mode, link, target, out] if mode == "hardlink" => {
            let result = match fs::hard_link(target, link) {
                Ok(()) => "ok".to_string(),
                Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
            };
            fs::write(out, result)
        }
        [mode, target, out] if mode == "hold-delete-list" => {
            let path_w = to_wide(target);
            let handle = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    0x0001_0000, // DELETE
                    7,
                    std::ptr::null(),
                    3,
                    0x0200_0000, // FILE_FLAG_BACKUP_SEMANTICS
                    std::ptr::null_mut(),
                )
            };
            let result = if handle == (-1isize as *mut c_void) {
                let e = std::io::Error::last_os_error();
                format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1))
            } else {
                let result = match fs::read_dir(target) {
                    Ok(entries) => {
                        let mut names: Vec<String> = entries
                            .filter_map(|entry| entry.ok())
                            .map(|entry| entry.file_name().to_string_lossy().into_owned())
                            .collect();
                        names.sort();
                        names.join(",")
                    }
                    Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
                };
                unsafe { CloseHandle(handle) };
                result
            };
            fs::write(out, result)
        }
        [mode, target, value, out] if mode == "hold-delete-write" => {
            let path_w = to_wide(target);
            let handle = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    0x0001_0000, // DELETE
                    7,
                    std::ptr::null(),
                    3,
                    0x80,
                    std::ptr::null_mut(),
                )
            };
            let result = if handle == (-1isize as *mut c_void) {
                let e = std::io::Error::last_os_error();
                format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1))
            } else {
                let result = match fs::OpenOptions::new().write(true).open(target) {
                    Ok(mut file) => match file
                        .write_all(value.as_bytes())
                        .and_then(|_| file.sync_all())
                    {
                        Ok(()) => "ok".to_string(),
                        Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
                    },
                    Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
                };
                unsafe { CloseHandle(handle) };
                result
            };
            fs::write(out, result)
        }
        [mode, target, out] if mode == "hold-delete-read" => {
            let path_w = to_wide(target);
            let handle = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    0x0001_0000, // DELETE
                    7,
                    std::ptr::null(),
                    3,
                    0x80, // FILE_ATTRIBUTE_NORMAL
                    std::ptr::null_mut(),
                )
            };
            let result = if handle == (-1isize as *mut c_void) {
                let e = std::io::Error::last_os_error();
                format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1))
            } else {
                let text = match fs::read_to_string(target) {
                    Ok(text) => text,
                    Err(e) => format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
                };
                unsafe { CloseHandle(handle) };
                text
            };
            fs::write(out, result)
        }
        [mode, target, out] if mode == "open-delete" => {
            let path_w = to_wide(target);
            let handle = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    0x0001_0000, // DELETE
                    0,           // no sharing
                    std::ptr::null(),
                    3,    // OPEN_EXISTING
                    0x80, // FILE_ATTRIBUTE_NORMAL
                    std::ptr::null_mut(),
                )
            };
            let result = if handle == (-1isize as *mut c_void) {
                let e = std::io::Error::last_os_error();
                format!("err:{:?}:{}", e.kind(), e.raw_os_error().unwrap_or(-1))
            } else {
                unsafe { CloseHandle(handle) };
                "ok".to_string()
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
        [mode, icmp_type, target, out] if mode == "icmp-raw" => {
            let typ = icmp_type.parse::<u8>().unwrap_or(0);
            fs::write(out, send_raw_icmp_v4(typ, target))
        }
        [mode, target, out] if mode == "ping-v4" => fs::write(
            out,
            if ping_v4(target, 600) {
                "ok"
            } else {
                "blocked"
            },
        ),
        [mode, target, out] if mode == "ping-v6" => fs::write(
            out,
            if ping_v6(target, 600) {
                "ok"
            } else {
                "blocked"
            },
        ),
        [mode, target, port, out] if mode == "tcp-v4" => {
            let ip = Ipv4Addr::from_str(target).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad address")
            })?;
            let port: u16 = port
                .parse()
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad port"))?;
            let addr = SocketAddr::from((ip, port));
            let ok = TcpStream::connect_timeout(&addr, Duration::from_millis(600)).is_ok();
            fs::write(out, if ok { "ok" } else { "blocked" })
        }
        [mode, target, port, out] if mode == "udp-v4" => {
            let ip = Ipv4Addr::from_str(target).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad address")
            })?;
            let port: u16 = port
                .parse()
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad port"))?;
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
