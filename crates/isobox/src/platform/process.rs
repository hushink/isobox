use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::path::PathBuf;

use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessHandleCount, GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
    PROCESS_TERMINATE, PROCESS_VM_READ, QueryFullProcessImageNameW, TerminateProcess,
};
use windows::core::PWSTR;

use super::PlatformError;

pub fn exe_path(pid: u32) -> Option<PathBuf> {
    let process = open(pid).ok()?;
    let path = image_path(process);
    close(process);
    path
}

pub(crate) fn parent_pid(pid: u32) -> Option<u32> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = None;
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                if entry.th32ProcessID == pid {
                    found = Some(entry.th32ParentProcessID);
                    break;
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        found
    }
}

pub(crate) fn open(pid: u32) -> Result<HANDLE, PlatformError> {
    unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).map_err(PlatformError::Windows)
    }
}

pub(crate) fn image_path(process: HANDLE) -> Option<PathBuf> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .ok()?;
    }
    Some(PathBuf::from(String::from_utf16_lossy(
        &buf[..len as usize],
    )))
}

pub(crate) fn exit_code(process: HANDLE) -> Option<u32> {
    let mut code = 0u32;
    unsafe {
        GetExitCodeProcess(process, &mut code).ok()?;
    }
    Some(code)
}

pub(crate) fn close(handle: HANDLE) {
    unsafe {
        let _ = CloseHandle(handle);
    }
}

pub fn terminate_process(pid: u32) -> Result<(), PlatformError> {
    let process = unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )?
    };
    let result = terminate_handle(process);
    close(process);
    result
}

pub fn suspend_process(pid: u32) -> Result<(), PlatformError> {
    let process = unsafe {
        OpenProcess(
            PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )?
    };
    let result = suspend_handle(process);
    close(process);
    result
}

pub fn resume_process(pid: u32) -> Result<(), PlatformError> {
    let process = unsafe {
        OpenProcess(
            PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )?
    };
    let result = resume_handle(process);
    close(process);
    result
}

pub(crate) fn terminate_handle(process: HANDLE) -> Result<(), PlatformError> {
    unsafe { TerminateProcess(process, 1)? };
    Ok(())
}

pub(crate) fn suspend_handle(process: HANDLE) -> Result<(), PlatformError> {
    check_ntstatus(unsafe { NtSuspendProcess(process.0) })
}

pub(crate) fn resume_handle(process: HANDLE) -> Result<(), PlatformError> {
    check_ntstatus(unsafe { NtResumeProcess(process.0) })
}

fn check_ntstatus(status: i32) -> Result<(), PlatformError> {
    if status >= 0 {
        Ok(())
    } else {
        Err(PlatformError::Io(std::io::Error::other(format!(
            "NTSTATUS 0x{status:08x}"
        ))))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessDetails {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: Option<PathBuf>,
    pub command_line: Option<String>,
    pub started_at_ms: Option<u64>,
    pub thread_count: u32,
    pub handle_count: Option<u32>,
    pub cpu_time_ms: Option<u64>,
    pub working_set_bytes: Option<u64>,
    pub private_bytes: Option<u64>,
}

struct ToolhelpEntry {
    ppid: u32,
    thread_count: u32,
    name: String,
}

fn toolhelp_entries() -> HashMap<u32, ToolhelpEntry> {
    let mut entries = HashMap::new();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return entries;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                entries.insert(
                    entry.th32ProcessID,
                    ToolhelpEntry {
                        ppid: entry.th32ParentProcessID,
                        thread_count: entry.cntThreads,
                        name: String::from_utf16_lossy(&entry.szExeFile[..len]),
                    },
                );
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    entries
}

pub(crate) fn query_processes(pids: &[u32]) -> Vec<ProcessDetails> {
    let entries = toolhelp_entries();
    let mut unique: Vec<u32> = pids.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let mut out = Vec::new();
    for pid in unique {
        let Some(entry) = entries.get(&pid) else {
            continue;
        };
        let mut exe_path = None;
        let mut command_line = None;
        let mut started_at_ms = None;
        let mut handle_count = None;
        let mut cpu_time_ms = None;
        let mut working_set_bytes = None;
        let mut private_bytes = None;
        if let Ok(handle) = open(pid) {
            exe_path = image_path(handle);
            command_line = process_command_line(handle);
            let (mut creation, mut exit, mut kernel, mut user) = (
                FILETIME::default(),
                FILETIME::default(),
                FILETIME::default(),
                FILETIME::default(),
            );
            if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }
                .is_ok()
            {
                started_at_ms = filetime_to_unix_ms(creation);
                cpu_time_ms =
                    Some(filetime_duration_ms(kernel).saturating_add(filetime_duration_ms(user)));
            }
            let mut count = 0u32;
            if unsafe { GetProcessHandleCount(handle, &mut count) }.is_ok() {
                handle_count = Some(count);
            }
            if let Some((working_set, private)) = process_memory(handle, pid) {
                working_set_bytes = Some(working_set);
                private_bytes = Some(private);
            }
            close(handle);
        }
        out.push(ProcessDetails {
            pid,
            ppid: entry.ppid,
            name: entry.name.clone(),
            exe_path,
            command_line,
            started_at_ms,
            thread_count: entry.thread_count,
            handle_count,
            cpu_time_ms,
            working_set_bytes,
            private_bytes,
        });
    }
    out
}

fn process_memory(handle: HANDLE, pid: u32) -> Option<(u64, u64)> {
    if let Some(memory) = unsafe { read_memory_counters(handle) } {
        return Some(memory);
    }
    let full =
        unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid).ok()? };
    let memory = unsafe { read_memory_counters(full) };
    close(full);
    memory
}

unsafe fn read_memory_counters(handle: HANDLE) -> Option<(u64, u64)> {
    let mut counters = PROCESS_MEMORY_COUNTERS_EX::default();
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            handle,
            (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        )
    };
    if ok.as_bool() {
        Some((counters.WorkingSetSize as u64, counters.PrivateUsage as u64))
    } else {
        None
    }
}

fn filetime_ticks(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn filetime_to_unix_ms(ft: FILETIME) -> Option<u64> {
    const UNIX_EPOCH_AS_FILETIME: u64 = 116_444_736_000_000_000;
    let ticks = filetime_ticks(ft);
    if ticks < UNIX_EPOCH_AS_FILETIME {
        return None;
    }
    Some((ticks - UNIX_EPOCH_AS_FILETIME) / 10_000)
}

fn filetime_duration_ms(ft: FILETIME) -> u64 {
    filetime_ticks(ft) / 10_000
}

#[repr(C)]
struct UnicodeStringRaw {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: *mut c_void,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn NtSuspendProcess(process_handle: *mut c_void) -> i32;
    fn NtResumeProcess(process_handle: *mut c_void) -> i32;
}

fn process_command_line(handle: HANDLE) -> Option<String> {
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const MAX_COMMAND_LINE_BYTES: u32 = 128 * 1024;
    unsafe {
        let mut needed = 0u32;
        let status = NtQueryInformationProcess(
            handle.0,
            PROCESS_COMMAND_LINE_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
        if status >= 0 || needed == 0 || needed > MAX_COMMAND_LINE_BYTES {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let status = NtQueryInformationProcess(
            handle.0,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        );
        if status < 0
            || (needed as usize) < size_of::<UnicodeStringRaw>()
            || needed as usize > buf.len()
        {
            return None;
        }
        let info = std::ptr::read_unaligned(buf.as_ptr().cast::<UnicodeStringRaw>());
        let byte_len = info.length as usize;
        if byte_len == 0 || !byte_len.is_multiple_of(2) {
            return None;
        }
        let base = buf.as_ptr() as usize;
        let start = info.buffer as usize;
        if start < base
            || !start.is_multiple_of(2)
            || start.checked_add(byte_len)? > base + buf.len()
        {
            return None;
        }
        let units = std::slice::from_raw_parts(info.buffer, byte_len / 2);
        Some(String::from_utf16_lossy(units))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn query_process_reports_live_metrics_and_command_line() {
        let child = Command::new("cmd.exe")
            .args(["/C", "ping", "-n", "30", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let _guard = ChildGuard(child);
        let deadline = Instant::now() + Duration::from_secs(5);
        let details = loop {
            if let Some(d) = query_processes(&[pid]).into_iter().next()
                && d.command_line
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains("ping"))
                && d.working_set_bytes.is_some_and(|v| v > 0)
            {
                break d;
            }
            assert!(
                Instant::now() < deadline,
                "process details never became available"
            );
            std::thread::sleep(Duration::from_millis(25));
        };

        assert_eq!(details.pid, pid);
        assert_eq!(details.ppid, std::process::id());
        assert_eq!(details.name.to_ascii_lowercase(), "cmd.exe");
        assert!(details.exe_path.as_ref().is_some_and(|p| {
            p.to_string_lossy()
                .to_ascii_lowercase()
                .ends_with("cmd.exe")
        }));
        assert!(
            details
                .command_line
                .as_deref()
                .unwrap()
                .to_ascii_lowercase()
                .contains("ping")
        );
        assert!(details.thread_count >= 1);
        assert!(details.handle_count.unwrap_or(0) > 0);
        assert!(details.working_set_bytes.unwrap_or(0) > 0);
        assert!(details.private_bytes.unwrap_or(0) > 0);
        assert!(details.started_at_ms.unwrap_or(0) > 0);
        assert!(details.cpu_time_ms.is_some());
    }

    #[test]
    fn query_missing_pid_returns_none() {
        assert!(query_processes(&[u32::MAX]).is_empty());
    }
}
