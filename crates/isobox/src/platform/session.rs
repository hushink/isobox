use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::RawHandle;
use std::path::PathBuf;

use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessWithLogonW, GetExitCodeProcess, LOGON_WITH_PROFILE,
    PROCESS_INFORMATION, STARTUPINFOW, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

use super::PlatformError;

/// Launch a program as another (sandbox) user with its profile loaded.
pub struct SpawnSpec {
    pub username: String,
    pub password: String,
    pub exe_path: PathBuf,
    pub args: String,
    pub cwd: Option<PathBuf>,
    /// UTF-16 environment block from `platform::env::encode_env_block`.
    pub env_block: Option<Vec<u16>>,
}

/// Owned handle of a spawned process.
pub struct Process {
    process: HANDLE,
    pid: u32,
}

// Kernel process handles are thread-safe.
unsafe impl Send for Process {}
unsafe impl Sync for Process {}

impl Process {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn raw_handle(&self) -> RawHandle {
        self.process.0 as RawHandle
    }

    pub fn exit_code(&self) -> Result<u32, PlatformError> {
        let mut code = 0u32;
        unsafe {
            GetExitCodeProcess(self.process, &mut code)?;
        }
        Ok(code)
    }

    /// Wait for the process to exit; true if it exited within `timeout_ms`.
    pub fn wait(&self, timeout_ms: u32) -> bool {
        unsafe { WaitForSingleObject(self.process, timeout_ms) == WAIT_OBJECT_0 }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.process);
        }
    }
}

pub fn spawn_with_logon(spec: &SpawnSpec) -> Result<Process, PlatformError> {
    let user_w = to_wide(&spec.username);
    let pass_w = to_wide(&spec.password);
    let exe_w = to_wide(&spec.exe_path.to_string_lossy());
    let mut cmdline = to_wide(&format!("\"{}\" {}", spec.exe_path.display(), spec.args));
    let cwd_w = spec.cwd.as_ref().map(|p| to_wide(&p.to_string_lossy()));
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    let env_ptr = spec
        .env_block
        .as_ref()
        .map(|block| block.as_ptr() as *const c_void);
    let cwd_ptr = cwd_w
        .as_ref()
        .map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()));
    unsafe {
        CreateProcessWithLogonW(
            PCWSTR(user_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR(pass_w.as_ptr()),
            LOGON_WITH_PROFILE,
            PCWSTR(exe_w.as_ptr()),
            Some(PWSTR(cmdline.as_mut_ptr())),
            CREATE_UNICODE_ENVIRONMENT,
            env_ptr,
            cwd_ptr,
            &startup,
            &mut info,
        )?;
        let _ = CloseHandle(info.hThread);
    }
    Ok(Process {
        process: info.hProcess,
        pid: info.dwProcessId,
    })
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
