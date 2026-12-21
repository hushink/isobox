//! Production `HelperClient`: runs `isobox-helper.exe` elevated via UAC and
//! exchanges one request/response over a current-user-only named pipe.

use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, WaitForSingleObject};
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::PCWSTR;

use crate::helper::{
    HELPER_PATH_ENV, HelperClient, HelperCommand, HelperError, HelperProtocolError, HelperRequest,
    HelperResponse, resolve_helper_path,
};
use crate::id::BoxId;
use crate::platform::{PlatformError, crypto, pipe};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LINE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    /// Request elevation via the UAC "runas" verb.
    Elevate,
    /// Run the helper as-is (tests / already-elevated hosts).
    Direct,
}

pub struct ElevatedHelper {
    helper_path: PathBuf,
    mode: LaunchMode,
}

impl ElevatedHelper {
    pub fn new(helper_path: PathBuf, mode: LaunchMode) -> Self {
        ElevatedHelper { helper_path, mode }
    }

    /// Resolve the helper via `ISOBOX_HELPER` or as a sibling of `host_exe`.
    pub fn from_host_exe(host_exe: &Path, mode: LaunchMode) -> Result<Self, HelperError> {
        let env_override = std::env::var_os(HELPER_PATH_ENV);
        let helper_path = resolve_helper_path(env_override.as_deref(), host_exe)?;
        Ok(ElevatedHelper { helper_path, mode })
    }

    pub fn helper_path(&self) -> &Path {
        &self.helper_path
    }
}

impl HelperClient for ElevatedHelper {
    fn execute(&self, command: HelperCommand) -> Result<(), HelperError> {
        if self.mode == LaunchMode::Elevate {
            check_helper_path_safe(&self.helper_path)?;
        }
        let nonce = crypto::generate_nonce()?;
        let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
        // Spawn first: the helper retries connecting until the server pipe exists.
        let spawned = match self.mode {
            LaunchMode::Direct => Spawned::Std(spawn_direct(&self.helper_path, &pipe_name)?),
            LaunchMode::Elevate => {
                Spawned::Elevated(spawn_elevated(&self.helper_path, &pipe_name)?)
            }
        };
        let mut conn = match pipe::listen_once(&pipe_name, CONNECT_TIMEOUT) {
            Ok(conn) => conn,
            Err(e) => {
                spawned.reap();
                return Err(e.into());
            }
        };
        let result = (|| -> Result<HelperResponse, HelperError> {
            let request = HelperRequest::new(nonce.clone(), command);
            let text = request.to_line().map_err(HelperProtocolError::from)?;
            conn.write_line(&text)?;
            let line = conn.read_line(MAX_LINE)?;
            Ok(HelperResponse::from_line(&line, &nonce)?)
        })();
        spawned.reap();
        match result? {
            HelperResponse::Ok { .. } => Ok(()),
            HelperResponse::Err { message, .. } => Err(HelperError::Rejected(message)),
        }
    }
}

enum Spawned {
    Std(Child),
    Elevated(HANDLE),
}

impl Spawned {
    fn reap(self) {
        match self {
            Spawned::Std(mut child) => {
                let _ = child.wait();
            }
            Spawned::Elevated(handle) => unsafe {
                // Wait briefly for the helper to exit, then close our handle.
                let _ = WaitForSingleObject(handle, 5000);
                let _ = CloseHandle(handle);
            },
        }
    }
}

fn spawn_direct(helper: &Path, pipe_name: &str) -> Result<Child, HelperError> {
    Command::new(helper)
        .arg("--pipe")
        .arg(pipe_name)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| HelperError::Platform(PlatformError::Io(e)))
}

fn spawn_elevated(helper: &Path, pipe_name: &str) -> Result<HANDLE, HelperError> {
    let file_w = to_wide(&helper.to_string_lossy());
    let verb_w = to_wide("runas");
    let params = format!("--pipe \"{pipe_name}\"");
    let params_w = to_wide(&params);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    unsafe {
        ShellExecuteExW(&mut info).map_err(|e| HelperError::Platform(PlatformError::Windows(e)))?;
    }
    if info.hProcess.is_invalid() {
        return Err(HelperError::Platform(PlatformError::Io(
            std::io::Error::other("elevated helper process handle missing"),
        )));
    }
    Ok(info.hProcess)
}

/// Refuse to elevate a helper that the current (non-elevated) user could
/// replace: the file and its directory must not be writable.
pub fn check_helper_path_safe(helper_path: &Path) -> Result<(), HelperError> {
    if !helper_path.is_file() {
        return Err(HelperError::Platform(PlatformError::Io(
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("helper not found: {}", helper_path.display()),
            ),
        )));
    }
    if is_process_elevated()? {
        return Ok(());
    }
    let parent = helper_path
        .parent()
        .ok_or_else(|| HelperError::UnsafePath(helper_path.to_path_buf()))?;
    if dir_writable_by_current_user(parent)? || file_writable_by_current_user(helper_path)? {
        return Err(HelperError::UnsafePath(helper_path.to_path_buf()));
    }
    Ok(())
}

pub fn is_process_elevated() -> Result<bool, PlatformError> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        let result = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        let _ = CloseHandle(token);
        result?;
        Ok(elevation.TokenIsElevated != 0)
    }
}

fn dir_writable_by_current_user(dir: &Path) -> Result<bool, PlatformError> {
    let probe = dir.join(format!(".isobox-probe-{}", BoxId::generate()));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(false),
        Err(e) => Err(PlatformError::Io(e)),
    }
}

fn file_writable_by_current_user(file: &Path) -> Result<bool, PlatformError> {
    match fs::OpenOptions::new().write(true).open(file) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(false),
        Err(e) => Err(PlatformError::Io(e)),
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
