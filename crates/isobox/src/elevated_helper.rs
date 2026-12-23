//! Production `HelperClient`: runs `isobox-helper.exe` elevated via UAC and
//! exchanges one request/response over a current-user-only named pipe.

use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetTokenInformation, PSECURITY_DESCRIPTOR,
    PSID, SID_AND_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS,
    TOKEN_LINKED_TOKEN, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenGroups, TokenLinkedToken,
    TokenUser,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, WaitForSingleObject};
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::PCWSTR;

use crate::dns_policy::DnsPolicy;
use crate::helper::{
    DnsPolicyRequest, HELPER_PATH_ENV, HelperClient, HelperCommand, HelperError,
    HelperProtocolError, HelperRequest, HelperResponse, InboundRulesRequest, NetworkRulesRequest,
    ProcessAction, ProcessControlRequest, ProcessListControlRequest, ProxyPolicyRequest,
    VerifyProcessRequest, resolve_helper_path,
};
use crate::id::BoxId;
use crate::inbound_rules::InboundRuleSet;
use crate::net_rules::NetworkRuleSet;
use crate::platform::{PlatformError, crypto, pipe};
use crate::proxy::ProxyPolicy;
use crate::signature::ProcessSignature;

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

impl ElevatedHelper {
    fn check_elevation_path(&self) -> Result<(), HelperError> {
        if self.mode == LaunchMode::Elevate {
            if is_process_elevated()? {
                // Already elevated: writability of the helper path does not
                // cross a new privilege boundary, but the file must exist.
                ensure_helper_exists(&self.helper_path)?;
            } else {
                check_helper_path_safe(&self.helper_path)?;
            }
        }
        Ok(())
    }

    fn run_driver_command(&self, extra_arg: &str) -> Result<(), HelperError> {
        self.check_elevation_path()?;
        let nonce = crypto::generate_nonce()?;
        let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
        let spawned = match self.mode {
            LaunchMode::Direct => Spawned::Std(spawn_direct(
                &self.helper_path,
                &pipe_name,
                Some(extra_arg),
            )?),
            LaunchMode::Elevate => Spawned::Elevated(spawn_elevated(
                &self.helper_path,
                &pipe_name,
                Some(extra_arg),
            )?),
        };
        let mut conn = match pipe::listen_once(&pipe_name, CONNECT_TIMEOUT) {
            Ok(conn) => conn,
            Err(e) => {
                spawned.reap();
                return Err(e.into());
            }
        };
        let result = (|| -> Result<(), HelperError> {
            let line = conn.read_line(MAX_LINE)?;
            if line.trim() == "ok" {
                Ok(())
            } else if let Some(message) = line.strip_prefix("err:") {
                Err(HelperError::Rejected(message.to_string()))
            } else {
                Err(HelperError::Rejected(format!(
                    "unexpected driver installation response: {line}"
                )))
            }
        })();
        spawned.reap();
        result
    }
}

impl HelperClient for ElevatedHelper {
    fn execute(&self, command: HelperCommand) -> Result<(), HelperError> {
        self.execute_with_warning(command).map(|_| ())
    }

    fn execute_with_warning(&self, command: HelperCommand) -> Result<Option<String>, HelperError> {
        self.check_elevation_path()?;
        let nonce = crypto::generate_nonce()?;
        let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
        // Spawn first: the helper retries connecting until the server pipe exists.
        let spawned = match self.mode {
            LaunchMode::Direct => Spawned::Std(spawn_direct(&self.helper_path, &pipe_name, None)?),
            LaunchMode::Elevate => {
                Spawned::Elevated(spawn_elevated(&self.helper_path, &pipe_name, None)?)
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
            HelperResponse::Ok { warning, .. } => Ok(warning),
            HelperResponse::Err { message, .. } => Err(HelperError::Rejected(message)),
        }
    }

    fn install_driver(&self) -> Result<(), HelperError> {
        self.run_driver_command("--install-driver")
    }

    fn uninstall_driver(&self) -> Result<(), HelperError> {
        self.run_driver_command("--uninstall-driver")
    }

    fn control_process(
        &self,
        box_id: &BoxId,
        pid: u32,
        action: ProcessAction,
    ) -> Result<(), HelperError> {
        self.check_elevation_path()?;
        let nonce = crypto::generate_nonce()?;
        let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
        let spawned = match self.mode {
            LaunchMode::Direct => Spawned::Std(spawn_direct(
                &self.helper_path,
                &pipe_name,
                Some("--control-process"),
            )?),
            LaunchMode::Elevate => Spawned::Elevated(spawn_elevated(
                &self.helper_path,
                &pipe_name,
                Some("--control-process"),
            )?),
        };
        let mut conn = match pipe::listen_once(&pipe_name, CONNECT_TIMEOUT) {
            Ok(conn) => conn,
            Err(e) => {
                spawned.reap();
                return Err(e.into());
            }
        };
        let result = (|| -> Result<HelperResponse, HelperError> {
            let request = ProcessControlRequest::new(nonce.clone(), box_id.clone(), pid, action);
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

    fn apply_network_rules(
        &self,
        box_id: &BoxId,
        rules: &NetworkRuleSet,
    ) -> Result<(), HelperError> {
        self.check_elevation_path()?;
        let nonce = crypto::generate_nonce()?;
        let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
        let spawned = match self.mode {
            LaunchMode::Direct => Spawned::Std(spawn_direct(
                &self.helper_path,
                &pipe_name,
                Some("--network-rules"),
            )?),
            LaunchMode::Elevate => Spawned::Elevated(spawn_elevated(
                &self.helper_path,
                &pipe_name,
                Some("--network-rules"),
            )?),
        };
        let mut conn = match pipe::listen_once(&pipe_name, CONNECT_TIMEOUT) {
            Ok(conn) => conn,
            Err(e) => {
                spawned.reap();
                return Err(e.into());
            }
        };
        let result = (|| -> Result<HelperResponse, HelperError> {
            let request = NetworkRulesRequest::new(nonce.clone(), box_id.clone(), rules.clone());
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

    fn apply_inbound_rules(
        &self,
        box_id: &BoxId,
        rules: &InboundRuleSet,
    ) -> Result<(), HelperError> {
        self.check_elevation_path()?;
        let nonce = crypto::generate_nonce()?;
        let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
        let spawned = match self.mode {
            LaunchMode::Direct => Spawned::Std(spawn_direct(
                &self.helper_path,
                &pipe_name,
                Some("--inbound-rules"),
            )?),
            LaunchMode::Elevate => Spawned::Elevated(spawn_elevated(
                &self.helper_path,
                &pipe_name,
                Some("--inbound-rules"),
            )?),
        };
        let mut conn = match pipe::listen_once(&pipe_name, CONNECT_TIMEOUT) {
            Ok(conn) => conn,
            Err(e) => {
                spawned.reap();
                return Err(e.into());
            }
        };
        let result = (|| -> Result<HelperResponse, HelperError> {
            let request = InboundRulesRequest::new(nonce.clone(), box_id.clone(), rules.clone());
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

    fn apply_dns_policy(&self, box_id: &BoxId, policy: &DnsPolicy) -> Result<(), HelperError> {
        self.check_elevation_path()?;
        let nonce = crypto::generate_nonce()?;
        let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
        let spawned = match self.mode {
            LaunchMode::Direct => Spawned::Std(spawn_direct(
                &self.helper_path,
                &pipe_name,
                Some("--dns-policy"),
            )?),
            LaunchMode::Elevate => Spawned::Elevated(spawn_elevated(
                &self.helper_path,
                &pipe_name,
                Some("--dns-policy"),
            )?),
        };
        let mut conn = match pipe::listen_once(&pipe_name, CONNECT_TIMEOUT) {
            Ok(conn) => conn,
            Err(e) => {
                spawned.reap();
                return Err(e.into());
            }
        };
        let result = (|| -> Result<HelperResponse, HelperError> {
            let request = DnsPolicyRequest::new(nonce.clone(), box_id.clone(), policy.clone());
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

    fn apply_proxy_policy(&self, box_id: &BoxId, policy: &ProxyPolicy) -> Result<(), HelperError> {
        self.check_elevation_path()?;
        let nonce = crypto::generate_nonce()?;
        let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
        let spawned = match self.mode {
            LaunchMode::Direct => Spawned::Std(spawn_direct(
                &self.helper_path,
                &pipe_name,
                Some("--proxy-policy"),
            )?),
            LaunchMode::Elevate => Spawned::Elevated(spawn_elevated(
                &self.helper_path,
                &pipe_name,
                Some("--proxy-policy"),
            )?),
        };
        let mut conn = match pipe::listen_once(&pipe_name, CONNECT_TIMEOUT) {
            Ok(conn) => conn,
            Err(e) => {
                spawned.reap();
                return Err(e.into());
            }
        };
        let result = (|| -> Result<HelperResponse, HelperError> {
            let request = ProxyPolicyRequest::new(nonce.clone(), box_id.clone(), policy.clone());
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

    fn verify_process_signature(&self, pid: u32) -> Result<ProcessSignature, HelperError> {
        self.check_elevation_path()?;
        let nonce = crypto::generate_nonce()?;
        let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
        let spawned = match self.mode {
            LaunchMode::Direct => Spawned::Std(spawn_direct(
                &self.helper_path,
                &pipe_name,
                Some("--verify-process"),
            )?),
            LaunchMode::Elevate => Spawned::Elevated(spawn_elevated(
                &self.helper_path,
                &pipe_name,
                Some("--verify-process"),
            )?),
        };
        let mut conn = match pipe::listen_once(&pipe_name, CONNECT_TIMEOUT) {
            Ok(conn) => conn,
            Err(e) => {
                spawned.reap();
                return Err(e.into());
            }
        };
        let result = (|| -> Result<HelperResponse, HelperError> {
            let request = VerifyProcessRequest::new(nonce.clone(), pid);
            let text = request.to_line().map_err(HelperProtocolError::from)?;
            conn.write_line(&text)?;
            let line = conn.read_line(MAX_LINE)?;
            Ok(HelperResponse::from_line(&line, &nonce)?)
        })();
        spawned.reap();
        match result? {
            HelperResponse::Ok {
                signature: Some(signature),
                ..
            } => Ok(signature),
            HelperResponse::Ok { .. } => Err(HelperError::Rejected(
                "helper returned no process signature".to_string(),
            )),
            HelperResponse::Err { message, .. } => Err(HelperError::Rejected(message)),
        }
    }

    fn control_processes(
        &self,
        box_id: &BoxId,
        pids: &[u32],
        action: ProcessAction,
    ) -> Result<(), HelperError> {
        self.check_elevation_path()?;
        let nonce = crypto::generate_nonce()?;
        let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
        let spawned = match self.mode {
            LaunchMode::Direct => Spawned::Std(spawn_direct(
                &self.helper_path,
                &pipe_name,
                Some("--control-processes"),
            )?),
            LaunchMode::Elevate => Spawned::Elevated(spawn_elevated(
                &self.helper_path,
                &pipe_name,
                Some("--control-processes"),
            )?),
        };
        let mut conn = match pipe::listen_once(&pipe_name, CONNECT_TIMEOUT) {
            Ok(conn) => conn,
            Err(e) => {
                spawned.reap();
                return Err(e.into());
            }
        };
        let result = (|| -> Result<HelperResponse, HelperError> {
            let request = ProcessListControlRequest::new(
                nonce.clone(),
                box_id.clone(),
                pids.to_vec(),
                action,
            );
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

fn spawn_direct(
    helper: &Path,
    pipe_name: &str,
    extra_arg: Option<&str>,
) -> Result<Child, HelperError> {
    let mut command = Command::new(helper);
    command.arg("--pipe").arg(pipe_name);
    if let Some(extra) = extra_arg {
        command.arg(extra);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| HelperError::Platform(PlatformError::Io(e)))
}

fn spawn_elevated(
    helper: &Path,
    pipe_name: &str,
    extra_arg: Option<&str>,
) -> Result<HANDLE, HelperError> {
    let file_w = to_wide(&helper.to_string_lossy());
    let verb_w = to_wide("runas");
    let mut params = format!("--pipe \"{pipe_name}\"");
    if let Some(extra) = extra_arg {
        params.push(' ');
        params.push_str(extra);
    }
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

/// Refuse to elevate a helper that the current user could replace: the file
/// and its directory must not be writable. When this process is already
/// elevated, evaluate the DACL against the linked (non-elevated) token so a
/// protected system path is not mistaken for user-writable just because the
/// Administrators group is enabled in the current token.
pub fn check_helper_path_safe(helper_path: &Path) -> Result<(), HelperError> {
    ensure_helper_exists(helper_path)?;
    let parent = helper_path
        .parent()
        .ok_or_else(|| HelperError::UnsafePath(helper_path.to_path_buf()))?;
    let writable = if is_process_elevated()? {
        non_elevated_writable(parent)? || non_elevated_writable(helper_path)?
    } else {
        dir_writable_by_current_user(parent)? || file_writable_by_current_user(helper_path)?
    };
    if writable {
        return Err(HelperError::UnsafePath(helper_path.to_path_buf()));
    }
    Ok(())
}

fn token_info_buffer(
    token: HANDLE,
    class: TOKEN_INFORMATION_CLASS,
) -> Result<Vec<usize>, PlatformError> {
    let mut needed = 0u32;
    unsafe {
        let _ = GetTokenInformation(token, class, None, 0, &mut needed);
    }
    if needed == 0 {
        return Err(windows::core::Error::from_thread().into());
    }
    let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )?;
    }
    Ok(buf)
}

/// SIDs that the linked (non-elevated) token matches, with the backing token
/// information buffers kept alive.
fn non_elevated_sids() -> Result<(Vec<Vec<usize>>, Vec<PSID>), PlatformError> {
    let mut own = HANDLE::default();
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut own)?;
    }
    let mut linked = TOKEN_LINKED_TOKEN::default();
    let mut needed = 0u32;
    let linked_status = unsafe {
        GetTokenInformation(
            own,
            TokenLinkedToken,
            Some(&mut linked as *mut TOKEN_LINKED_TOKEN as *mut c_void),
            size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut needed,
        )
    };
    let token = if linked_status.is_ok() && !linked.LinkedToken.is_invalid() {
        unsafe {
            let _ = CloseHandle(own);
        }
        linked.LinkedToken
    } else {
        own
    };
    let result = (|| -> Result<(Vec<Vec<usize>>, Vec<PSID>), PlatformError> {
        let user_buf = token_info_buffer(token, TokenUser)?;
        let groups_buf = token_info_buffer(token, TokenGroups)?;
        let mut sids = Vec::new();
        unsafe {
            let user = &*(user_buf.as_ptr() as *const TOKEN_USER);
            sids.push(user.User.Sid);
            let groups = &*(groups_buf.as_ptr() as *const TOKEN_GROUPS);
            let count = groups.GroupCount as usize;
            let entries = ptr::addr_of!(groups.Groups) as *const SID_AND_ATTRIBUTES;
            for index in 0..count {
                let entry = &*entries.add(index);
                // SE_GROUP_USE_FOR_DENY_ONLY = 0x10; also always exclude the
                // Administrators group (UAC-disabled/CI tokens keep it
                // enabled, but standard users do not get its write rights).
                if entry.Attributes & 0x10 == 0 && !is_administrators_sid(entry.Sid) {
                    sids.push(entry.Sid);
                }
            }
        }
        Ok((vec![user_buf, groups_buf], sids))
    })();
    unsafe {
        let _ = CloseHandle(token);
    }
    result
}

fn is_administrators_sid(sid: PSID) -> bool {
    let wide = to_wide("S-1-5-32-544");
    let mut admins = PSID::default();
    let parsed = unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut admins).is_ok() };
    if !parsed {
        return false;
    }
    let same = unsafe { EqualSid(sid, admins).is_ok() };
    unsafe {
        LocalFree(Some(HLOCAL(admins.0)));
    }
    same
}

const WRITE_DANGER_MASK: u32 = 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0040
    | 0x0000_0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000;
const GENERIC_WRITE_MASK: u32 = 0x4000_0000;
const GENERIC_ALL_MASK: u32 = 0x1000_0000;

fn non_elevated_writable(path: &Path) -> Result<bool, PlatformError> {
    let (_buffers, sids) = non_elevated_sids()?;
    let path_w = to_wide(&path.to_string_lossy());
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        let err = GetNamedSecurityInfoW(
            PCWSTR(path_w.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        );
        if err.is_err() {
            return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                err.0 as i32,
            )));
        }
    }
    let found = (|| -> Result<bool, PlatformError> {
        if dacl.is_null() {
            return Ok(false);
        }
        let mut granted = 0u32;
        let mut denied = 0u32;
        let count = unsafe { (*dacl).AceCount } as u32;
        for index in 0..count {
            let mut ace: *mut c_void = ptr::null_mut();
            unsafe { GetAce(dacl, index, &mut ace) }?;
            let bytes = ace as *const u8;
            let ace_type = unsafe { *bytes };
            let ace_flags = unsafe { *bytes.add(1) };
            // Skip inherit-only ACEs; only allow (0) / deny (1) ACEs apply.
            if ace_flags & 0x08 != 0 || !matches!(ace_type, 0 | 1) {
                continue;
            }
            let ace_sid = unsafe { PSID(bytes.add(8) as *mut c_void) };
            let matches = sids
                .iter()
                .any(|sid| unsafe { EqualSid(ace_sid, *sid) }.is_ok());
            if !matches {
                continue;
            }
            let mask = u32::from_le_bytes(unsafe {
                [*bytes.add(4), *bytes.add(5), *bytes.add(6), *bytes.add(7)]
            });
            let mut danger = mask & WRITE_DANGER_MASK;
            if mask & (GENERIC_WRITE_MASK | GENERIC_ALL_MASK) != 0 {
                danger |= WRITE_DANGER_MASK;
            }
            if ace_type == 1 {
                denied |= danger;
            } else {
                granted |= danger;
            }
        }
        Ok((granted & !denied) != 0)
    })();
    unsafe {
        LocalFree(Some(HLOCAL(sd.0)));
    }
    found
}

fn ensure_helper_exists(helper_path: &Path) -> Result<(), HelperError> {
    if !helper_path.is_file() {
        return Err(HelperError::Platform(PlatformError::Io(
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("helper not found: {}", helper_path.display()),
            ),
        )));
    }
    Ok(())
}

pub fn is_process_elevated() -> Result<bool, PlatformError> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let result = (|| -> Result<bool, PlatformError> {
            let mut elevation = TOKEN_ELEVATION::default();
            let mut returned = 0u32;
            GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )?;
            if elevation.TokenIsElevated == 0 {
                return Ok(false);
            }
            token_has_enabled_administrators(token)
        })();
        let _ = CloseHandle(token);
        result
    }
}

fn token_has_enabled_administrators(token: HANDLE) -> Result<bool, PlatformError> {
    let groups_buf = token_info_buffer(token, TokenGroups)?;
    let groups = unsafe { &*(groups_buf.as_ptr() as *const TOKEN_GROUPS) };
    let count = groups.GroupCount as usize;
    let entries = ptr::addr_of!(groups.Groups) as *const SID_AND_ATTRIBUTES;
    for index in 0..count {
        let entry = unsafe { &*entries.add(index) };
        // SAFER restricted tokens can keep TokenElevation set while the
        // Administrators group is deny-only, so require an enabled group.
        if entry.Attributes & 0x10 != 0 || entry.Attributes & 0x4 == 0 {
            continue;
        }
        if is_administrators_sid(entry.Sid) {
            return Ok(true);
        }
    }
    Ok(false)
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
