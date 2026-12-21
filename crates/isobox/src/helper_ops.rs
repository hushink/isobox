//! Privileged operations executed inside `isobox-helper.exe` (elevated).
//! Fixed command set only; never exposed to sandboxed processes.

use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::path::Path;
use std::ptr;

use windows::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, HANDLE, HLOCAL, LocalFree};
use windows::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_MEMBERS_INFO_3, NERR_Success, NERR_UserExists, NERR_UserNotFound,
    NetLocalGroupAddMembers, NetUserAdd, NetUserDel, NetUserSetInfo, UF_DONT_EXPIRE_PASSWD,
    UF_SCRIPT, USER_ACCOUNT_FLAGS, USER_INFO_1, USER_INFO_1003, USER_PRIV_USER,
};
use windows::Win32::Security::Authorization::{
    ACCESS_MODE, ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW,
    NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACE_FLAGS, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce, LookupAccountNameW,
    LookupAccountSidW, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_QUERY,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, TerminateProcess,
};
use windows::core::{PCWSTR, PWSTR};

use crate::helper::HelperCommand;
use crate::id::BoxId;
use crate::platform::pipe::token_user_sid_string;
use crate::policy::{MappingAccess, NetworkMode};

const PROFILE_LIST_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const USERS_GROUP_SID: &str = "S-1-5-32-545";
const ERROR_MEMBER_IN_ALIAS: u32 = 1378;

const FILE_GENERIC_READ: u32 = 0x0012_0089;
const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
const FILE_GENERIC_EXECUTE: u32 = 0x0012_00A0;
const DELETE_ACCESS: u32 = 0x0001_0000;

pub fn execute(command: &HelperCommand) -> Result<(), String> {
    match command {
        HelperCommand::ProvisionBox {
            box_id,
            password,
            profile_dir,
        } => provision_box(box_id, password, profile_dir),
        HelperCommand::GrantMapping {
            box_id,
            host_path,
            access,
        } => {
            let sid = lookup_account_sid(box_id.as_str())?;
            acl_grant_sid(host_path, &sid, *access)
        }
        HelperCommand::RevokeMapping { box_id, host_path } => {
            let sid = lookup_account_sid(box_id.as_str())?;
            acl_revoke_sid(host_path, &sid)
        }
        HelperCommand::ApplyNetworkPolicy { policy, .. } => match policy.mode {
            NetworkMode::AllowAll => Ok(()),
            NetworkMode::DenyAll | NetworkMode::AllowList => {
                Err("network filtering (WFP) is not implemented yet".to_string())
            }
        },
        HelperCommand::DeleteBox { box_id, box_dir } => delete_box(box_id, box_dir),
    }
}

pub fn provision_box(box_id: &BoxId, password: &str, profile_dir: &Path) -> Result<(), String> {
    let account = box_id.as_str();
    fs::create_dir_all(profile_dir).map_err(|e| format!("create profile dir: {e}"))?;
    create_or_update_account(account, password)?;
    let sid = lookup_account_sid(account)?;
    set_profile_image_path(&sid, profile_dir)?;
    acl_grant_sid(profile_dir, &sid, MappingAccess::ReadWrite)?;
    Ok(())
}

pub fn delete_box(box_id: &BoxId, box_dir: &Path) -> Result<(), String> {
    let account = box_id.as_str();
    if let Ok(sid) = lookup_account_sid(account) {
        kill_processes_of_sid(&sid);
        remove_profile_list_entry(&sid)?;
    }
    force_remove_dir_all(box_dir)
        .map_err(|e| format!("remove box dir {}: {e}", box_dir.display()))?;
    let name_w = to_wide(account);
    let status = unsafe { NetUserDel(PCWSTR::null(), PCWSTR(name_w.as_ptr())) };
    if status != NERR_Success && status != NERR_UserNotFound {
        return Err(format!("NetUserDel({account}) failed: {status}"));
    }
    Ok(())
}

/// Verify the pipe server (the invoking host process) runs as the same user
/// as this helper.
pub fn verify_caller(server_pid: u32) -> Result<(), String> {
    let server_sid = unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, server_pid)
            .map_err(|e| format!("open caller process {server_pid}: {e}"))?;
        let mut token = HANDLE::default();
        let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        let _ = CloseHandle(process);
        opened.map_err(|e| format!("open caller token: {e}"))?;
        let sid = token_user_sid_string(token);
        let _ = CloseHandle(token);
        sid.map_err(|e| format!("caller token sid: {e}"))?
    };
    let own_sid = unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| format!("open own token: {e}"))?;
        let sid = token_user_sid_string(token);
        let _ = CloseHandle(token);
        sid.map_err(|e| format!("own token sid: {e}"))?
    };
    if server_sid != own_sid {
        return Err("pipe server does not belong to the same user".to_string());
    }
    Ok(())
}

// ---- account provisioning ----

fn create_or_update_account(account: &str, password: &str) -> Result<(), String> {
    let mut name_w = to_wide(account);
    let mut pass_w = to_wide(password);
    let info = USER_INFO_1 {
        usri1_name: PWSTR(name_w.as_mut_ptr()),
        usri1_password: PWSTR(pass_w.as_mut_ptr()),
        usri1_password_age: 0,
        usri1_priv: USER_PRIV_USER,
        usri1_home_dir: PWSTR::null(),
        usri1_comment: PWSTR::null(),
        usri1_flags: USER_ACCOUNT_FLAGS(UF_SCRIPT.0 | UF_DONT_EXPIRE_PASSWD.0),
        usri1_script_path: PWSTR::null(),
    };
    let status = unsafe { NetUserAdd(PCWSTR::null(), 1, &info as *const _ as *const u8, None) };
    if status == NERR_UserExists {
        let mut pass_w = to_wide(password);
        let set = USER_INFO_1003 {
            usri1003_password: PWSTR(pass_w.as_mut_ptr()),
        };
        let st = unsafe {
            NetUserSetInfo(
                PCWSTR::null(),
                PCWSTR(name_w.as_ptr()),
                1003,
                &set as *const _ as *const u8,
                None,
            )
        };
        if st != NERR_Success {
            return Err(format!("NetUserSetInfo({account}) failed: {st}"));
        }
    } else if status != NERR_Success {
        return Err(format!("NetUserAdd({account}) failed: {status}"));
    }

    let group_name = lookup_sid_name(USERS_GROUP_SID).unwrap_or_else(|_| "Users".to_string());
    let group_w = to_wide(&group_name);
    let mut member_w = to_wide(account);
    let member = LOCALGROUP_MEMBERS_INFO_3 {
        lgrmi3_domainandname: PWSTR(member_w.as_mut_ptr()),
    };
    let st = unsafe {
        NetLocalGroupAddMembers(
            PCWSTR::null(),
            PCWSTR(group_w.as_ptr()),
            3,
            &member as *const _ as *const u8,
            1,
        )
    };
    if st != NERR_Success && st != ERROR_MEMBER_IN_ALIAS {
        return Err(format!(
            "NetLocalGroupAddMembers({group_name}) failed: {st}"
        ));
    }
    Ok(())
}

fn set_profile_image_path(sid: &str, profile_dir: &Path) -> Result<(), String> {
    let subkey = format!("{PROFILE_LIST_KEY}\\{sid}");
    let subkey_w = to_wide(&subkey);
    let mut hkey = HKEY::default();
    let err = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    };
    if err.is_err() {
        return Err(format!("RegCreateKeyExW({subkey}) failed: {}", err.0));
    }
    let path_bytes: Vec<u8> = profile_dir
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let value_w = to_wide("ProfileImagePath");
    let err = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            REG_SZ,
            Some(path_bytes.as_slice()),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if err.is_err() {
        return Err(format!(
            "RegSetValueExW(ProfileImagePath) failed: {}",
            err.0
        ));
    }
    Ok(())
}

fn remove_profile_list_entry(sid: &str) -> Result<(), String> {
    let subkey = format!("{PROFILE_LIST_KEY}\\{sid}");
    let subkey_w = to_wide(&subkey);
    let err = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(subkey_w.as_ptr())) };
    if err.is_err() && err != ERROR_FILE_NOT_FOUND {
        return Err(format!("RegDeleteTreeW({subkey}) failed: {}", err.0));
    }
    Ok(())
}

pub fn lookup_account_sid(account: &str) -> Result<String, String> {
    if BoxId::parse(account).is_err() {
        return Err(format!("invalid account name: {account}"));
    }
    let name_w = to_wide(account);
    let mut sid_size = 0u32;
    let mut domain_size = 0u32;
    let mut use_type = SID_NAME_USE::default();
    unsafe {
        let _ = LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name_w.as_ptr()),
            None,
            &mut sid_size,
            None,
            &mut domain_size,
            &mut use_type,
        );
    }
    if sid_size == 0 {
        return Err(format!("account not found: {account}"));
    }
    let mut sid_buf = vec![0u32; (sid_size as usize).div_ceil(4)];
    let mut domain_buf = vec![0u16; domain_size as usize];
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name_w.as_ptr()),
            Some(PSID(sid_buf.as_mut_ptr() as *mut c_void)),
            &mut sid_size,
            if domain_buf.is_empty() {
                None
            } else {
                Some(PWSTR(domain_buf.as_mut_ptr()))
            },
            &mut domain_size,
            &mut use_type,
        )
        .map_err(|e| format!("LookupAccountNameW({account}): {e}"))?;
    }
    sid_to_string(PSID(sid_buf.as_mut_ptr() as *mut c_void))
}

fn lookup_sid_name(sid_string: &str) -> Result<String, String> {
    let sid = OwnedSid::parse(sid_string)?;
    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut use_type = SID_NAME_USE::default();
    unsafe {
        let _ = LookupAccountSidW(
            PCWSTR::null(),
            sid.0,
            None,
            &mut name_len,
            None,
            &mut domain_len,
            &mut use_type,
        );
    }
    if name_len == 0 {
        return Err(format!("LookupAccountSidW({sid_string}) failed"));
    }
    let mut name_buf = vec![0u16; name_len as usize];
    let mut domain_buf = vec![0u16; domain_len as usize];
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid.0,
            Some(PWSTR(name_buf.as_mut_ptr())),
            &mut name_len,
            if domain_buf.is_empty() {
                None
            } else {
                Some(PWSTR(domain_buf.as_mut_ptr()))
            },
            &mut domain_len,
            &mut use_type,
        )
        .map_err(|e| format!("LookupAccountSidW: {e}"))?;
    }
    let end = name_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(name_buf.len());
    Ok(String::from_utf16_lossy(&name_buf[..end]))
}

fn sid_to_string(sid: PSID) -> Result<String, String> {
    let mut sid_str = PWSTR::null();
    unsafe {
        windows::Win32::Security::Authorization::ConvertSidToStringSidW(sid, &mut sid_str)
            .map_err(|e| format!("ConvertSidToStringSidW: {e}"))?;
    }
    let text = unsafe { sid_str.to_string() }.map_err(|_| "sid utf16 error".to_string());
    unsafe {
        LocalFree(Some(HLOCAL(sid_str.0 as *mut c_void)));
    }
    text
}

fn kill_processes_of_sid(sid: &str) -> u32 {
    let mut killed = 0u32;
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return 0;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(snapshot, &mut entry).is_ok();
        while ok {
            let pid = entry.th32ProcessID;
            if let Ok(process) = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                false,
                pid,
            ) {
                let mut token = HANDLE::default();
                if OpenProcessToken(process, TOKEN_QUERY, &mut token).is_ok() {
                    if token_user_sid_string(token)
                        .map(|s| s == sid)
                        .unwrap_or(false)
                        && TerminateProcess(process, 1).is_ok()
                    {
                        killed += 1;
                    }
                    let _ = CloseHandle(token);
                }
                let _ = CloseHandle(process);
            }
            ok = Process32NextW(snapshot, &mut entry).is_ok();
        }
        let _ = CloseHandle(snapshot);
    }
    killed
}

fn force_remove_dir_all(dir: &Path) -> std::io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    make_writable_recursive(dir);
    fs::remove_dir_all(dir)
}

fn make_writable_recursive(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(meta) = entry.metadata() {
                if meta.is_dir() {
                    make_writable_recursive(&path);
                }
                if meta.permissions().readonly() {
                    let mut perms = meta.permissions();
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(&path, perms);
                }
            }
        }
    }
}

// ---- ACL manipulation ----

struct OwnedSid(PSID);

impl OwnedSid {
    fn parse(sid: &str) -> Result<Self, String> {
        let wide = to_wide(sid);
        let mut psid = PSID::default();
        unsafe {
            ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut psid)
                .map_err(|e| format!("invalid sid {sid}: {e}"))?;
        }
        Ok(OwnedSid(psid))
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        unsafe {
            LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

pub fn acl_grant_sid(path: &Path, sid: &str, access: MappingAccess) -> Result<(), String> {
    let mask = match access {
        MappingAccess::ReadOnly => FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        MappingAccess::ReadWrite => {
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE_ACCESS
        }
    };
    let inheritance = if path.is_dir() {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        NO_INHERITANCE
    };
    apply_explicit_access(path, sid, GRANT_ACCESS, mask, inheritance)
}

pub fn acl_revoke_sid(path: &Path, sid: &str) -> Result<(), String> {
    apply_explicit_access(path, sid, REVOKE_ACCESS, 0, NO_INHERITANCE)
}

fn apply_explicit_access(
    path: &Path,
    sid: &str,
    mode: ACCESS_MODE,
    mask: u32,
    inheritance: ACE_FLAGS,
) -> Result<(), String> {
    let sid = OwnedSid::parse(sid)?;
    let path_w = to_wide(&path.to_string_lossy());
    let mut old_dacl: *mut ACL = ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        let err = GetNamedSecurityInfoW(
            PCWSTR(path_w.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut old_dacl),
            None,
            &mut sd,
        );
        if err.is_err() {
            return Err(format!(
                "GetNamedSecurityInfoW({}): {}",
                path.display(),
                err.0
            ));
        }
    }
    let result = (|| -> Result<(), String> {
        let explicit = EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: mode,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: PWSTR(sid.0.0 as *mut u16),
            },
        };
        let mut new_dacl: *mut ACL = ptr::null_mut();
        unsafe {
            let old = if old_dacl.is_null() {
                None
            } else {
                Some(old_dacl as *const ACL)
            };
            let err = SetEntriesInAclW(Some(&[explicit]), old, &mut new_dacl);
            if err.is_err() {
                return Err(format!("SetEntriesInAclW({}): {}", path.display(), err.0));
            }
        }
        if new_dacl.is_null() {
            return Err(format!(
                "SetEntriesInAclW returned null for {}",
                path.display()
            ));
        }
        let set_res = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(path_w.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(new_dacl),
                None,
            )
        };
        unsafe {
            LocalFree(Some(HLOCAL(new_dacl as *mut c_void)));
        }
        if set_res.is_err() {
            return Err(format!(
                "SetNamedSecurityInfoW({}): {}",
                path.display(),
                set_res.0
            ));
        }
        Ok(())
    })();
    unsafe {
        LocalFree(Some(HLOCAL(sd.0)));
    }
    result
}

pub fn sid_has_ace(path: &Path, sid: &str) -> Result<bool, String> {
    let target = OwnedSid::parse(sid)?;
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
            return Err(format!(
                "GetNamedSecurityInfoW({}): {}",
                path.display(),
                err.0
            ));
        }
    }
    let found = (|| -> Result<bool, String> {
        if dacl.is_null() {
            return Ok(false);
        }
        let ace_count = unsafe { (*dacl).AceCount } as u32;
        for index in 0..ace_count {
            let mut ace: *mut c_void = ptr::null_mut();
            unsafe { GetAce(dacl, index, &mut ace) }.map_err(|e| format!("GetAce: {e}"))?;
            let ace_bytes = ace as *const u8;
            let ace_type = unsafe { *ace_bytes };
            // ACCESS_ALLOWED_ACE (0) / ACCESS_DENIED_ACE (1):
            // header (4 bytes) + access mask (4 bytes) + SID.
            if matches!(ace_type, 0 | 1) {
                let ace_sid = unsafe { PSID(ace_bytes.add(8) as *mut c_void) };
                if unsafe { EqualSid(ace_sid, target.0) }.is_ok() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    })();
    unsafe {
        LocalFree(Some(HLOCAL(sd.0)));
    }
    found
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
