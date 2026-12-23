//! Privileged operations executed inside `isobox-helper.exe` (elevated).
//! Fixed command set only; never exposed to sandboxed processes.

use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_PATH_NOT_FOUND, HANDLE,
    HLOCAL, LocalFree,
};
use windows::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_MEMBERS_INFO_3, NERR_Success, NERR_UserExists, NERR_UserNotFound,
    NetLocalGroupAddMembers, NetUserAdd, NetUserDel, NetUserSetInfo, UF_DONT_EXPIRE_PASSWD,
    UF_SCRIPT, USER_ACCOUNT_FLAGS, USER_INFO_1, USER_INFO_1003, USER_PRIV_USER,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTRL_MATCH_FILTER, FWP_BYTE_BLOB,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_RANGE, FWP_RANGE0,
    FWP_RANGE_TYPE, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT16, FWP_UINT8, FWP_V4_ADDR_AND_MASK,
    FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
    FWPM_ACTION0, FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_IP_LOCAL_PORT,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmProviderAdd0,
};
use windows::Win32::Security::Authorization::{
    ACCESS_MODE, ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    DENY_ACCESS, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE,
    REVOKE_ACCESS, SDDL_REVISION_1, SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACE_FLAGS, ACE_REVISION, ACL, ACL_REVISION, AddAccessAllowedAceEx, AddAccessDeniedAceEx,
    AddAce, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetLengthSid, GetSecurityDescriptorDacl,
    GetSecurityDescriptorLength, InitializeAcl, InitializeSecurityDescriptor, LookupAccountNameW,
    LookupAccountSidW, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SECURITY_DESCRIPTOR,
    SID_NAME_USE, SUB_CONTAINERS_AND_OBJECTS_INHERIT, SetSecurityDescriptorDacl, TOKEN_QUERY,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WRITE, REG_DWORD, REG_MULTI_SZ,
    REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW,
    RegGetKeySecurity, RegOpenKeyExW, RegQueryValueExW, RegSetKeySecurity, RegSetValueExW,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SERVICE_ALL_ACCESS, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
    SERVICE_FILE_SYSTEM_DRIVER, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
    SERVICE_STATUS, SERVICE_STOPPED, StartServiceW,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, TerminateProcess,
};
use windows::core::{GUID, PCWSTR, PWSTR};

use crate::dns_policy::DnsPolicy;
use crate::helper::{HelperCommand, ProcessAction};
use crate::id::BoxId;
use crate::inbound_rules::InboundRuleSet;
use crate::net_rules::NetworkRuleSet;
use crate::netplan::{
    FilterRule, IcmpPlan, RemoteAddr, plan_dns_policy_filters, plan_icmp_policy,
    plan_inbound_rule_filters, plan_network_filters_resolved, plan_network_rule_filters,
    plan_proxy_policy_filters,
};
use crate::proxy::ProxyPolicy;
use crate::platform::pipe::token_user_sid_string;
use crate::platform::session::{SpawnSpec, spawn_with_logon};
use crate::policy::{MappingAccess, NetworkPolicy};

const PROFILE_LIST_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const USERS_GROUP_SID: &str = "S-1-5-32-545";
const ERROR_MEMBER_IN_ALIAS: u32 = 1378;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const PROFILE_FULL_ACCESS: u32 = 0x001F_01FF; // FILE_ALL_ACCESS
const ERROR_NOT_SAME_DEVICE: i32 = 17;

const FILE_GENERIC_READ: u32 = 0x0012_0089;
const FILE_GENERIC_EXECUTE: u32 = 0x0012_00A0;
// Every right that can mutate files/directories: write data, append,
// write EA/attributes, delete, delete child, write DAC/owner.
const WRITE_MASK: u32 = 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0100
    | 0x0000_0040
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000;
// Detection also catches generic write/all bits stored in existing ACEs.
const WRITE_DETECT_MASK: u32 = WRITE_MASK | 0x4000_0000 | 0x1000_0000;

pub const DRIVER_SERVICE_NAME: &str = "isobox-fs";
pub const DRIVER_SYS_FILE_NAME: &str = "isobox-fs.sys";
const DRIVER_IMAGE_PATH: &str = r"\SystemRoot\System32\drivers\isobox-fs.sys";
const DRIVER_SERVICE_REG_KEY: &str = r"SYSTEM\CurrentControlSet\Services\isobox-fs";
const DRIVER_INSTANCE_NAME: &str = "isobox-fs Instance";
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;

pub fn driver_source_path(helper_exe: &Path) -> PathBuf {
    helper_exe
        .parent()
        .map(|dir| dir.join(DRIVER_SYS_FILE_NAME))
        .unwrap_or_else(|| PathBuf::from(DRIVER_SYS_FILE_NAME))
}

pub fn validate_driver_source(source: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(source)
        .map_err(|e| format!("driver source {} is unavailable: {e}", source.display()))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!(
            "driver source {} must not be a reparse point",
            source.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "driver source {} is not a regular file",
            source.display()
        ));
    }
    if meta.len() == 0 {
        return Err(format!("driver source {} is empty", source.display()));
    }
    Ok(())
}

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn win32_code(err: &windows::core::Error) -> u32 {
    let code = err.code().0 as u32;
    if code & 0xFFFF_0000 == 0x8007_0000 {
        code & 0xFFFF
    } else {
        code
    }
}

fn service_state(service: &ScHandle) -> Result<u32, String> {
    let mut status = SERVICE_STATUS::default();
    unsafe { QueryServiceStatus(service.0, &mut status) }
        .map_err(|e| format!("QueryServiceStatus({DRIVER_SERVICE_NAME}) failed: {e}"))?;
    Ok(status.dwCurrentState.0)
}

fn open_scm() -> Result<ScHandle, String> {
    unsafe {
        OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        )
    }
    .map(ScHandle)
    .map_err(|e| format!("OpenSCManagerW failed: {e}"))
}

fn open_driver_service(scm: &ScHandle, access: u32) -> Result<Option<ScHandle>, String> {
    let name_w = to_wide(DRIVER_SERVICE_NAME);
    match unsafe { OpenServiceW(scm.0, PCWSTR(name_w.as_ptr()), access) } {
        Ok(handle) => Ok(Some(ScHandle(handle))),
        Err(e) if win32_code(&e) == ERROR_SERVICE_DOES_NOT_EXIST => Ok(None),
        Err(e) => Err(format!("OpenServiceW({DRIVER_SERVICE_NAME}) failed: {e}")),
    }
}

fn create_driver_service(scm: &ScHandle) -> Result<ScHandle, String> {
    let name_w = to_wide(DRIVER_SERVICE_NAME);
    let display_w = to_wide("Isobox Filesystem Filter");
    let image_w = to_wide(DRIVER_IMAGE_PATH);
    let group_w = to_wide("FSFilter Activity Monitor");
    let mut deps: Vec<u16> = "FltMgr".encode_utf16().collect();
    deps.push(0);
    deps.push(0);
    let handle = unsafe {
        CreateServiceW(
            scm.0,
            PCWSTR(name_w.as_ptr()),
            PCWSTR(display_w.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_FILE_SYSTEM_DRIVER,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(image_w.as_ptr()),
            PCWSTR(group_w.as_ptr()),
            None,
            PCWSTR(deps.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|e| format!("CreateServiceW({DRIVER_SERVICE_NAME}) failed: {e}"))?;
    Ok(ScHandle(handle))
}

fn start_driver_service(service: &ScHandle) -> Result<(), String> {
    if let Err(e) = unsafe { StartServiceW(service.0, None) } {
        let code = win32_code(&e);
        if code != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!(
                "StartServiceW({DRIVER_SERVICE_NAME}) failed: {e} (code {code})"
            ));
        }
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let state = service_state(service)?;
        if state == SERVICE_RUNNING.0 {
            return Ok(());
        }
        if state == SERVICE_STOPPED.0 {
            return Err(format!(
                "service {DRIVER_SERVICE_NAME} stopped while starting"
            ));
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "service {DRIVER_SERVICE_NAME} did not reach RUNNING state"
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn reg_create_subkey(subkey: &str) -> Result<HKEY, String> {
    let subkey_w = to_wide(subkey);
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
    Ok(hkey)
}

fn reg_set_bytes(
    hkey: HKEY,
    name: &str,
    value_type: windows::Win32::System::Registry::REG_VALUE_TYPE,
    data: &[u8],
) -> Result<(), String> {
    let name_w = to_wide(name);
    let err = unsafe { RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), None, value_type, Some(data)) };
    if err.is_err() {
        return Err(format!("RegSetValueExW({name}) failed: {}", err.0));
    }
    Ok(())
}

fn reg_set_sz(hkey: HKEY, name: &str, value: &str) -> Result<(), String> {
    let data: Vec<u8> = value
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    reg_set_bytes(hkey, name, REG_SZ, &data)
}

fn reg_set_multi_sz(hkey: HKEY, name: &str, values: &[&str]) -> Result<(), String> {
    let mut units: Vec<u16> = Vec::new();
    for value in values {
        units.extend(value.encode_utf16());
        units.push(0);
    }
    if values.is_empty() {
        units.push(0);
    }
    units.push(0);
    let data: Vec<u8> = units.into_iter().flat_map(u16::to_le_bytes).collect();
    reg_set_bytes(hkey, name, REG_MULTI_SZ, &data)
}

fn configure_driver_service_registry() -> Result<(), String> {
    let service_key = reg_create_subkey(DRIVER_SERVICE_REG_KEY)?;
    let result = (|| -> Result<(), String> {
        reg_set_multi_sz(service_key, "DependOnService", &["FltMgr"])?;
        reg_set_sz(service_key, "Group", "FSFilter Activity Monitor")?;
        Ok(())
    })();
    unsafe {
        let _ = RegCloseKey(service_key);
    }
    result?;

    let instances_key = reg_create_subkey(&format!("{DRIVER_SERVICE_REG_KEY}\\Instances"))?;
    let result = reg_set_sz(instances_key, "DefaultInstance", DRIVER_INSTANCE_NAME);
    unsafe {
        let _ = RegCloseKey(instances_key);
    }
    result?;

    let instance_key = reg_create_subkey(&format!(
        "{DRIVER_SERVICE_REG_KEY}\\Instances\\{DRIVER_INSTANCE_NAME}"
    ))?;
    let result = (|| -> Result<(), String> {
        reg_set_sz(instance_key, "Altitude", "370000")?;
        reg_set_bytes(instance_key, "Flags", REG_DWORD, &0u32.to_le_bytes())
    })();
    unsafe {
        let _ = RegCloseKey(instance_key);
    }
    result
}

fn read_service_image_path() -> Result<String, String> {
    let key_w = to_wide(DRIVER_SERVICE_REG_KEY);
    let mut hkey = HKEY::default();
    let err = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_w.as_ptr()),
            None,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if err.is_err() {
        return Err(format!(
            "RegOpenKeyExW({DRIVER_SERVICE_REG_KEY}) failed: {}",
            err.0
        ));
    }
    let name_w = to_wide("ImagePath");
    let mut value_type = windows::Win32::System::Registry::REG_VALUE_TYPE(0);
    let mut size = 0u32;
    let mut result = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut value_type),
            None,
            Some(&mut size),
        )
    };
    if result.is_err() || value_type != REG_SZ && value_type != windows::Win32::System::Registry::REG_EXPAND_SZ {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return Err(format!(
            "read service ImagePath failed: {}",
            result.0
        ));
    }
    let mut data = vec![0u8; size as usize];
    if !data.is_empty() {
        result = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&mut value_type),
                Some(data.as_mut_ptr()),
                Some(&mut size),
            )
        };
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if result.is_err() {
        return Err(format!("read service ImagePath failed: {}", result.0));
    }
    let units: Vec<u16> = data[..size as usize]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    let path = String::from_utf16_lossy(&units);
    Ok(path.trim_end_matches('\0').to_string())
}

fn driver_target_path() -> Result<PathBuf, String> {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .ok_or_else(|| "SystemRoot is not set".to_string())?;
    Ok(root
        .join("System32")
        .join("drivers")
        .join(DRIVER_SYS_FILE_NAME))
}

pub fn ensure_driver() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("locate helper executable for driver install: {e}"))?;
    let source = driver_source_path(&exe);
    ensure_driver_from(&source)
}

/// Ensure the mandatory driver is installed, up to date, running, and speaks
/// the protocol version this helper expects.
pub fn ensure_driver_from(source: &Path) -> Result<(), String> {
    validate_driver_source(source)?;
    crate::elevated_helper::check_helper_path_safe(source)
        .map_err(|e| format!("unsafe driver path {}: {e}", source.display()))?;
    if !crate::elevated_helper::is_process_elevated().unwrap_or(false) {
        return Err("driver installation requires an elevated helper".to_string());
    }

    let scm = open_scm()?;
    let existing = open_driver_service(&scm, SERVICE_QUERY_STATUS | SERVICE_START)?;
    let existing_running = match &existing {
        Some(service) => service_state(service)? == SERVICE_RUNNING.0,
        None => false,
    };
    if existing.is_some() {
        let image = read_service_image_path()?;
        if !image.eq_ignore_ascii_case(DRIVER_IMAGE_PATH) {
            return Err(format!(
                "existing service {DRIVER_SERVICE_NAME} has unexpected ImagePath {image:?}"
            ));
        }
    }
    configure_driver_service_registry()?;

    let source_bytes = fs::read(source)
        .map_err(|e| format!("read driver source {}: {e}", source.display()))?;
    let target = driver_target_path()?;
    let target_matches = fs::read(&target)
        .map(|bytes| bytes == source_bytes)
        .unwrap_or(false);
    if !target_matches {
        if existing_running {
            return Err(format!(
                "driver service {DRIVER_SERVICE_NAME} is running with a different image; stop it before upgrading"
            ));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create driver directory {}: {e}", parent.display()))?;
        }
        fs::write(&target, &source_bytes)
            .map_err(|e| format!("write driver image {}: {e}", target.display()))?;
    }

    let service = match existing {
        Some(service) => service,
        None => create_driver_service(&scm)?,
    };
    if service_state(&service)? != SERVICE_RUNNING.0 {
        start_driver_service(&service)?;
    }
    let version = crate::driver::query_driver_version(&crate::driver::KernelDriverClient)
        .map_err(|e| format!("query driver version after start: {e}"))?;
    crate::driver::driver_version_compatible(version)
}

/// Start/reuse an already installed driver if its version handshake works;
/// otherwise install/start it from the sibling driver image first.
pub fn ensure_driver_running() -> Result<(), String> {
    if let Ok(version) =
        crate::driver::query_driver_version(&crate::driver::KernelDriverClient)
    {
        return crate::driver::driver_version_compatible(version);
    }
    ensure_driver()?;
    let version = crate::driver::query_driver_version(&crate::driver::KernelDriverClient)
        .map_err(|e| format!("query driver version after install: {e}"))?;
    crate::driver::driver_version_compatible(version)
}

/// Stop and remove the driver service and installed driver image.
pub fn uninstall_driver() -> Result<(), String> {
    if !crate::elevated_helper::is_process_elevated().unwrap_or(false) {
        return Err("driver removal requires an elevated helper".to_string());
    }
    let scm = open_scm()?;
    if let Some(service) = open_driver_service(&scm, SERVICE_ALL_ACCESS)? {
        let state = service_state(&service)?;
        if state != SERVICE_STOPPED.0 {
            let mut status = SERVICE_STATUS::default();
            match unsafe {
                ControlService(service.0, SERVICE_CONTROL_STOP, &mut status)
            } {
                Ok(()) => {}
                Err(e) if win32_code(&e) == 1062 => {}
                Err(e) => {
                    return Err(format!(
                        "ControlService({DRIVER_SERVICE_NAME}, STOP) failed: {e}"
                    ));
                }
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let state = service_state(&service)?;
                if state == SERVICE_STOPPED.0 {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    return Err(format!(
                        "service {DRIVER_SERVICE_NAME} did not stop before removal"
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        match unsafe { DeleteService(service.0) } {
            Ok(()) => {}
            Err(e) if matches!(win32_code(&e), 1060 | 1072) => {}
            Err(e) => {
                return Err(format!("DeleteService({DRIVER_SERVICE_NAME}) failed: {e}"));
            }
        }
    }
    let target = driver_target_path()?;
    match fs::remove_file(&target) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("remove driver image {}: {e}", target.display()));
        }
    }
    Ok(())
}

pub fn execute(command: &HelperCommand) -> Result<(), String> {
    execute_with_warning(command).map(|_| ())
}

pub fn execute_with_warning(command: &HelperCommand) -> Result<Option<String>, String> {
    match command {
        HelperCommand::ProvisionBox {
            box_id,
            password,
            profile_dir,
        } => {
            let result = provision_box(box_id, password, profile_dir);
            if result.is_err() {
                let box_dir = profile_dir
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| profile_dir.clone());
                let _ = delete_wfp_filters_for_box(box_id);
                let _ = cleanup_box(box_id, &box_dir);
            }
            result.map(|()| None)
        }
        HelperCommand::GrantMapping {
            box_id,
            host_path,
            access,
        } => {
            let sid = lookup_account_sid(box_id.as_str())?;
            acl_grant_sid(host_path, &sid, *access).map(|()| None)
        }
        HelperCommand::RevokeMapping { box_id, host_path } => {
            let sid = lookup_account_sid(box_id.as_str())?;
            acl_revoke_sid(host_path, &sid).map(|()| None)
        }
        HelperCommand::GrantRegistryMapping {
            box_id,
            key,
            access,
        } => {
            let sid = lookup_account_sid(box_id.as_str())?;
            registry_acl_grant_sid(key, &sid, *access).map(|()| None)
        }
        HelperCommand::RevokeRegistryMapping { box_id, key } => {
            let sid = lookup_account_sid(box_id.as_str())?;
            registry_acl_revoke_sid(key, &sid).map(|()| None)
        }
        HelperCommand::ApplyNetworkPolicy { box_id, policy } => {
            apply_network_policy_report(box_id, policy)
        }
        HelperCommand::ApplyVirtualizationPolicy {
            box_id,
            box_dir,
            profile_dir,
            policy,
            mappings,
            registry_mappings,
        } => {
            let sid = lookup_account_sid(box_id.as_str())?;
            if policy.files {
                ensure_driver_running()?;
                prepare_virtual_store(box_dir, &sid)?;
            }
            crate::driver::apply_virtualization_policy(
                &crate::driver::KernelDriverClient,
                box_id,
                &sid,
                box_dir,
                profile_dir,
                policy,
                mappings,
                registry_mappings,
            )?;
            if policy.files {
                let rules = crate::rules::read_materialized_rules(box_dir)?;
                crate::driver::apply_box_rules(
                    &crate::driver::KernelDriverClient,
                    box_id,
                    &rules,
                )
                .map_err(|e| format!("apply file rules: {e}"))?;
                let registry_rules =
                    crate::registry_rules::read_materialized_registry_rules(box_dir)?;
                crate::driver::apply_box_registry_rules(
                    &crate::driver::KernelDriverClient,
                    box_id,
                    &registry_rules,
                )
                .map_err(|e| format!("apply registry rules: {e}"))?;
                let process_rules =
                    crate::process_rules::read_materialized_process_rules(box_dir)?;
                crate::driver::apply_box_process_rules(
                    &crate::driver::KernelDriverClient,
                    box_id,
                    &sid,
                    &process_rules,
                )
                .map_err(|e| format!("apply process rules: {e}"))?;
                let registry_value_rules =
                    crate::registry_value_rules::read_materialized_registry_value_rules(box_dir)?;
                crate::driver::apply_box_registry_value_rules(
                    &crate::driver::KernelDriverClient,
                    box_id,
                    &registry_value_rules,
                )
                .map_err(|e| format!("apply registry value rules: {e}"))?;
                let icmp_rules = crate::icmp_rules::read_materialized_icmp_rules(box_dir)?;
                crate::driver::apply_box_icmp_rules(
                    &crate::driver::KernelDriverClient,
                    box_id,
                    &sid,
                    &icmp_rules,
                )
                .map_err(|e| format!("apply ICMP rules: {e}"))?;
            }
            let audit_token = crate::audit::read_materialized_token(box_dir)?;
            crate::driver::apply_box_audit(
                &crate::driver::KernelDriverClient,
                box_id,
                audit_token.as_ref(),
            )
            .map_err(|e| format!("apply box audit: {e}"))?;
            Ok(None)
        }
        HelperCommand::DeleteBox {
            box_id,
            box_dir,
            revoke_paths,
            revoke_registry_keys,
        } => {
            // All mapping ACLs must be revoked before the box and account are
            // removed; otherwise the SID ACEs would be orphaned with no way
            // to retry. ACL revoke is idempotent for missing paths/no-ACE.
            if let Ok(sid) = lookup_account_sid(box_id.as_str()) {
                let mut errors = Vec::new();
                for path in revoke_paths {
                    if let Err(e) = acl_revoke_sid(path, &sid) {
                        errors.push(format!("revoke {}: {e}", path.display()));
                    }
                }
                for key in revoke_registry_keys {
                    if let Err(e) = registry_acl_revoke_sid(key, &sid) {
                        errors.push(format!("revoke {}: {e}", key));
                    }
                }
                if let Err(e) =
                    crate::driver::remove_box(&crate::driver::KernelDriverClient, box_id)
                {
                    errors.push(format!("remove driver policy: {e}"));
                }
                if !errors.is_empty() {
                    return Err(errors.join("; "));
                }
            }
            delete_box(box_id, box_dir).map(|()| None)
        }
        HelperCommand::Batch { commands } => {
            if commands.is_empty() {
                return Err("empty helper batch".to_string());
            }
            let mut provisioned: Option<(BoxId, PathBuf)> = None;
            let mut warnings = Vec::new();
            for (index, command) in commands.iter().enumerate() {
                if matches!(command, HelperCommand::Batch { .. }) {
                    return Err("nested helper batch is not allowed".to_string());
                }
                match execute_with_warning(command) {
                    Ok(warning) => {
                        if let Some(warning) = warning {
                            warnings.push(warning);
                        }
                        if let HelperCommand::ProvisionBox {
                            box_id,
                            profile_dir,
                            ..
                        } = command
                        {
                            provisioned = Some((box_id.clone(), profile_dir.clone()));
                        }
                    }
                    Err(e) => {
                        let mut message = format!("batch step {} failed: {e}", index + 1);
                        if let Some((box_id, profile_dir)) = provisioned {
                            let box_dir = profile_dir
                                .parent()
                                .map(Path::to_path_buf)
                                .unwrap_or_else(|| profile_dir.clone());
                            let _ = delete_wfp_filters_for_box(&box_id);
                            if let Err(rollback_err) = cleanup_box(&box_id, &box_dir) {
                                message.push_str(&format!("; rollback failed: {rollback_err}"));
                            }
                        }
                        return Err(message);
                    }
                }
            }
            if warnings.is_empty() {
                Ok(None)
            } else {
                Ok(Some(warnings.join("; ")))
            }
        }
    }
}

pub fn provision_box(box_id: &BoxId, password: &str, profile_dir: &Path) -> Result<(), String> {
    let account = box_id.as_str();
    create_or_update_account(account, password)?;
    let sid = lookup_account_sid(account)?;
    bootstrap_profile_into_box(account, password, profile_dir)?;
    set_profile_image_path(&sid, profile_dir)?;
    // Both the sandbox account and the invoking host user (for snapshots and
    // export from a non-elevated host process) need full access to every
    // profile entry; some profile subdirectories carry protected DACLs.
    let host_sid = current_user_sid_string()?;
    for grant_sid in [&sid, &host_sid] {
        grant_tree_access(profile_dir, grant_sid)?;
    }
    Ok(())
}

fn grant_tree_access(path: &Path, sid: &str) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if is_reparse(&meta) {
        return Ok(());
    }
    let inheritance = if meta.is_dir() {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        NO_INHERITANCE
    };
    apply_explicit_access(path, sid, GRANT_ACCESS, PROFILE_FULL_ACCESS, inheritance)?;
    if meta.is_dir() {
        for entry in fs::read_dir(path).map_err(|e| format!("read_dir {}: {e}", path.display()))? {
            let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
            grant_tree_access(&entry.path(), sid)?;
        }
    }
    Ok(())
}

/// Ensure `<box_dir>\virtual` exists and grant the sandbox account full
/// access with inheritance. The minifilter reparses sandbox file creates to
/// paths under this directory, so the sandbox account must be able to create
/// and modify files/directories there while staying unable to touch the rest
/// of the box directory (policy.toml, profile, snapshots).
pub fn prepare_virtual_store(box_dir: &Path, sid: &str) -> Result<PathBuf, String> {
    let virtual_dir = box_dir.join("virtual");
    match fs::symlink_metadata(&virtual_dir) {
        Ok(meta) => {
            if is_reparse(&meta) {
                return Err(format!(
                    "virtual store {} must not be a reparse point",
                    virtual_dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "virtual store {} is not a directory",
                    virtual_dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(&virtual_dir).map_err(|e| {
                format!("create virtual store {}: {e}", virtual_dir.display())
            })?;
            let meta = fs::symlink_metadata(&virtual_dir).map_err(|e| {
                format!("stat virtual store {}: {e}", virtual_dir.display())
            })?;
            if is_reparse(&meta) || !meta.is_dir() {
                return Err(format!(
                    "virtual store {} is not a plain directory",
                    virtual_dir.display()
                ));
            }
        }
        Err(e) => {
            return Err(format!(
                "stat virtual store {}: {e}",
                virtual_dir.display()
            ));
        }
    }
    let _ = apply_explicit_access(&virtual_dir, sid, REVOKE_ACCESS, 0, NO_INHERITANCE);
    apply_explicit_access(
        &virtual_dir,
        sid,
        GRANT_ACCESS,
        PROFILE_FULL_ACCESS,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    )
    .map_err(|e| format!("grant virtual store {}: {e}", virtual_dir.display()))?;
    Ok(virtual_dir)
}

/// `CreateProcessWithLogonW` always creates new profiles under
/// `C:\Users\<account>` (ignoring a redirected `ProfileImagePath`), so let the
/// profile service create the profile there once, then move it into the box
/// and point `ProfileImagePath` at the box.
fn bootstrap_profile_into_box(
    account: &str,
    password: &str,
    profile_dir: &Path,
) -> Result<(), String> {
    if profile_dir.join("NTUSER.DAT").is_file() {
        return Ok(());
    }
    let default_profile = PathBuf::from(r"C:\Users").join(account);
    if let Ok(meta) = fs::symlink_metadata(&default_profile)
        && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        fs::remove_dir(&default_profile).map_err(|e| format!("remove stale profile link: {e}"))?;
    }
    if !default_profile.join("NTUSER.DAT").is_file() {
        let process = spawn_with_logon(&SpawnSpec {
            username: account.to_owned(),
            password: password.to_owned(),
            exe_path: PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            args: "/C exit".to_owned(),
            cwd: None,
            env_block: None,
        })
        .map_err(|e| format!("bootstrap logon for {account}: {e}"))?;
        process.wait(30_000);
        let _ = process.exit_code();
    }
    if !default_profile.join("NTUSER.DAT").is_file() {
        return Err(format!(
            "profile service did not create a profile for {account}"
        ));
    }
    let mut last_err = String::new();
    for _ in 0..50 {
        match move_profile_dir(&default_profile, profile_dir) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = e.to_string();
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
    Err(format!("move profile into box failed: {last_err}"))
}

fn move_profile_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    if dst.is_dir() {
        let empty = fs::read_dir(dst)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(false);
        if empty {
            fs::remove_dir(dst)?;
        }
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(ERROR_NOT_SAME_DEVICE) => {
            // Cross-volume: copy without reparse points (legacy self-referential
            // junctions inside the profile are dropped), then remove the source.
            let result = copy_profile_tree(src, dst).and_then(|()| force_remove_path(src));
            if result.is_err() {
                let _ = force_remove_path(dst);
            }
            result
        }
        Err(e) => Err(e),
    }
}

fn copy_profile_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if is_reparse(&meta) {
            continue;
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_profile_tree(&entry.path(), &target)?;
        } else if meta.is_file() {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn current_user_sid_string() -> Result<String, String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| format!("open own token: {e}"))?;
        let sid = token_user_sid_string(token).map_err(|e| format!("own token sid: {e}"));
        let _ = CloseHandle(token);
        sid
    }
}

pub fn delete_box(box_id: &BoxId, box_dir: &Path) -> Result<(), String> {
    // Propagate WFP cleanup failure before removing anything else so the
    // delete operation stays retryable and filters cannot leak.
    delete_wfp_filters_for_box(box_id).map_err(|e| format!("delete WFP filters: {e}"))?;
    cleanup_box(box_id, box_dir)
}

/// Remaining account/profile/box cleanup steps; callers that must be
/// best-effort (provision rollback) ignore the returned error.
fn cleanup_box(box_id: &BoxId, box_dir: &Path) -> Result<(), String> {
    let account = box_id.as_str();
    let mut errors: Vec<String> = Vec::new();
    if let Ok(sid) = lookup_account_sid(account) {
        kill_processes_of_sid(&sid);
        if let Err(e) = remove_profile_list_entry(&sid) {
            errors.push(e);
        }
    }
    // Clean leftovers at the default profile location (real dirs, links or a
    // temporary profile the profile service may have created).
    let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
    let mut leftovers = vec![PathBuf::from(r"C:\Users").join(account)];
    if !computer.is_empty() {
        leftovers.push(PathBuf::from(r"C:\Users").join(format!("{account}.{computer}")));
    }
    for path in leftovers {
        if let Err(e) = force_remove_box_tree(&path) {
            errors.push(format!("remove {}: {e}", path.display()));
        }
    }
    if let Err(e) = force_remove_box_tree(box_dir) {
        errors.push(format!("remove box dir {}: {e}", box_dir.display()));
    }
    let name_w = to_wide(account);
    let status = unsafe { NetUserDel(PCWSTR::null(), PCWSTR(name_w.as_ptr())) };
    if status != NERR_Success && status != NERR_UserNotFound {
        errors.push(format!("NetUserDel({account}) failed: {status}"));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Resolve a process image path with elevated access and verify its
/// Authenticode signature.
pub fn verify_process_signature(pid: u32) -> Result<crate::signature::ProcessSignature, String> {
    let process = crate::platform::process::open(pid)
        .map_err(|e| format!("open process {pid}: {e}"))?;
    let path = crate::platform::process::image_path(process);
    crate::platform::process::close(process);
    let path = path.ok_or_else(|| format!("process image path unavailable for pid {pid}"))?;
    crate::signature::verify_signature(&path)
        .map_err(|e| format!("verify signature {}: {e}", path.display()))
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
    for key in [
        format!("{PROFILE_LIST_KEY}\\{sid}"),
        format!("{PROFILE_LIST_KEY}\\{sid}.bak"),
    ] {
        let key_w = to_wide(&key);
        let err = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(key_w.as_ptr())) };
        if err.is_err() && err != ERROR_FILE_NOT_FOUND && !key.ends_with(".bak") {
            return Err(format!("RegDeleteTreeW({key}) failed: {}", err.0));
        }
    }
    Ok(())
}

fn process_not_found_error(e: &windows::core::Error) -> bool {
    // HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER) when OpenProcess targets an
    // exited/nonexistent PID.
    e.code().0 as u32 == 0x8007_0057
}

/// Opens and verifies a target process belongs to `expected_sid`, returning
/// None when the PID no longer exists. The returned handle is used for the
/// mutation as well, so the SID check cannot race a PID reuse.
fn open_process_for_sid(
    pid: u32,
    expected_sid: &str,
    action: ProcessAction,
) -> Result<Option<HANDLE>, String> {
    if pid == 0 {
        return Err("invalid process pid 0".to_string());
    }
    let access = match action {
        ProcessAction::Terminate => PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
        ProcessAction::Suspend | ProcessAction::Resume => {
            PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION
        }
    };
    let process = match unsafe { OpenProcess(access, false, pid) } {
        Ok(process) => process,
        Err(e) if process_not_found_error(&e) => return Ok(None),
        Err(e) => return Err(format!("open process {pid}: {e}")),
    };
    let sid = unsafe {
        let mut token = HANDLE::default();
        if let Err(e) = OpenProcessToken(process, TOKEN_QUERY, &mut token) {
            crate::platform::process::close(process);
            return Err(format!("open token for process {pid}: {e}"));
        }
        let sid = token_user_sid_string(token);
        let _ = CloseHandle(token);
        match sid {
            Ok(sid) => sid,
            Err(e) => {
                crate::platform::process::close(process);
                return Err(format!("process {pid} sid: {e}"));
            }
        }
    };
    if sid != expected_sid {
        crate::platform::process::close(process);
        return Err(format!(
            "process {pid} does not belong to box account {expected_sid}"
        ));
    }
    Ok(Some(process))
}

fn apply_process_action(process: HANDLE, pid: u32, action: ProcessAction) -> Result<(), String> {
    let result = match action {
        ProcessAction::Terminate => crate::platform::process::terminate_handle(process),
        ProcessAction::Suspend => crate::platform::process::suspend_handle(process),
        ProcessAction::Resume => crate::platform::process::resume_handle(process),
    }
    .map_err(|e| format!("control process {pid}: {e}"));
    crate::platform::process::close(process);
    result
}

/// Terminate, suspend, or resume one process after verifying it belongs to the
/// box account's SID. The SID check uses the same process handle as the action
/// to avoid PID-reuse races between validation and mutation.
pub fn control_process(
    box_id: &BoxId,
    pid: u32,
    action: ProcessAction,
) -> Result<(), String> {
    if pid == 0 {
        return Err("invalid process pid 0".to_string());
    }
    let expected_sid = lookup_account_sid(box_id.as_str())?;
    let Some(process) = open_process_for_sid(pid, &expected_sid, action)? else {
        return Err(format!("process {pid} does not exist"));
    };
    apply_process_action(process, pid, action)
}

/// Suspend or resume a batch of box-owned processes in one helper invocation.
/// Missing PIDs (already exited) are skipped; a suspend failure rolls back
/// processes already suspended in this batch.
pub fn control_processes(
    box_id: &BoxId,
    pids: &[u32],
    action: ProcessAction,
) -> Result<(), String> {
    if !matches!(action, ProcessAction::Suspend | ProcessAction::Resume) {
        return Err("batch process control only supports suspend/resume".to_string());
    }
    if pids.is_empty() {
        return Err("process list must not be empty".to_string());
    }
    if pids.len() > 4096 {
        return Err("process list exceeds limit".to_string());
    }
    let mut unique = Vec::with_capacity(pids.len());
    for &pid in pids {
        if pid == 0 {
            return Err("invalid process pid 0".to_string());
        }
        if !unique.contains(&pid) {
            unique.push(pid);
        }
    }
    let expected_sid = lookup_account_sid(box_id.as_str())?;
    let mut changed = Vec::new();
    for pid in unique {
        match open_process_for_sid(pid, &expected_sid, action) {
            Ok(Some(process)) => {
                if let Err(e) = apply_process_action(process, pid, action) {
                    if matches!(action, ProcessAction::Suspend) {
                        for &done in &changed {
                            let _ = control_process(box_id, done, ProcessAction::Resume);
                        }
                    }
                    return Err(e);
                }
                changed.push(pid);
            }
            Ok(None) => continue,
            Err(e) => {
                if matches!(action, ProcessAction::Suspend) {
                    for &done in &changed {
                        let _ = control_process(box_id, done, ProcessAction::Resume);
                    }
                }
                return Err(e);
            }
        }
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

/// Remove a profile/box tree, retrying transient sharing errors and, if
/// access is still denied, re-granting the invoking user full control on the
/// tree (Windows creates protected-ACL entries like `SFAP\cache1.bin` inside
/// profiles that omit the user SID).
fn force_remove_box_tree(path: &Path) -> std::io::Result<()> {
    match force_remove_with_retry(path) {
        Ok(()) => Ok(()),
        Err(first) => {
            if let Ok(sid) = current_user_sid_string() {
                grant_tree_access_best_effort(path, &sid);
            }
            force_remove_with_retry(path).map_err(|e| {
                std::io::Error::new(e.kind(), format!("{e} (after ACL reset; initial: {first})"))
            })
        }
    }
}

fn grant_tree_access_best_effort(path: &Path, sid: &str) {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(_) => return,
    };
    if is_reparse(&meta) {
        return;
    }
    let inheritance = if meta.is_dir() {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        NO_INHERITANCE
    };
    let _ = apply_explicit_access(path, sid, GRANT_ACCESS, PROFILE_FULL_ACCESS, inheritance);
    if meta.is_dir()
        && let Ok(entries) = fs::read_dir(path)
    {
        for entry in entries.flatten() {
            grant_tree_access_best_effort(&entry.path(), sid);
        }
    }
}

/// Remove a file, directory tree, or reparse point (link) without following
/// links: Windows profiles contain legacy self-referential junctions. Retries
/// transient sharing errors while the user profile service unloads registry
/// hives after the sandbox processes exit.
fn force_remove_with_retry(path: &Path) -> std::io::Result<()> {
    for attempt in 0..60 {
        match force_remove_path(path) {
            Ok(()) => return Ok(()),
            Err(e) if matches!(e.raw_os_error(), Some(32 | 33 | 145)) && attempt < 59 => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!("retry loop always returns")
}

fn force_remove_path(path: &Path) -> std::io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if is_reparse(&meta) {
        // Remove only the link itself, never its target.
        return fs::remove_dir(path).or_else(|_| fs::remove_file(path));
    }
    clear_readonly(path, &meta);
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            force_remove_path(&entry?.path())?;
        }
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    }
}

#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly(path: &Path, meta: &fs::Metadata) {
    if meta.permissions().readonly() {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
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

const WELL_KNOWN_ACCOUNT_SIDS: [&str; 3] = [
    "S-1-5-32-545", // BUILTIN\Users (every sandbox account is a member)
    "S-1-1-0",      // Everyone
    "S-1-5-11",     // Authenticated Users
];

pub fn acl_grant_sid(path: &Path, sid: &str, access: MappingAccess) -> Result<(), String> {
    let read_mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    let masks = sid_allow_masks(path, sid)?;
    let has_read = masks.iter().any(|m| m & read_mask == read_mask);
    let writable = masks.iter().any(|m| m & WRITE_DETECT_MASK != 0);
    let inheritance = if path.is_dir() {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        NO_INHERITANCE
    };
    match access {
        MappingAccess::ReadOnly => {
            if writable {
                // Group inheritance (e.g. Users write on ProgramData) would
                // otherwise let the sandbox write through a read-only mapping.
                apply_explicit_access(path, sid, DENY_ACCESS, WRITE_MASK, inheritance)?;
            }
            if !has_read {
                apply_explicit_access(path, sid, GRANT_ACCESS, read_mask, inheritance)?;
            }
            Ok(())
        }
        MappingAccess::ReadWrite => {
            // Drop any explicit allow/deny ACE added by an earlier grant.
            let _ = apply_explicit_access(path, sid, REVOKE_ACCESS, 0, NO_INHERITANCE);
            match apply_explicit_access(
                path,
                sid,
                GRANT_ACCESS,
                read_mask | WRITE_MASK,
                inheritance,
            ) {
                Ok(()) => Ok(()),
                Err(e) => {
                    // Immutable DACL (e.g. TrustedInstaller-owned): accept if
                    // the account's groups already cover the full access.
                    let masks = sid_allow_masks(path, sid)?;
                    let full = read_mask | WRITE_MASK;
                    if masks.iter().any(|m| m & full == full) {
                        Ok(())
                    } else {
                        Err(e)
                    }
                }
            }
        }
    }
}

/// Access masks of effective ALLOW ACEs for the account itself or groups
/// every sandbox account belongs to (Users / Everyone / Authenticated Users).
fn sid_allow_masks(path: &Path, sid: &str) -> Result<Vec<u32>, String> {
    let mut candidates = vec![OwnedSid::parse(sid)?];
    for extra in WELL_KNOWN_ACCOUNT_SIDS {
        if let Ok(known) = OwnedSid::parse(extra) {
            candidates.push(known);
        }
    }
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
    let result = (|| -> Result<Vec<u32>, String> {
        let mut masks = Vec::new();
        if dacl.is_null() {
            return Ok(masks);
        }
        let ace_count = unsafe { (*dacl).AceCount } as u32;
        for index in 0..ace_count {
            let mut ace: *mut c_void = ptr::null_mut();
            unsafe { GetAce(dacl, index, &mut ace) }.map_err(|e| format!("GetAce: {e}"))?;
            let bytes = ace as *const u8;
            // ACCESS_ALLOWED_ACE (0): header (4) + mask (4) + SID.
            if unsafe { *bytes } != 0 {
                continue;
            }
            let ace_sid = unsafe { PSID(bytes.add(8) as *mut c_void) };
            if candidates
                .iter()
                .any(|c| unsafe { EqualSid(ace_sid, c.0) }.is_ok())
            {
                let mask = u32::from_le_bytes(unsafe {
                    [*bytes.add(4), *bytes.add(5), *bytes.add(6), *bytes.add(7)]
                });
                masks.push(mask);
            }
        }
        Ok(masks)
    })();
    unsafe {
        LocalFree(Some(HLOCAL(sd.0)));
    }
    result
}

pub fn acl_revoke_sid(path: &Path, sid: &str) -> Result<(), String> {
    let target = OwnedSid::parse(sid)?;
    match explicit_ace_present(path, &target)? {
        Some(true) => apply_explicit_access(path, sid, REVOKE_ACCESS, 0, NO_INHERITANCE),
        // Missing path or no explicit ACE means there is nothing to revoke;
        // avoid rewriting protected DACLs for inherited-only access.
        _ => Ok(()),
    }
}

/// Whether the DACL has an explicit (non-inherited) allow/deny ACE for
/// `target`; `None` when the path does not exist.
fn explicit_ace_present(path: &Path, target: &OwnedSid) -> Result<Option<bool>, String> {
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
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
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
            let bytes = ace as *const u8;
            let ace_type = unsafe { *bytes };
            let ace_flags = unsafe { *bytes.add(1) };
            // ACCESS_ALLOWED_ACE (0) / ACCESS_DENIED_ACE (1), explicit only.
            if matches!(ace_type, 0 | 1) && ace_flags & 0x10 == 0 {
                let ace_sid = unsafe { PSID(bytes.add(8) as *mut c_void) };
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
    found.map(Some)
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

// ---- Registry ACL manipulation ----

const REG_KEY_READ: u32 = 0x0002_0019; // KEY_READ
const REG_WRITE_MASK: u32 = 0x0000_0002 // KEY_SET_VALUE
    | 0x0000_0004 // KEY_CREATE_SUB_KEY
    | 0x0000_0020 // KEY_CREATE_LINK
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000; // WRITE_OWNER
const REG_WRITE_DETECT_MASK: u32 = REG_WRITE_MASK | 0x4000_0000 | 0x1000_0000;
const REG_WRITE_DAC_RIGHT: u32 = 0x0004_0000;

struct OwnedHkey(HKEY);

impl Drop for OwnedHkey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn try_open_hklm_key(key: &str, write_dac: bool) -> Result<Option<OwnedHkey>, String> {
    let subkey = crate::registry::parse_hklm_subkey(key).map_err(|e| e.to_string())?;
    let subkey_w = to_wide(subkey);
    let mut hkey = HKEY::default();
    let mut access = REG_KEY_READ;
    if write_dac {
        access |= REG_WRITE_DAC_RIGHT;
    }
    let err = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            None,
            REG_SAM_FLAGS(access),
            &mut hkey,
        )
    };
    if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    if err.is_err() {
        return Err(format!("RegOpenKeyExW({key}) failed: {}", err.0));
    }
    Ok(Some(OwnedHkey(hkey)))
}

fn open_hklm_key(key: &str, write_dac: bool) -> Result<OwnedHkey, String> {
    try_open_hklm_key(key, write_dac)?.ok_or_else(|| format!("registry key not found: {key}"))
}

struct KeySecurity {
    _buf: Vec<u64>,
    present: bool,
    dacl: *mut ACL,
}

impl KeySecurity {
    fn read(hkey: HKEY, key: &str) -> Result<Self, String> {
        let mut size = 0u32;
        unsafe {
            let err = RegGetKeySecurity(hkey, DACL_SECURITY_INFORMATION, None, &mut size);
            if err != ERROR_INSUFFICIENT_BUFFER {
                return Err(format!(
                    "RegGetKeySecurity({key}) size query failed: {}",
                    err.0
                ));
            }
        }
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut got = size;
        let err = unsafe {
            RegGetKeySecurity(
                hkey,
                DACL_SECURITY_INFORMATION,
                Some(PSECURITY_DESCRIPTOR(buf.as_mut_ptr() as *mut c_void)),
                &mut got,
            )
        };
        if err.is_err() {
            return Err(format!("RegGetKeySecurity({key}) failed: {}", err.0));
        }
        let mut present = windows::core::BOOL(0);
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut defaulted = windows::core::BOOL(0);
        let sd = PSECURITY_DESCRIPTOR(buf.as_mut_ptr() as *mut c_void);
        unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) }
            .map_err(|e| format!("GetSecurityDescriptorDacl({key}) failed: {e}"))?;
        Ok(KeySecurity {
            _buf: buf,
            present: present.as_bool(),
            dacl,
        })
    }

    fn dacl(&self) -> Option<*const ACL> {
        if self.present && !self.dacl.is_null() {
            Some(self.dacl as *const ACL)
        } else {
            None
        }
    }
}

fn registry_sid_allow_masks(hkey: HKEY, key: &str, sid: &str) -> Result<Vec<u32>, String> {
    let mut candidates = vec![OwnedSid::parse(sid)?];
    for extra in WELL_KNOWN_ACCOUNT_SIDS {
        if let Ok(known) = OwnedSid::parse(extra) {
            candidates.push(known);
        }
    }
    let security = KeySecurity::read(hkey, key)?;
    let Some(dacl) = security.dacl() else {
        return Ok(Vec::new());
    };
    let mut masks = Vec::new();
    let ace_count = unsafe { (*dacl).AceCount } as u32;
    for index in 0..ace_count {
        let mut ace: *mut c_void = ptr::null_mut();
        unsafe { GetAce(dacl, index, &mut ace) }.map_err(|e| format!("GetAce: {e}"))?;
        let bytes = ace as *const u8;
        if unsafe { *bytes } != 0 {
            continue;
        }
        let ace_flags = unsafe { *bytes.add(1) };
        let ace_sid = unsafe { PSID(bytes.add(8) as *mut c_void) };
        // Explicit ACEs for the sandbox SID are replaced on every apply; only
        // baseline rights from groups/inheritance matter for deciding what
        // explicit grants or denies are still needed.
        if ace_flags & 0x10 == 0 && unsafe { EqualSid(ace_sid, candidates[0].0) }.is_ok() {
            continue;
        }
        if candidates
            .iter()
            .any(|c| unsafe { EqualSid(ace_sid, c.0) }.is_ok())
        {
            let mask = u32::from_le_bytes(unsafe {
                [*bytes.add(4), *bytes.add(5), *bytes.add(6), *bytes.add(7)]
            });
            masks.push(mask);
        }
    }
    Ok(masks)
}

fn registry_explicit_ace_present(hkey: HKEY, key: &str, target: &OwnedSid) -> Result<bool, String> {
    let security = KeySecurity::read(hkey, key)?;
    let Some(dacl) = security.dacl() else {
        return Ok(false);
    };
    let ace_count = unsafe { (*dacl).AceCount } as u32;
    for index in 0..ace_count {
        let mut ace: *mut c_void = ptr::null_mut();
        unsafe { GetAce(dacl, index, &mut ace) }.map_err(|e| format!("GetAce: {e}"))?;
        let bytes = ace as *const u8;
        let ace_type = unsafe { *bytes };
        let ace_flags = unsafe { *bytes.add(1) };
        if matches!(ace_type, 0 | 1) && ace_flags & 0x10 == 0 {
            let ace_sid = unsafe { PSID(bytes.add(8) as *mut c_void) };
            if unsafe { EqualSid(ace_sid, target.0) }.is_ok() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn registry_rewrite_dacl(
    hkey: &OwnedHkey,
    key: &str,
    sid: &str,
    deny: Option<(u32, ACE_FLAGS)>,
    allow: Option<(u32, ACE_FLAGS)>,
) -> Result<(), String> {
    let target = OwnedSid::parse(sid)?;
    let security = KeySecurity::read(hkey.0, key)?;
    // Build the updated DACL explicitly: SetEntriesInAclW's REVOKE_ACCESS
    // drops allow ACEs but can leave an explicit deny ACE for the same
    // trustee behind, which would survive revocation.
    let old_dacl = security.dacl();
    let old_size = old_dacl
        .map(|d| unsafe { (*d).AclSize } as usize)
        .unwrap_or(0);
    let sid_len = unsafe { GetLengthSid(target.0) } as usize;
    let added = deny.iter().count() + allow.iter().count();
    let max_size = (old_size + added * (8 + sid_len) + 8 + 3) & !3;
    let mut buf = vec![0u32; max_size.div_ceil(4)];
    let acl = buf.as_mut_ptr() as *mut ACL;
    let revision = old_dacl
        .map(|d| ACE_REVISION(unsafe { (*d).AclRevision } as u32))
        .filter(|r| *r == ACL_REVISION || *r == ACE_REVISION(4))
        .unwrap_or(ACL_REVISION);
    unsafe {
        InitializeAcl(acl, max_size as u32, revision)
            .map_err(|e| format!("InitializeAcl({key}): {e}"))?;
        if let Some((mask, inheritance)) = deny {
            AddAccessDeniedAceEx(acl, revision, inheritance, mask, target.0)
                .map_err(|e| format!("AddAccessDeniedAceEx({key}): {e}"))?;
        }
        if let Some((mask, inheritance)) = allow {
            AddAccessAllowedAceEx(acl, revision, inheritance, mask, target.0)
                .map_err(|e| format!("AddAccessAllowedAceEx({key}): {e}"))?;
        }
        if let Some(dacl) = old_dacl {
            let ace_count = (*dacl).AceCount as u32;
            for index in 0..ace_count {
                let mut ace: *mut c_void = ptr::null_mut();
                GetAce(dacl, index, &mut ace).map_err(|e| format!("GetAce: {e}"))?;
                let bytes = ace as *const u8;
                let ace_type = *bytes;
                let ace_flags = *bytes.add(1);
                let ace_size = u16::from_le_bytes([*bytes.add(2), *bytes.add(3)]) as u32;
                let is_target_explicit = matches!(ace_type, 0 | 1)
                    && (ace_flags & 0x10 == 0)
                    && EqualSid(PSID(bytes.add(8) as *mut c_void), target.0).is_ok();
                if is_target_explicit {
                    continue;
                }
                AddAce(acl, revision, u32::MAX, ace, ace_size)
                    .map_err(|e| format!("AddAce({key}): {e}"))?;
            }
        }
        let mut sd = SECURITY_DESCRIPTOR::default();
        let sd_ptr = PSECURITY_DESCRIPTOR(&mut sd as *mut SECURITY_DESCRIPTOR as *mut c_void);
        InitializeSecurityDescriptor(sd_ptr, 1)
            .map_err(|e| format!("InitializeSecurityDescriptor({key}): {e}"))?;
        SetSecurityDescriptorDacl(sd_ptr, true, Some(acl as *const ACL), false)
            .map_err(|e| format!("SetSecurityDescriptorDacl({key}): {e}"))?;
        let err = RegSetKeySecurity(hkey.0, DACL_SECURITY_INFORMATION, sd_ptr);
        if err.is_err() {
            return Err(format!("RegSetKeySecurity({key}) failed: {}", err.0));
        }
    }
    Ok(())
}

pub fn registry_acl_grant_sid(key: &str, sid: &str, access: MappingAccess) -> Result<(), String> {
    crate::registry::validate_registry_key(key).map_err(|e| e.to_string())?;
    let _ = OwnedSid::parse(sid)?;
    match access {
        MappingAccess::ReadOnly => {
            let hkey = open_hklm_key(key, false)?;
            let masks = registry_sid_allow_masks(hkey.0, key, sid)?;
            let has_read = masks.iter().any(|m| m & REG_KEY_READ == REG_KEY_READ);
            let writable = masks.iter().any(|m| m & REG_WRITE_DETECT_MASK != 0);
            let deny = writable.then_some((REG_WRITE_MASK, SUB_CONTAINERS_AND_OBJECTS_INHERIT));
            let allow = (!has_read).then_some((REG_KEY_READ, SUB_CONTAINERS_AND_OBJECTS_INHERIT));
            if deny.is_none()
                && allow.is_none()
                && !registry_explicit_ace_present_hkey(&hkey, key, sid)?
            {
                return Ok(());
            }
            let write_key = open_hklm_key(key, true)?;
            registry_rewrite_dacl(&write_key, key, sid, deny, allow)
        }
        MappingAccess::ReadWrite => {
            let result = (|| -> Result<(), String> {
                let write_key = open_hklm_key(key, true)?;
                registry_rewrite_dacl(
                    &write_key,
                    key,
                    sid,
                    None,
                    Some((
                        REG_KEY_READ | REG_WRITE_MASK,
                        SUB_CONTAINERS_AND_OBJECTS_INHERIT,
                    )),
                )
            })();
            match result {
                Ok(()) => Ok(()),
                Err(e) => {
                    let hkey = open_hklm_key(key, false)?;
                    let masks = registry_sid_allow_masks(hkey.0, key, sid)?;
                    let full = REG_KEY_READ | REG_WRITE_MASK;
                    if masks.iter().any(|m| m & full == full) {
                        Ok(())
                    } else {
                        Err(e)
                    }
                }
            }
        }
    }
}

fn registry_explicit_ace_present_hkey(
    hkey: &OwnedHkey,
    key: &str,
    sid: &str,
) -> Result<bool, String> {
    let target = OwnedSid::parse(sid)?;
    registry_explicit_ace_present(hkey.0, key, &target)
}

pub fn registry_acl_revoke_sid(key: &str, sid: &str) -> Result<(), String> {
    crate::registry::validate_registry_key(key).map_err(|e| e.to_string())?;
    let target = OwnedSid::parse(sid)?;
    let Some(hkey) = try_open_hklm_key(key, false)? else {
        return Ok(());
    };
    if !registry_explicit_ace_present(hkey.0, key, &target)? {
        return Ok(());
    }
    drop(hkey);
    let write_key = open_hklm_key(key, true)?;
    registry_rewrite_dacl(&write_key, key, sid, None, None)
}

pub fn registry_sid_has_ace(key: &str, sid: &str) -> Result<bool, String> {
    crate::registry::validate_registry_key(key).map_err(|e| e.to_string())?;
    let target = OwnedSid::parse(sid)?;
    let Some(hkey) = try_open_hklm_key(key, false)? else {
        return Ok(false);
    };
    registry_explicit_ace_present(hkey.0, key, &target)
}

// ---- WFP network filtering ----

const WFP_PROVIDER_KEY: GUID = GUID::from_u128(0x7a5c9e21_4b6d_4f83_9c1e_2d8f6a3b5c7e);
const RPC_C_AUTHN_WINNT: u32 = 10;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;

struct WfpEngine(HANDLE);

impl WfpEngine {
    fn open() -> Result<Self, String> {
        let mut handle = HANDLE::default();
        let status =
            unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut handle) };
        if status != 0 {
            return Err(wfp_error("FwpmEngineOpen0", status));
        }
        Ok(WfpEngine(handle))
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

fn wfp_error(what: &str, code: u32) -> String {
    format!("{what} failed: WFP error 0x{code:08x}")
}

/// Replaces all isobox WFP filters tagged with `box_id` according to `policy`.
pub fn apply_network_policy(box_id: &BoxId, policy: &NetworkPolicy) -> Result<(), String> {
    apply_network_policy_report(box_id, policy).map(|_| ())
}

/// Like [`apply_network_policy`], returning a degradation warning when the
/// ICMP echo policy cannot be enforced (driver unavailable) while TCP/UDP
/// filtering is still applied.
pub fn apply_network_policy_report(
    box_id: &BoxId,
    policy: &NetworkPolicy,
) -> Result<Option<String>, String> {
    let resolved_ips = if matches!(policy.mode, crate::policy::NetworkMode::AllowList) {
        crate::platform::net::resolve_domains(&policy.domains)?
    } else {
        Vec::new()
    };
    let rules = plan_network_filters_resolved(policy, &resolved_ips);
    let icmp_plan = plan_icmp_policy(policy, &resolved_ips);
    if rules.is_empty() {
        // Allow-all: best-effort cleanup of previously installed filters.
        // Only elevated callers can touch WFP; non-elevated callers have none.
        if crate::elevated_helper::is_process_elevated().unwrap_or(false) {
            let engine = WfpEngine::open()?;
            ensure_wfp_provider(&engine)?;
            delete_wfp_filters_in_engine(&engine, box_id)?;
            if let Ok(sid_str) = lookup_account_sid(box_id.as_str()) {
                return apply_driver_icmp_policy(box_id, &sid_str, &icmp_plan);
            }
        }
        return Ok(None);
    }
    let engine = WfpEngine::open()?;
    ensure_wfp_provider(&engine)?;
    delete_wfp_filters_in_engine(&engine, box_id)?;
    let sid_str = lookup_account_sid(box_id.as_str())?;
    let sid_sd = OwnedSd::for_sid(&sid_str)?;
    let sd_size = unsafe { GetSecurityDescriptorLength(sid_sd.0) };
    let mut sd_blob = FWP_BYTE_BLOB {
        size: sd_size,
        data: sid_sd.0.0 as *mut u8,
    };
    let mut name_w = to_wide(box_id.as_str());
    let result = (|| -> Result<Option<String>, String> {
        for rule in &rules {
            add_wfp_filter(&engine, &mut name_w, rule, &mut sd_blob)?;
        }
        apply_driver_icmp_policy(box_id, &sid_str, &icmp_plan)
    })();
    if result.is_err() {
        let _ = delete_wfp_filters_in_engine(&engine, box_id);
    }
    result
}

/// Replaces explicit outbound network rule filters (separate WFP display name)
/// for `box_id` while leaving base network policy filters intact.
pub fn apply_network_rules(box_id: &BoxId, rules: &NetworkRuleSet) -> Result<(), String> {
    rules
        .validate()
        .map_err(|e| format!("invalid network rules: {e}"))?;
    let sid_str = lookup_account_sid(box_id.as_str())?;
    let engine = WfpEngine::open()?;
    ensure_wfp_provider(&engine)?;
    let rules_name = wfp_rule_filter_name(box_id);
    let mut name_w = to_wide(&rules_name);
    let result = (|| -> Result<(), String> {
        delete_wfp_filters_named(&engine, &rules_name)?;
        let mut resolved: Vec<(String, Vec<std::net::IpAddr>)> = Vec::new();
        for rule in &rules.rules {
            if !rule.enabled {
                continue;
            }
            if let Some(domain) = &rule.domain {
                if !resolved
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case(domain))
                {
                    let ips = crate::platform::net::resolve_domains(std::slice::from_ref(domain))?;
                    resolved.push((domain.clone(), ips));
                }
            }
        }
        let filters = plan_network_rule_filters(rules, &resolved);
        if filters.is_empty() {
            return Ok(());
        }
        let sid_sd = OwnedSd::for_sid(&sid_str)?;
        let sd_size = unsafe { GetSecurityDescriptorLength(sid_sd.0) };
        let mut sd_blob = FWP_BYTE_BLOB {
            size: sd_size,
            data: sid_sd.0.0 as *mut u8,
        };
        for filter in &filters {
            add_wfp_filter(&engine, &mut name_w, filter, &mut sd_blob)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = delete_wfp_filters_named(&engine, &rules_name);
    }
    result
}

fn wfp_rule_filter_name(box_id: &BoxId) -> String {
    format!("{}#network-rules", box_id.as_str())
}

/// Replaces explicit inbound network rule filters (separate WFP display name)
/// for `box_id` while leaving base network policy filters intact.
pub fn apply_inbound_rules(box_id: &BoxId, rules: &InboundRuleSet) -> Result<(), String> {
    rules.validate().map_err(|e| e.to_string())?;
    let sid_str = lookup_account_sid(box_id.as_str())?;
    let engine = WfpEngine::open()?;
    ensure_wfp_provider(&engine)?;
    let rules_name = wfp_inbound_filter_name(box_id);
    let mut name_w = to_wide(&rules_name);
    let result = (|| -> Result<(), String> {
        delete_wfp_filters_named(&engine, &rules_name)?;
        let filters = plan_inbound_rule_filters(rules);
        if filters.is_empty() {
            return Ok(());
        }
        let sid_sd = OwnedSd::for_sid(&sid_str)?;
        let sd_size = unsafe { GetSecurityDescriptorLength(sid_sd.0) };
        let mut sd_blob = FWP_BYTE_BLOB {
            size: sd_size,
            data: sid_sd.0.0 as *mut u8,
        };
        for filter in &filters {
            add_wfp_filter(&engine, &mut name_w, filter, &mut sd_blob)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = delete_wfp_filters_named(&engine, &rules_name);
    }
    result
}

fn wfp_inbound_filter_name(box_id: &BoxId) -> String {
    format!("{}#inbound-rules", box_id.as_str())
}

/// Replaces the per-box DNS egress filters (plain DNS 53 and optional DoT
/// 853) while leaving base network policy and explicit rule filters intact.
pub fn apply_dns_policy(box_id: &BoxId, policy: &DnsPolicy) -> Result<(), String> {
    policy
        .validate()
        .map_err(|e| format!("invalid DNS policy: {e}"))?;
    let sid_str = lookup_account_sid(box_id.as_str())?;
    let engine = WfpEngine::open()?;
    ensure_wfp_provider(&engine)?;
    let dns_name = wfp_dns_filter_name(box_id);
    let mut name_w = to_wide(&dns_name);
    let result = (|| -> Result<(), String> {
        delete_wfp_filters_named(&engine, &dns_name)?;
        let filters = plan_dns_policy_filters(policy);
        if filters.is_empty() {
            return Ok(());
        }
        let sid_sd = OwnedSd::for_sid(&sid_str)?;
        let sd_size = unsafe { GetSecurityDescriptorLength(sid_sd.0) };
        let mut sd_blob = FWP_BYTE_BLOB {
            size: sd_size,
            data: sid_sd.0.0 as *mut u8,
        };
        for filter in &filters {
            add_wfp_filter(&engine, &mut name_w, filter, &mut sd_blob)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = delete_wfp_filters_named(&engine, &dns_name);
    }
    result
}

fn wfp_dns_filter_name(box_id: &BoxId) -> String {
    format!("{}#dns-policy", box_id.as_str())
}

/// Replaces the per-box forced proxy WFP filters: all outbound connects are
/// blocked except TCP to the loopback proxy endpoint.
pub fn apply_proxy_policy(box_id: &BoxId, policy: &ProxyPolicy) -> Result<(), String> {
    policy.validate_for_apply().map_err(|e| e.to_string())?;
    let sid_str = lookup_account_sid(box_id.as_str())?;
    let engine = WfpEngine::open()?;
    ensure_wfp_provider(&engine)?;
    let proxy_name = wfp_proxy_filter_name(box_id);
    let mut name_w = to_wide(&proxy_name);
    let result = (|| -> Result<(), String> {
        delete_wfp_filters_named(&engine, &proxy_name)?;
        let filters = plan_proxy_policy_filters(policy);
        if filters.is_empty() {
            return Ok(());
        }
        let sid_sd = OwnedSd::for_sid(&sid_str)?;
        let sd_size = unsafe { GetSecurityDescriptorLength(sid_sd.0) };
        let mut sd_blob = FWP_BYTE_BLOB {
            size: sd_size,
            data: sid_sd.0.0 as *mut u8,
        };
        for filter in &filters {
            add_wfp_filter(&engine, &mut name_w, filter, &mut sd_blob)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = delete_wfp_filters_named(&engine, &proxy_name);
    }
    result
}

fn wfp_proxy_filter_name(box_id: &BoxId) -> String {
    format!("{}#proxy-policy", box_id.as_str())
}

fn apply_driver_icmp_policy(
    box_id: &BoxId,
    sid: &str,
    plan: &IcmpPlan,
) -> Result<Option<String>, String> {
    use crate::driver::{DriverError, KernelDriverClient};
    match crate::driver::query_driver_version(&KernelDriverClient) {
        Ok(version) => {
            if let Err(e) = crate::driver::driver_version_compatible(version) {
                return Err(format!("apply ICMP policy: {e}"));
            }
        }
        Err(DriverError::Unavailable(msg)) => {
            return classify_icmp_driver_result(plan, Err(DriverError::Unavailable(msg)));
        }
        Err(e) => return Err(format!("apply ICMP policy: {e}")),
    }
    let driver_policy = build_driver_icmp_policy(box_id, sid, plan);
    let result = crate::driver::apply_icmp_policy(&KernelDriverClient, &driver_policy);
    classify_icmp_driver_result(plan, result)
}

fn build_driver_icmp_policy(
    box_id: &BoxId,
    sid: &str,
    plan: &IcmpPlan,
) -> crate::driver::DriverIcmpPolicy {
    use crate::driver::{DriverIcmpCidr, DriverIcmpPolicy};
    match plan {
        IcmpPlan::AllowAll => DriverIcmpPolicy {
            box_id: box_id.clone(),
            sid: sid.to_owned(),
            mode: 0,
            cidrs: Vec::new(),
        },
        IcmpPlan::DenyAll => DriverIcmpPolicy {
            box_id: box_id.clone(),
            sid: sid.to_owned(),
            mode: 1,
            cidrs: Vec::new(),
        },
        IcmpPlan::AllowList(cidrs) => DriverIcmpPolicy {
            box_id: box_id.clone(),
            sid: sid.to_owned(),
            mode: 2,
            cidrs: cidrs
                .iter()
                .map(|c| DriverIcmpCidr {
                    addr: c.addr,
                    prefix: c.prefix,
                    is_v6: c.is_v6,
                })
                .collect(),
        },
    }
}

/// Maps a driver ICMP policy result to an optional degradation warning:
/// allow-all needs no driver; restrictive policies degrade with a warning
/// when the driver is absent and fail on any other driver error.
pub fn classify_icmp_driver_result(
    plan: &IcmpPlan,
    result: Result<(), crate::driver::DriverError>,
) -> Result<Option<String>, String> {
    use crate::driver::DriverError;
    match result {
        Ok(()) => Ok(None),
        Err(DriverError::Unavailable(msg)) => match plan {
            IcmpPlan::AllowAll => Ok(None),
            _ => Ok(Some(format!(
                "ICMP echo policy not enforced: kernel driver unavailable ({msg}); TCP/UDP filtering remains active"
            ))),
        },
        Err(e) => Err(format!("apply ICMP policy: {e}")),
    }
}

/// Self-relative security descriptor granting one SID the WFP match-filter
/// right (required by FWPM_CONDITION_ALE_USER_ID).
struct OwnedSd(PSECURITY_DESCRIPTOR);

impl OwnedSd {
    fn for_sid(sid: &str) -> Result<Self, String> {
        let sddl = format!("D:(A;;{:x};;;{sid})", FWP_ACTRL_MATCH_FILTER);
        let sddl_w = to_wide(&sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .map_err(|e| format!("invalid condition security descriptor: {e}"))?;
        }
        Ok(OwnedSd(sd))
    }
}

impl Drop for OwnedSd {
    fn drop(&mut self) {
        unsafe {
            LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

fn delete_wfp_filters_for_box(box_id: &BoxId) -> Result<(), String> {
    let engine = WfpEngine::open()?;
    delete_wfp_filters_in_engine(&engine, box_id)
}

fn ensure_wfp_provider(engine: &WfpEngine) -> Result<(), String> {
    let mut name_w = to_wide("isobox");
    let provider = FWPM_PROVIDER0 {
        providerKey: WFP_PROVIDER_KEY,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name_w.as_mut_ptr()),
            description: PWSTR::null(),
        },
        flags: 0,
        providerData: Default::default(),
        serviceName: PWSTR::null(),
    };
    let status = unsafe { FwpmProviderAdd0(engine.0, &provider, None) };
    if status != 0 && status != FWP_E_ALREADY_EXISTS {
        return Err(wfp_error("FwpmProviderAdd0", status));
    }
    Ok(())
}

fn delete_wfp_filters_in_engine(engine: &WfpEngine, box_id: &BoxId) -> Result<(), String> {
    delete_wfp_filters_named(engine, box_id.as_str())?;
    delete_wfp_filters_named(engine, &wfp_rule_filter_name(box_id))?;
    delete_wfp_filters_named(engine, &wfp_inbound_filter_name(box_id))?;
    delete_wfp_filters_named(engine, &wfp_dns_filter_name(box_id))?;
    delete_wfp_filters_named(engine, &wfp_proxy_filter_name(box_id))
}

fn delete_wfp_filters_named(engine: &WfpEngine, target_name: &str) -> Result<(), String> {
    let mut enum_handle = HANDLE::default();
    let status = unsafe { FwpmFilterCreateEnumHandle0(engine.0, None, &mut enum_handle) };
    if status != 0 {
        return Err(wfp_error("FwpmFilterCreateEnumHandle0", status));
    }
    let result = (|| -> Result<(), String> {
        let mut keys = Vec::new();
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
            let mut returned = 0u32;
            let status =
                unsafe { FwpmFilterEnum0(engine.0, enum_handle, 128, &mut entries, &mut returned) };
            if status != 0 {
                return Err(wfp_error("FwpmFilterEnum0", status));
            }
            if returned > 0 && !entries.is_null() {
                let list = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
                for &filter_ptr in list {
                    if filter_ptr.is_null() {
                        continue;
                    }
                    let filter = unsafe { &*filter_ptr };
                    if filter.providerKey.is_null() {
                        continue;
                    }
                    if unsafe { *filter.providerKey } != WFP_PROVIDER_KEY {
                        continue;
                    }
                    if filter.displayData.name.is_null() {
                        continue;
                    }
                    let name = unsafe { filter.displayData.name.to_string() }.unwrap_or_default();
                    if name == target_name {
                        keys.push(filter.filterKey);
                    }
                }
            }
            if !entries.is_null() {
                unsafe {
                    let mut raw = entries as *mut c_void;
                    FwpmFreeMemory0(&mut raw);
                }
            }
            if returned == 0 {
                break;
            }
        }
        for key in keys {
            let status = unsafe { FwpmFilterDeleteByKey0(engine.0, &key) };
            if status != 0 && status != FWP_E_FILTER_NOT_FOUND {
                return Err(wfp_error("FwpmFilterDeleteByKey0", status));
            }
        }
        Ok(())
    })();
    unsafe {
        let _ = FwpmFilterDestroyEnumHandle0(engine.0, enum_handle);
    }
    result
}

// Mask structs live on the stack and are only filled on the matching branch;
// they are kept alive until FwpmFilterAdd0 returns.
#[allow(unused_assignments)]
fn add_wfp_filter(
    engine: &WfpEngine,
    name_w: &mut [u16],
    rule: &FilterRule,
    sd_blob: &mut FWP_BYTE_BLOB,
) -> Result<(), String> {
    let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(5);
    conditions.push(FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_USER_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                sd: sd_blob as *mut FWP_BYTE_BLOB,
            },
        },
    });
    let mut v4_mask = FWP_V4_ADDR_AND_MASK { addr: 0, mask: 0 };
    let mut v6_mask = FWP_V6_ADDR_AND_MASK {
        addr: [0u8; 16],
        prefixLength: 0,
    };
    if let Some(remote) = &rule.remote {
        match remote {
            RemoteAddr::V4 { addr, mask } => {
                // FWP_V4_ADDR_AND_MASK uses host byte order.
                v4_mask = FWP_V4_ADDR_AND_MASK {
                    addr: *addr,
                    mask: *mask,
                };
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &mut v4_mask as *mut _,
                        },
                    },
                });
            }
            RemoteAddr::V6 { addr, prefix } => {
                v6_mask = FWP_V6_ADDR_AND_MASK {
                    addr: *addr,
                    prefixLength: *prefix,
                };
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut v6_mask as *mut _,
                        },
                    },
                });
            }
        }
    }
    if let Some(protocol) = rule.protocol {
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protocol },
            },
        });
    }
    if let Some(port) = rule.remote_port {
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
            },
        });
    }
    let mut local_port_range: Option<FWP_RANGE0> = None;
    if let Some((start, end)) = rule.local_port_range {
        if start == end {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: start },
                },
            });
        } else {
            local_port_range = Some(FWP_RANGE0 {
                valueLow: FWP_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_VALUE0_0 { uint16: start },
                },
                valueHigh: FWP_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_VALUE0_0 { uint16: end },
                },
            });
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                matchType: FWP_MATCH_RANGE,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_RANGE_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        rangeValue: local_port_range.as_mut().unwrap() as *mut FWP_RANGE0,
                    },
                },
            });
        }
    }
    let provider_key = WFP_PROVIDER_KEY;
    let filter = FWPM_FILTER0 {
        filterKey: random_guid()?,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name_w.as_mut_ptr()),
            description: PWSTR::null(),
        },
        providerKey: &provider_key as *const GUID as *mut GUID,
        layerKey: match (rule.inbound, rule.ipv6) {
            (false, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            (false, true) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            (true, false) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            (true, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        },
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: rule.weight },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: if rule.permit {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            },
            Anonymous: Default::default(),
        },
        ..Default::default()
    };
    let status = unsafe { FwpmFilterAdd0(engine.0, &filter, None, None) };
    if status != 0 {
        return Err(wfp_error("FwpmFilterAdd0", status));
    }
    Ok(())
}

fn random_guid() -> Result<GUID, String> {
    let mut bytes = [0u8; 16];
    crate::platform::crypto::random_bytes(&mut bytes).map_err(|e| format!("random guid: {e}"))?;
    Ok(GUID {
        data1: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        data2: u16::from_le_bytes([bytes[4], bytes[5]]),
        data3: u16::from_le_bytes([bytes[6], bytes[7]]),
        data4: [
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ],
    })
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
