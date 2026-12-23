//! Registry virtualization via `CmRegisterCallbackEx`.
//!
//! Writes to unmapped HKLM/HKCR keys of sandboxed processes are redirected to
//! the box's virtual registry tree under the sandbox account's own HKCU hive:
//! `\Registry\User\<sid>\Software\IsoboxVirtual\{Keys,.tombstones,ValueTombstones}\...`.
//! Read-only opens fall back to the host key; virtual key handles merge host
//! values/subkeys and hide tombstoned entries.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use isobox_driver_core::{audit, reg_value_rules, reg_virt, rules, wire};
use wdk_sys::ntddk::{
    CmCallbackGetKeyObjectIDEx, CmCallbackReleaseKeyObjectIDEx, CmRegisterCallbackEx,
    CmSetCallbackObjectContext, CmUnRegisterCallback, ExGetPreviousMode,
    KeAcquireSpinLockRaiseToDpc, KeGetCurrentIrql, KeInitializeSpinLock, KeReleaseSpinLock,
    ObReferenceObjectByHandle, ProbeForRead, ProbeForWrite, PsGetCurrentThreadId, ZwClose,
    ZwCreateKey, ZwDeleteValueKey, ZwEnumerateKey, ZwEnumerateValueKey, ZwOpenKey, ZwOpenKeyEx,
    ZwQueryKey, ZwQueryValueKey, ZwSetValueKey,
};
use wdk_sys::{
    HANDLE, KSPIN_LOCK, LARGE_INTEGER, NTSTATUS, OBJECT_ATTRIBUTES, PULONG, PUNICODE_STRING, PVOID,
    STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER,
    STATUS_NOT_SUPPORTED, STATUS_SUCCESS, STATUS_UNSUCCESSFUL, UNICODE_STRING,
};

use super::{current_process_sid, Policy, POLICIES, POLICY_COUNT, REG_RULES, REG_VALUE_RULES};

const STATUS_CALLBACK_BYPASS: NTSTATUS = wdk_sys::STATUS_CALLBACK_BYPASS;
const STATUS_KEY_HAS_CHILDREN: NTSTATUS = wdk_sys::STATUS_KEY_HAS_CHILDREN;
const STATUS_NO_MORE_ENTRIES: NTSTATUS = -2_147_483_622;
const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = wdk_sys::STATUS_OBJECT_NAME_NOT_FOUND;
const STATUS_OBJECT_PATH_NOT_FOUND: NTSTATUS = wdk_sys::STATUS_OBJECT_PATH_NOT_FOUND;
const STATUS_OBJECT_NAME_COLLISION: NTSTATUS = wdk_sys::STATUS_OBJECT_NAME_COLLISION;
const REG_COPY_MAX_DEPTH: u32 = 16;
const REG_COPY_MAX_NODES: usize = 4096;

const KEY_ALL_ACCESS: u32 = 0x000F_003F;
const KEY_READ: u32 = 0x0002_0019;
const KEY_QUERY_VALUE: u32 = 0x0000_0001;
const KEY_SET_VALUE: u32 = 0x0000_0002;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const OBJ_KERNEL_HANDLE: u32 = 0x0000_0200;
const REG_OPTION_NON_VOLATILE: u32 = 0;
const REG_OPENED_EXISTING_KEY: u32 = 2;
const REG_CREATED_NEW_KEY: u32 = 1;
const REG_BINARY: u32 = 3;
const KEY_VALUE_BASIC_INFORMATION: i32 = 0;
const KEY_VALUE_FULL_INFORMATION: i32 = 1;
const KEY_BASIC_INFORMATION: i32 = 0;
const KEY_NODE_INFORMATION_CLASS: i32 = 1;
const KEY_FULL_INFORMATION: i32 = 2;
const KEY_NAME_INFORMATION_CLASS: i32 = 3;
const KEY_CACHED_INFORMATION_CLASS: i32 = 4;

const REG_ALTITUDE: [u16; 6] = [
    b'3' as u16, b'7' as u16, b'0' as u16, b'0' as u16, b'0' as u16, b'0' as u16,
];

static REG_COOKIE: AtomicI64 = AtomicI64::new(0);
static REG_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Per-thread reentrancy guard for registry operations issued by the driver
/// itself (virtual storage lookups/creation). Fixed capacity so no allocation
/// happens while the spinlock is held.
struct SuppressTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    entries: UnsafeCell<[usize; 128]>,
    count: UnsafeCell<usize>,
}

unsafe impl Sync for SuppressTable {}

impl SuppressTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            entries: UnsafeCell::new([0; 128]),
            count: UnsafeCell::new(0),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    fn locked<R>(&self, f: impl FnOnce(&mut [usize; 128], &mut usize) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.entries.get(), &mut *self.count.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    fn push(&self, tid: usize) {
        self.locked(|entries, count| {
            if *count < entries.len() {
                entries[*count] = tid;
                *count += 1;
            }
        });
    }

    fn pop(&self, tid: usize) {
        self.locked(|entries, count| {
            if let Some(pos) = entries[..*count].iter().rposition(|&t| t == tid) {
                entries[pos] = entries[*count - 1];
                *count -= 1;
            }
        });
    }

    fn contains(&self, tid: usize) -> bool {
        self.locked(|entries, count| entries[..*count].contains(&tid))
    }
}

static REG_SUPPRESS: SuppressTable = SuppressTable::new();

pub unsafe fn init() {
    unsafe { REG_SUPPRESS.init() };
}

fn current_thread_id() -> usize {
    unsafe { PsGetCurrentThreadId() as usize }
}

unsafe fn with_suppressed<R>(f: impl FnOnce() -> R) -> R {
    let tid = current_thread_id();
    REG_SUPPRESS.push(tid);
    let result = f();
    REG_SUPPRESS.pop(tid);
    result
}

fn suppressed_now() -> bool {
    REG_SUPPRESS.contains(current_thread_id())
}

fn current_cookie() -> LARGE_INTEGER {
    let mut li = LARGE_INTEGER::default();
    li.QuadPart = REG_COOKIE.load(Ordering::Acquire);
    li
}

// `slice::as_ptr` on an empty slice returns a dangling aligned pointer (0x2
// for u16). Verifier rejects that when it reaches a Zw API as Buffer, so use
// a real static buffer for empty registry value names such as "(Default)".
static EMPTY_UNICODE_NAME: [u16; 1] = [0];

fn k_unicode(units: &[u16]) -> UNICODE_STRING {
    let buffer = if units.is_empty() {
        EMPTY_UNICODE_NAME.as_ptr() as *mut u16
    } else {
        units.as_ptr() as *mut u16
    };
    UNICODE_STRING {
        Length: (units.len() * 2) as u16,
        MaximumLength: (units.len() * 2) as u16,
        Buffer: buffer,
    }
}

unsafe fn close_handle(handle: HANDLE) {
    if !handle.is_null() {
        let _ = unsafe { ZwClose(handle) };
    }
}

unsafe fn reg_open_path_ex(path: &[u16], access: u32, options: u32) -> Result<HANDLE, NTSTATUS> {
    if path.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    unsafe {
        with_suppressed(|| {
            let mut name = k_unicode(path);
            let mut oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: null_mut(),
                ObjectName: &mut name,
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                SecurityDescriptor: null_mut(),
                SecurityQualityOfService: null_mut(),
            };
            let mut handle: HANDLE = null_mut();
            let status = if options == 0 {
                ZwOpenKey(&mut handle, access, &mut oa)
            } else {
                ZwOpenKeyEx(&mut handle, access, &mut oa, options)
            };
            if status < 0 {
                Err(status)
            } else {
                Ok(handle)
            }
        })
    }
}

unsafe fn reg_open_path(path: &[u16], access: u32) -> Result<HANDLE, NTSTATUS> {
    unsafe { reg_open_path_ex(path, access, 0) }
}

unsafe fn reg_create_path(path: &[u16], access: u32, options: u32) -> Result<(HANDLE, u32), NTSTATUS> {
    if path.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    unsafe {
        with_suppressed(|| {
            let mut name = k_unicode(path);
            let mut oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: null_mut(),
                ObjectName: &mut name,
                Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                SecurityDescriptor: null_mut(),
                SecurityQualityOfService: null_mut(),
            };
            let mut handle: HANDLE = null_mut();
            let mut disposition = 0u32;
            let status = ZwCreateKey(
                &mut handle,
                access,
                &mut oa,
                0,
                null_mut(),
                options & 0xFFFF,
                &mut disposition,
            );
            if status < 0 {
                Err(status)
            } else {
                Ok((handle, disposition))
            }
        })
    }
}

fn ascii_ci(a: &[u16], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).all(|(&x, &y)| {
        let folded = if (b'a' as u16..=b'z' as u16).contains(&x) {
            x - (b'a' as u16) + (b'A' as u16)
        } else {
            x
        };
        folded == y.to_ascii_uppercase() as u16
    })
}

/// Index of the separator after `\Registry\User\<sid>`; ancestors before this
/// point already exist.
fn user_hive_base_end(path: &[u16]) -> Option<usize> {
    const PREFIX: &[u8] = b"\\Registry\\User\\";
    if path.len() < PREFIX.len() || !ascii_ci(&path[..PREFIX.len()], PREFIX) {
        return None;
    }
    let mut i = PREFIX.len();
    let start = i;
    while i < path.len() && path[i] != b'\\' as u16 {
        i += 1;
    }
    if i == start {
        return None;
    }
    Some(i)
}

unsafe fn reg_create_with_ancestors(
    path: &[u16],
    access: u32,
    options: u32,
) -> Result<(HANDLE, u32), NTSTATUS> {
    let base = user_hive_base_end(path).ok_or(STATUS_INVALID_PARAMETER)?;
    let mut i = base;
    while i < path.len() {
        if path[i] == b'\\' as u16 && i > base {
            let (h, _) = unsafe { reg_create_path(&path[..i], KEY_ALL_ACCESS, REG_OPTION_NON_VOLATILE) }?;
            unsafe { close_handle(h) };
        }
        i += 1;
    }
    unsafe { reg_create_path(path, access, options) }
}

fn fold_u16(c: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&c) {
        c - (b'a' as u16) + (b'A' as u16)
    } else {
        c
    }
}

fn host_dos_to_native(host_dos: &[u16]) -> Option<Vec<u16>> {
    if host_dos.len() < 4 || !ascii_ci(&host_dos[..4], b"HKLM") {
        return None;
    }
    if host_dos.len() > 4 && host_dos[4] != b'\\' as u16 {
        return None;
    }
    let mut out: Vec<u16> = b"\\REGISTRY\\MACHINE".iter().map(|&b| b as u16).collect();
    out.extend_from_slice(&host_dos[4..]);
    Some(out)
}

fn reg_config_mappings(policy: &Policy) -> Vec<reg_virt::RegMapping<'_>> {
    policy
        .registry_mappings
        .iter()
        .map(|m| reg_virt::RegMapping {
            key: &m.key,
            access: m.access,
        })
        .collect()
}

fn route_for(policy: &Policy, host_dos: &[u16], access: reg_virt::RegAccess) -> reg_virt::RegRoute {
    let mappings = reg_config_mappings(policy);
    let cfg = reg_virt::RegVirtConfig {
        virtual_base: &policy.reg_virtual_base,
        mappings: &mappings,
        registry_enabled: (policy.flags & wire::WIRE_FLAG_DENY_WRITES) == 0,
    };
    reg_virt::route_path(&cfg, host_dos, access)
}

fn build_storage_path(policy: &Policy, host_dos: &[u16], kind: u8) -> Option<Vec<u16>> {
    let mappings = reg_config_mappings(policy);
    let cfg = reg_virt::RegVirtConfig {
        virtual_base: &policy.reg_virtual_base,
        mappings: &mappings,
        registry_enabled: (policy.flags & wire::WIRE_FLAG_DENY_WRITES) == 0,
    };
    let mut out = vec![0u16; policy.reg_virtual_base.len() + host_dos.len() + 64];
    let len = match kind {
        0 => reg_virt::build_virtual_path(&cfg, host_dos, false, &mut out),
        1 => reg_virt::build_virtual_path(&cfg, host_dos, true, &mut out),
        _ => reg_virt::build_value_tombstone_path(&cfg, host_dos, &mut out),
    }?;
    out.truncate(len);
    Some(out)
}

struct RegObjectCtx {
    box_id: [u8; 32],
    host_dos: Vec<u16>,
    host_native: Vec<u16>,
    virtual_native: Vec<u16>,
    tombstone_native: Vec<u16>,
    value_tomb_native: Vec<u16>,
}

unsafe fn attach_context_paths(
    object: PVOID,
    box_id: [u8; 32],
    host_dos: Vec<u16>,
    host_native: Vec<u16>,
    virtual_native: Vec<u16>,
    tombstone_native: Vec<u16>,
    value_tomb_native: Vec<u16>,
) -> Result<(), NTSTATUS> {
    if object.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let ctx_ptr = Box::into_raw(Box::new(RegObjectCtx {
        box_id,
        host_dos,
        host_native,
        virtual_native,
        tombstone_native,
        value_tomb_native,
    }));
    let mut cookie = current_cookie();
    let mut old: PVOID = null_mut();
    let status = unsafe {
        CmSetCallbackObjectContext(
            object,
            &mut cookie,
            ctx_ptr as *mut c_void,
            &mut old,
        )
    };
    if status < 0 {
        drop(unsafe { Box::from_raw(ctx_ptr) });
        return Err(status);
    }
    if !old.is_null() {
        drop(unsafe { Box::from_raw(old as *mut RegObjectCtx) });
    }
    Ok(())
}

unsafe fn attach_context(
    policy: &Policy,
    object: PVOID,
    host_dos: &[u16],
) -> Result<(), NTSTATUS> {
    if object.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let host_native = host_dos_to_native(host_dos).ok_or(STATUS_INVALID_PARAMETER)?;
    let virtual_native =
        build_storage_path(policy, host_dos, 0).ok_or(STATUS_INVALID_PARAMETER)?;
    let tombstone_native =
        build_storage_path(policy, host_dos, 1).ok_or(STATUS_INVALID_PARAMETER)?;
    let value_tomb_native =
        build_storage_path(policy, host_dos, 2).ok_or(STATUS_INVALID_PARAMETER)?;
    unsafe {
        attach_context_paths(
            object,
            policy.box_id,
            host_dos.to_vec(),
            host_native,
            virtual_native,
            tombstone_native,
            value_tomb_native,
        )
    }
}

unsafe fn finish_bypass(
    policy: &Policy,
    info: &mut wdk_sys::REG_CREATE_KEY_INFORMATION_V1,
    handle: HANDLE,
    host_dos: &[u16],
    granted: u32,
    disposition: Option<u32>,
) -> NTSTATUS {
    let mut object: PVOID = null_mut();
    let status = unsafe {
        ObReferenceObjectByHandle(
            handle,
            0,
            null_mut(),
            0,
            &mut object,
            null_mut(),
        )
    };
    unsafe { close_handle(handle) };
    if status < 0 {
        return status;
    }
    if object.is_null() {
        return STATUS_UNSUCCESSFUL;
    }
    if let Err(st) = unsafe { attach_context(policy, object, host_dos) } {
        unsafe { super::flt::ObfDereferenceObject(object as *mut c_void) };
        return st;
    }
    if info.ResultObject.is_null() {
        unsafe { super::flt::ObfDereferenceObject(object as *mut c_void) };
        return wdk_sys::STATUS_INVALID_PARAMETER;
    }
    unsafe { *info.ResultObject = object };
    info.GrantedAccess = granted;
    if let Some(disp) = disposition {
        if !info.Disposition.is_null() {
            unsafe { *info.Disposition = disp };
        }
    }
    STATUS_CALLBACK_BYPASS
}

fn key_exists_path(path: &[u16]) -> bool {
    match unsafe { reg_open_path(path, KEY_READ) } {
        Ok(h) => {
            unsafe { close_handle(h) };
            true
        }
        Err(_) => false,
    }
}

fn key_tombstoned(path: &[u16]) -> bool {
    key_exists_path(path)
}

fn host_key_exists(host_dos: &[u16]) -> bool {
    let Some(host_native) = host_dos_to_native(host_dos) else {
        return false;
    };
    match unsafe { reg_open_path(&host_native, KEY_READ) } {
        Ok(h) => {
            unsafe { close_handle(h) };
            true
        }
        Err(_) => false,
    }
}

unsafe fn bypass_virtual_key(
    policy: &Policy,
    info: &mut wdk_sys::REG_CREATE_KEY_INFORMATION_V1,
    host_dos: &[u16],
    is_create: bool,
    allow_create_placeholder: bool,
) -> NTSTATUS {
    let Some(vpath) = build_storage_path(policy, host_dos, 0) else {
        return STATUS_ACCESS_DENIED;
    };
    let tombstoned = build_storage_path(policy, host_dos, 1)
        .map(|path| key_tombstoned(&path))
        .unwrap_or(false);
    let host_exists = if is_create || allow_create_placeholder {
        !tombstoned && host_key_exists(host_dos)
    } else {
        false
    };
    let virtual_exists = match unsafe { reg_open_path(&vpath, KEY_READ) } {
        Ok(h) => {
            unsafe { close_handle(h) };
            true
        }
        Err(_) => false,
    };
    if is_create {
        let (handle, inner_disp) = match unsafe {
            reg_create_with_ancestors(
                &vpath,
                KEY_ALL_ACCESS,
                info.Options,
            )
        } {
            Ok(v) => v,
            Err(st) => return st,
        };
        let reported = if inner_disp == REG_OPENED_EXISTING_KEY || host_exists {
            REG_OPENED_EXISTING_KEY
        } else {
            REG_CREATED_NEW_KEY
        };
        unsafe {
            finish_bypass(
                policy,
                info,
                handle,
                host_dos,
                info.DesiredAccess,
                Some(reported),
            )
        }
    } else {
        if virtual_exists {
            let handle = match unsafe { reg_open_path_ex(&vpath, KEY_ALL_ACCESS, info.Options) } {
                Ok(h) => h,
                Err(st) => return st,
            };
            unsafe { finish_bypass(policy, info, handle, host_dos, info.DesiredAccess, None) }
        } else if allow_create_placeholder && host_exists {
            let (handle, _) = match unsafe {
                reg_create_with_ancestors(
                    &vpath,
                    KEY_ALL_ACCESS,
                    REG_OPTION_NON_VOLATILE,
                )
            } {
                Ok(v) => v,
                Err(st) => return st,
            };
            unsafe { finish_bypass(policy, info, handle, host_dos, info.DesiredAccess, None) }
        } else {
            STATUS_OBJECT_NAME_NOT_FOUND
        }
    }
}

unsafe fn resolve_complete_name(
    info: &wdk_sys::REG_CREATE_KEY_INFORMATION_V1,
    raw_units: &[u16],
) -> Option<Vec<u16>> {
    if raw_units.first() == Some(&(b'\\' as u16)) {
        return Some(raw_units.to_vec());
    }
    if info.RootObject.is_null() {
        return None;
    }
    let mut cookie = current_cookie();
    let mut object_id: u64 = 0;
    let mut object_name: wdk_sys::PCUNICODE_STRING = core::ptr::null();
    let status = unsafe {
        CmCallbackGetKeyObjectIDEx(
            &mut cookie,
            info.RootObject,
            &mut object_id,
            &mut object_name,
            0,
        )
    };
    if status < 0 || object_name.is_null() {
        return None;
    }
    let root_name = unsafe { &*object_name };
    let mut out = Vec::new();
    if !root_name.Buffer.is_null() && root_name.Length > 0 {
        let units = unsafe {
            core::slice::from_raw_parts(
                root_name.Buffer as *const u16,
                root_name.Length as usize / 2,
            )
        };
        out.extend_from_slice(units);
    }
    unsafe { CmCallbackReleaseKeyObjectIDEx(object_name) };
    if out.is_empty() {
        return None;
    }
    if !raw_units.is_empty() {
        if out.last() != Some(&(b'\\' as u16)) {
            out.push(b'\\' as u16);
        }
        out.extend_from_slice(raw_units);
    }
    Some(out)
}

unsafe fn reg_pre_create_open(argument2: PVOID, is_create: bool) -> NTSTATUS {
    let info = argument2 as *mut wdk_sys::REG_CREATE_KEY_INFORMATION_V1;
    if info.is_null() {
        return STATUS_SUCCESS;
    }
    let info = unsafe { &mut *info };
    if info.CompleteName.is_null() {
        return STATUS_SUCCESS;
    }
    let name = unsafe { &*info.CompleteName };
    if name.Buffer.is_null() || name.Length == 0 {
        return STATUS_SUCCESS;
    }
    let raw_units = unsafe {
        core::slice::from_raw_parts(name.Buffer as *const u16, name.Length as usize / 2)
    };
    let mut sid_buf = [0u8; isobox_driver_core::sid::SID_MAX_BYTES];
    let Some(sid_len) = (unsafe { current_process_sid(&mut sid_buf) }) else {
        return STATUS_SUCCESS;
    };
    let Some(policy) = POLICIES.lookup_by_sid(&sid_buf[..sid_len]) else {
        return STATUS_SUCCESS;
    };
    if policy.flags & wire::WIRE_FLAG_FILES == 0 {
        return STATUS_SUCCESS;
    }
    let Some(complete) = (unsafe { resolve_complete_name(info, raw_units) }) else {
        return STATUS_SUCCESS;
    };
    let Some(host_dos) = reg_virt::native_to_host_path(&policy.sid_string, &complete) else {
        return STATUS_SUCCESS;
    };
    // Win32 translates predefined root handles by opening the root key with
    // MAXIMUM_ALLOWED; denying that breaks every HKLM/HKCR operation before the
    // real subkey request is issued. Root handles carry no data of their own.
    if !host_dos.contains(&(b'\\' as u16)) && info.DesiredAccess == 0x0200_0000 {
        return STATUS_SUCCESS;
    }
    let access = reg_virt::classify_desired_access(info.DesiredAccess);
    let mut route = route_for(&policy, &host_dos, access);
    let rule_protected = matches!(
        route,
        reg_virt::RegRoute::Invalid
            | reg_virt::RegRoute::DenySystem
            | reg_virt::RegRoute::OwnHive
    );
    let rule_set = REG_RULES.lookup(&policy.box_id);
    let has_rules = rule_set.as_ref().is_some_and(|rules| !rules.is_empty());
    let audit_on = super::audit_configured(&policy.box_id);
    let access_mask = match access {
        reg_virt::RegAccess::Read | reg_virt::RegAccess::Enum => rules::RULE_ACCESS_READ,
        reg_virt::RegAccess::Write => rules::RULE_ACCESS_WRITE,
        reg_virt::RegAccess::Delete => rules::RULE_ACCESS_DELETE,
    };
    let process_name = if has_rules || audit_on {
        unsafe { super::current_process_image_name() }
    } else {
        Vec::new()
    };
    let pid = if has_rules || audit_on {
        unsafe { super::current_process_id() }
    } else {
        0
    };
    let mut audited = false;
    if let Some(rule_set) = rule_set {
        if !rule_set.is_empty() {
            for rule in rule_set.iter() {
                if !rules::rule_matches(
                    u32::from(rule.enabled),
                    rule.action,
                    rule.access,
                    &rule.process,
                    &rule.path,
                    &host_dos,
                    &process_name,
                    access_mask,
                ) {
                    continue;
                }
                match rule.action {
                    rules::RULE_ACTION_BLOCK => {
                        super::record_audit_detail(
                            &policy.box_id,
                            pid,
                            &process_name,
                            &host_dos,
                            &[],
                            audit::AUDIT_RESULT_BLOCKED,
                            access_mask,
                            rule.index,
                            rule.id,
                        );
                        return STATUS_ACCESS_DENIED;
                    }
                    rules::RULE_ACTION_ALLOW => {
                        if !rule_protected {
                            route = reg_virt::RegRoute::Host;
                            super::record_audit_detail(
                                &policy.box_id,
                                pid,
                                &process_name,
                                &host_dos,
                                &[],
                                audit::AUDIT_RESULT_ALLOWED,
                                access_mask,
                                rule.index,
                                rule.id,
                            );
                            audited = true;
                        }
                    }
                    rules::RULE_ACTION_ISOLATE => {
                        if !rule_protected {
                            match access {
                                reg_virt::RegAccess::Write => {
                                    route = reg_virt::RegRoute::VirtualWrite
                                }
                                reg_virt::RegAccess::Delete => {
                                    route = reg_virt::RegRoute::VirtualDelete
                                }
                                _ => {}
                            }
                            super::record_audit_detail(
                                &policy.box_id,
                                pid,
                                &process_name,
                                &host_dos,
                                &[],
                                audit::AUDIT_RESULT_ISOLATED,
                                access_mask,
                                rule.index,
                                rule.id,
                            );
                            audited = true;
                        }
                    }
                    _ => {}
                }
                break;
            }
        }
    }
    if !audited && audit_on {
        if let Some(result) = audit::registry_route_audit_result(route) {
            super::record_audit_detail(
                &policy.box_id,
                pid,
                &process_name,
                &host_dos,
                &[],
                result,
                access_mask,
                u32::MAX,
                0,
            );
        }
    }
    if !info.Transaction.is_null()
        && !matches!(
            route,
            reg_virt::RegRoute::Host | reg_virt::RegRoute::OwnHive
        )
    {
        return STATUS_NOT_SUPPORTED;
    }
    match route {
        reg_virt::RegRoute::Host | reg_virt::RegRoute::OwnHive => STATUS_SUCCESS,
        reg_virt::RegRoute::DenyReadOnly
        | reg_virt::RegRoute::DenySystem
        | reg_virt::RegRoute::DenyUnmapped
        | reg_virt::RegRoute::Invalid => STATUS_ACCESS_DENIED,
        reg_virt::RegRoute::VirtualRead | reg_virt::RegRoute::VirtualEnum => {
            let Some(vpath) = build_storage_path(&policy, &host_dos, 0) else {
                return STATUS_SUCCESS;
            };
            let exists = match unsafe { reg_open_path(&vpath, KEY_READ) } {
                Ok(h) => {
                    unsafe { close_handle(h) };
                    true
                }
                Err(_) => false,
            };
            if !exists {
                if let Some(tombstone) = build_storage_path(&policy, &host_dos, 1) {
                    if let Ok(h) = unsafe { reg_open_path(&tombstone, KEY_READ) } {
                        unsafe { close_handle(h) };
                        return STATUS_OBJECT_NAME_NOT_FOUND;
                    }
                }
                return STATUS_SUCCESS;
            }
            unsafe { bypass_virtual_key(&policy, info, &host_dos, is_create, true) }
        }
        reg_virt::RegRoute::VirtualWrite => unsafe {
            bypass_virtual_key(&policy, info, &host_dos, is_create, true)
        },
        reg_virt::RegRoute::VirtualDelete => {
            let vpath = match build_storage_path(&policy, &host_dos, 0) {
                Some(p) => p,
                None => return STATUS_ACCESS_DENIED,
            };
            let host_exists = host_key_exists(&host_dos)
                && !build_storage_path(&policy, &host_dos, 1)
                    .map(|path| key_tombstoned(&path))
                    .unwrap_or(false);
            let virtual_exists = match unsafe { reg_open_path(&vpath, KEY_READ) } {
                Ok(h) => {
                    unsafe { close_handle(h) };
                    true
                }
                Err(_) => false,
            };
            if !host_exists && !virtual_exists {
                return STATUS_OBJECT_NAME_NOT_FOUND;
            }
            unsafe { bypass_virtual_key(&policy, info, &host_dos, is_create, true) }
        }
    }
}

unsafe fn read_unicode_name(ptr: PUNICODE_STRING) -> Option<Vec<u16>> {
    if ptr.is_null() {
        return Some(Vec::new());
    }
    let us = unsafe { &*ptr };
    if us.Length == 0 {
        return Some(Vec::new());
    }
    if us.Buffer.is_null() || (us.Length as usize) % 2 != 0 {
        return None;
    }
    let units = us.Length as usize / 2;
    if units > 0x4000 {
        return None;
    }
    Some(unsafe { core::slice::from_raw_parts(us.Buffer as *const u16, units) }.to_vec())
}

fn is_user_previous_mode() -> bool {
    unsafe { ExGetPreviousMode() != 0 }
}

unsafe fn write_result_length(ptr: PULONG, value: u32) {
    if ptr.is_null() {
        return;
    }
    if is_user_previous_mode() && (ptr as usize) < 0x0000_8000_0000_0000usize {
        unsafe { ProbeForWrite(ptr as *mut c_void, 4, 1) };
    }
    unsafe { *ptr = value };
}

unsafe fn copy_to_caller(dst: PVOID, src: &[u8]) -> Result<(), NTSTATUS> {
    if src.is_empty() {
        return Ok(());
    }
    if dst.is_null() {
        return Err(wdk_sys::STATUS_INVALID_PARAMETER);
    }
    if is_user_previous_mode() {
        unsafe { ProbeForWrite(dst, src.len() as u64, 1) };
    }
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, src.len()) };
    Ok(())
}

unsafe fn complete_buffer(
    dst: PVOID,
    length: u32,
    result_length: PULONG,
    data: &[u8],
) -> NTSTATUS {
    unsafe { write_result_length(result_length, data.len() as u32) };
    if (length as usize) < data.len() {
        return STATUS_BUFFER_OVERFLOW;
    }
    match unsafe { copy_to_caller(dst, data) } {
        Ok(()) => STATUS_CALLBACK_BYPASS,
        Err(st) => st,
    }
}

unsafe fn query_value_kernel(handle: HANDLE, name: &[u16], class: i32) -> Result<Vec<u8>, NTSTATUS> {
    let mut us = k_unicode(name);
    let mut cap = 0x1000usize;
    loop {
        let mut buf = vec![0u8; cap];
        let mut result = 0u32;
        let status = unsafe {
            with_suppressed(|| {
                ZwQueryValueKey(
                    handle,
                    &mut us,
                    class,
                    buf.as_mut_ptr() as PVOID,
                    cap as u32,
                    &mut result,
                )
            })
        };
        if status == STATUS_SUCCESS {
            if result as usize > cap {
                cap = result as usize;
                continue;
            }
            buf.truncate(result as usize);
            return Ok(buf);
        }
        if status == STATUS_BUFFER_OVERFLOW || status == STATUS_BUFFER_TOO_SMALL {
            let need = if result as usize > cap {
                result as usize
            } else {
                cap.saturating_mul(2)
            };
            if need > 16 * 1024 * 1024 {
                return Err(status);
            }
            cap = need;
            continue;
        }
        return Err(status);
    }
}

unsafe fn query_key_kernel(handle: HANDLE, class: i32) -> Result<Vec<u8>, NTSTATUS> {
    let mut cap = 0x1000usize;
    loop {
        let mut buf = vec![0u8; cap];
        let mut result = 0u32;
        let status = unsafe {
            with_suppressed(|| {
                ZwQueryKey(
                    handle,
                    class,
                    buf.as_mut_ptr() as PVOID,
                    cap as u32,
                    &mut result,
                )
            })
        };
        if status == STATUS_SUCCESS {
            if result as usize > cap {
                cap = result as usize;
                continue;
            }
            buf.truncate(result as usize);
            return Ok(buf);
        }
        if status == STATUS_BUFFER_OVERFLOW || status == STATUS_BUFFER_TOO_SMALL {
            let need = if result as usize > cap {
                result as usize
            } else {
                cap.saturating_mul(2)
            };
            if need > 16 * 1024 * 1024 {
                return Err(status);
            }
            cap = need;
            continue;
        }
        return Err(status);
    }
}

fn names_eq_ci(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| fold_u16(x) == fold_u16(y))
}

unsafe fn enum_value_names_path(path: &[u16]) -> Option<Vec<Vec<u16>>> {
    let handle = unsafe { reg_open_path(path, KEY_READ) }.ok()?;
    let mut names = Vec::new();
    let mut index = 0u32;
    loop {
        let mut cap = 0x4000usize;
        let parsed = loop {
            let mut buf = vec![0u8; cap];
            let mut result = 0u32;
            let status = unsafe {
                with_suppressed(|| {
                    ZwEnumerateValueKey(
                        handle,
                        index,
                        KEY_VALUE_BASIC_INFORMATION,
                        buf.as_mut_ptr() as PVOID,
                        cap as u32,
                        &mut result,
                    )
                })
            };
            if status == STATUS_SUCCESS || status == STATUS_BUFFER_OVERFLOW {
                if result as usize > cap {
                    cap = result as usize;
                    continue;
                }
                let res = result as usize;
                if res < 12 {
                    break None;
                }
                let name_len =
                    u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
                if name_len % 2 != 0 || 12 + name_len > res {
                    break None;
                }
                let units: Vec<u16> = buf[12..12 + name_len]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                break Some(units);
            }
            if status == STATUS_BUFFER_TOO_SMALL {
                let need = if result as usize > cap {
                    result as usize
                } else {
                    cap.saturating_mul(2)
                };
                if need > 0x40000 {
                    break None;
                }
                cap = need;
                continue;
            }
            // STATUS_NO_MORE_ENTRIES or another error terminates the scan.
            unsafe { close_handle(handle) };
            return if status == STATUS_NO_MORE_ENTRIES {
                Some(names)
            } else {
                None
            };
        };
        match parsed {
            Some(name) => {
                names.push(name);
                index += 1;
            }
            None => {
                unsafe { close_handle(handle) };
                return Some(names);
            }
        }
    }
}

unsafe fn enum_key_names_path(path: &[u16]) -> Option<Vec<Vec<u16>>> {
    let handle = unsafe { reg_open_path(path, KEY_READ) }.ok()?;
    let mut names = Vec::new();
    let mut index = 0u32;
    loop {
        let mut cap = 0x4000usize;
        let parsed = loop {
            let mut buf = vec![0u8; cap];
            let mut result = 0u32;
            let status = unsafe {
                with_suppressed(|| {
                    ZwEnumerateKey(
                        handle,
                        index,
                        KEY_BASIC_INFORMATION,
                        buf.as_mut_ptr() as PVOID,
                        cap as u32,
                        &mut result,
                    )
                })
            };
            if status == STATUS_SUCCESS || status == STATUS_BUFFER_OVERFLOW {
                if result as usize > cap {
                    cap = result as usize;
                    continue;
                }
                let res = result as usize;
                if res < 16 {
                    break None;
                }
                let name_len =
                    u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
                if name_len % 2 != 0 || 16 + name_len > res {
                    break None;
                }
                let units: Vec<u16> = buf[16..16 + name_len]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                break Some(units);
            }
            if status == STATUS_BUFFER_TOO_SMALL {
                let need = if result as usize > cap {
                    result as usize
                } else {
                    cap.saturating_mul(2)
                };
                if need > 0x40000 {
                    break None;
                }
                cap = need;
                continue;
            }
            unsafe { close_handle(handle) };
            return if status == STATUS_NO_MORE_ENTRIES {
                Some(names)
            } else {
                None
            };
        };
        match parsed {
            Some(name) => {
                names.push(name);
                index += 1;
            }
            None => {
                unsafe { close_handle(handle) };
                return Some(names);
            }
        }
    }
}

fn value_tombstoned(path: &[u16], name: &[u16]) -> bool {
    let Ok(h) = (unsafe { reg_open_path(path, KEY_READ) }) else {
        return false;
    };
    let res = unsafe { query_value_kernel(h, name, KEY_VALUE_BASIC_INFORMATION) };
    unsafe { close_handle(h) };
    res.is_ok()
}

fn value_exists_in(path: &[u16], name: &[u16]) -> bool {
    let Ok(h) = (unsafe { reg_open_path(path, KEY_READ) }) else {
        return false;
    };
    let res = unsafe { query_value_kernel(h, name, KEY_VALUE_BASIC_INFORMATION) };
    unsafe { close_handle(h) };
    res.is_ok()
}

unsafe fn ensure_value_tombstone(path: &[u16], name: &[u16]) -> Result<(), NTSTATUS> {
    let (handle, _) = unsafe {
        reg_create_with_ancestors(path, KEY_ALL_ACCESS, REG_OPTION_NON_VOLATILE)
    }?;
    let mut us = k_unicode(name);
    let data = 0u8;
    let status = unsafe {
        with_suppressed(|| {
            ZwSetValueKey(
                handle,
                &mut us,
                0,
                REG_BINARY,
                &data as *const u8 as PVOID,
                1,
            )
        })
    };
    unsafe { close_handle(handle) };
    if status < 0 { Err(status) } else { Ok(()) }
}

fn value_audit_path(key: &[u16], value: &[u16]) -> Vec<u16> {
    let mut path = Vec::with_capacity(key.len() + 1 + value.len().max(9));
    path.extend_from_slice(key);
    path.push(b'\\' as u16);
    if value.is_empty() {
        path.extend("(Default)".encode_utf16());
    } else {
        path.extend_from_slice(value);
    }
    path
}

struct ValueRuleHit {
    action: u32,
    index: u32,
    process: Vec<u16>,
    pid: u32,
    audit_path: Vec<u16>,
}

fn evaluate_value_rule(
    ctx: &RegObjectCtx,
    value_name: &[u16],
    access_mask: u32,
) -> Option<ValueRuleHit> {
    let rule_set = REG_VALUE_RULES.lookup(&ctx.box_id)?;
    if rule_set.is_empty() {
        return None;
    }
    let process = unsafe { super::current_process_image_name() };
    for rule in rule_set.iter() {
        if reg_value_rules::value_rule_matches(
            u32::from(rule.enabled),
            rule.action,
            rule.access,
            &rule.process,
            &rule.path,
            &rule.value,
            &ctx.host_dos,
            value_name,
            &process,
            access_mask,
        ) {
            return Some(ValueRuleHit {
                action: rule.action,
                index: rule.index,
                process,
                pid: unsafe { super::current_process_id() },
                audit_path: value_audit_path(&ctx.host_dos, value_name),
            });
        }
    }
    None
}

fn value_hidden_by_rules(ctx: &RegObjectCtx, value_name: &[u16], is_virtual: bool) -> bool {
    let Some(rule_set) = REG_VALUE_RULES.lookup(&ctx.box_id) else {
        return false;
    };
    if rule_set.is_empty() {
        return false;
    }
    let process = unsafe { super::current_process_image_name() };
    for rule in rule_set.iter() {
        if reg_value_rules::value_rule_matches(
            u32::from(rule.enabled),
            rule.action,
            rule.access,
            &rule.process,
            &rule.path,
            &rule.value,
            &ctx.host_dos,
            value_name,
            &process,
            rules::RULE_ACCESS_READ,
        ) {
            return reg_value_rules::value_hidden_from_enum(rule.action, is_virtual);
        }
    }
    false
}

fn record_value_rule_hit(ctx: &RegObjectCtx, hit: &ValueRuleHit, result: u32, access_mask: u32) {
    super::record_audit(
        &ctx.box_id,
        hit.pid,
        &hit.process,
        &hit.audit_path,
        result,
        access_mask,
        hit.index,
    );
}

unsafe fn reg_pre_query_value(argument2: PVOID) -> NTSTATUS {
    let info = argument2 as *mut wdk_sys::REG_QUERY_VALUE_KEY_INFORMATION;
    if info.is_null() {
        return STATUS_SUCCESS;
    }
    let info = unsafe { &mut *info };
    let ctx_ptr = info.ObjectContext as *const RegObjectCtx;
    if ctx_ptr.is_null() {
        return STATUS_SUCCESS;
    }
    let ctx = unsafe { &*ctx_ptr };
    let Some(name) = (unsafe { read_unicode_name(info.ValueName) }) else {
        return wdk_sys::STATUS_INVALID_PARAMETER;
    };
    let class = info.KeyValueInformationClass;
    let value_rule = evaluate_value_rule(ctx, &name, rules::RULE_ACCESS_READ);
    let isolate_value = if let Some(hit) = &value_rule {
        match hit.action {
            rules::RULE_ACTION_BLOCK => {
                record_value_rule_hit(
                    ctx,
                    hit,
                    audit::AUDIT_RESULT_BLOCKED,
                    rules::RULE_ACCESS_READ,
                );
                return STATUS_ACCESS_DENIED;
            }
            rules::RULE_ACTION_ISOLATE => {
                record_value_rule_hit(
                    ctx,
                    hit,
                    audit::AUDIT_RESULT_ISOLATED,
                    rules::RULE_ACCESS_READ,
                );
                true
            }
            rules::RULE_ACTION_ALLOW => {
                record_value_rule_hit(
                    ctx,
                    hit,
                    audit::AUDIT_RESULT_ALLOWED,
                    rules::RULE_ACCESS_READ,
                );
                false
            }
            _ => false,
        }
    } else {
        false
    };
    if let Ok(vh) = unsafe { reg_open_path(&ctx.virtual_native, KEY_QUERY_VALUE) } {
        let res = unsafe { query_value_kernel(vh, &name, class) };
        unsafe { close_handle(vh) };
        match res {
            Ok(data) => {
                return unsafe {
                    complete_buffer(
                        info.KeyValueInformation,
                        info.Length,
                        info.ResultLength,
                        &data,
                    )
                };
            }
            Err(st)
                if st == STATUS_OBJECT_NAME_NOT_FOUND
                    || st == STATUS_OBJECT_PATH_NOT_FOUND => {}
            Err(st) => return st,
        }
    }
    if isolate_value {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if value_tombstoned(&ctx.value_tomb_native, &name) || key_tombstoned(&ctx.tombstone_native) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    let Ok(host) = (unsafe { reg_open_path(&ctx.host_native, KEY_QUERY_VALUE) }) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let res = unsafe { query_value_kernel(host, &name, class) };
    unsafe { close_handle(host) };
    match res {
        Ok(data) => unsafe {
            complete_buffer(
                info.KeyValueInformation,
                info.Length,
                info.ResultLength,
                &data,
            )
        },
        Err(st) => st,
    }
}

unsafe fn reg_pre_enumerate_value(argument2: PVOID) -> NTSTATUS {
    let info = argument2 as *mut wdk_sys::REG_ENUMERATE_VALUE_KEY_INFORMATION;
    if info.is_null() {
        return STATUS_SUCCESS;
    }
    let info = unsafe { &mut *info };
    let ctx_ptr = info.ObjectContext as *const RegObjectCtx;
    if ctx_ptr.is_null() {
        return STATUS_SUCCESS;
    }
    let ctx = unsafe { &*ctx_ptr };
    let mut merged: Vec<(bool, Vec<u16>)> = Vec::new();
    if let Some(names) = unsafe { enum_value_names_path(&ctx.virtual_native) } {
        for name in names {
            merged.push((true, name));
        }
    }
    let tomb = unsafe { enum_value_names_path(&ctx.value_tomb_native) }.unwrap_or_default();
    let host_hidden = key_tombstoned(&ctx.tombstone_native);
    if !host_hidden {
        if let Some(names) = unsafe { enum_value_names_path(&ctx.host_native) } {
            for name in names {
                if merged.iter().any(|(_, m)| names_eq_ci(m, &name)) {
                    continue;
                }
                if tomb.iter().any(|t| names_eq_ci(t, &name)) {
                    continue;
                }
                merged.push((false, name));
            }
        }
    }
    merged.retain(|(is_virtual, name)| !value_hidden_by_rules(ctx, name, *is_virtual));
    let index = info.Index as usize;
    let Some((is_virtual, name)) = merged.get(index) else {
        return STATUS_NO_MORE_ENTRIES;
    };
    let root = if *is_virtual {
        &ctx.virtual_native
    } else {
        &ctx.host_native
    };
    let Ok(handle) = (unsafe { reg_open_path(root, KEY_QUERY_VALUE) }) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let res = unsafe { query_value_kernel(handle, name, info.KeyValueInformationClass) };
    unsafe { close_handle(handle) };
    match res {
        Ok(data) => unsafe {
            complete_buffer(
                info.KeyValueInformation,
                info.Length,
                info.ResultLength,
                &data,
            )
        },
        Err(st) => st,
    }
}

unsafe fn reg_pre_enumerate_key(argument2: PVOID) -> NTSTATUS {
    let info = argument2 as *mut wdk_sys::REG_ENUMERATE_KEY_INFORMATION;
    if info.is_null() {
        return STATUS_SUCCESS;
    }
    let info = unsafe { &mut *info };
    let ctx_ptr = info.ObjectContext as *const RegObjectCtx;
    if ctx_ptr.is_null() {
        return STATUS_SUCCESS;
    }
    let ctx = unsafe { &*ctx_ptr };
    let mut merged: Vec<(bool, Vec<u16>)> = Vec::new();
    if let Some(names) = unsafe { enum_key_names_path(&ctx.virtual_native) } {
        for name in names {
            merged.push((true, name));
        }
    }
    let tomb = unsafe { enum_key_names_path(&ctx.tombstone_native) }.unwrap_or_default();
    let host_hidden = key_tombstoned(&ctx.tombstone_native);
    if !host_hidden {
        if let Some(names) = unsafe { enum_key_names_path(&ctx.host_native) } {
            for name in names {
                if merged.iter().any(|(_, m)| names_eq_ci(m, &name)) {
                    continue;
                }
                if tomb.iter().any(|t| names_eq_ci(t, &name)) {
                    continue;
                }
                merged.push((false, name));
            }
        }
    }
    let index = info.Index as usize;
    let Some((is_virtual, name)) = merged.get(index) else {
        return STATUS_NO_MORE_ENTRIES;
    };
    let root = if *is_virtual {
        &ctx.virtual_native
    } else {
        &ctx.host_native
    };
    let mut child = root.clone();
    child.push(b'\\' as u16);
    child.extend_from_slice(name);
    let Ok(handle) = (unsafe { reg_open_path(&child, KEY_READ) }) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let res = unsafe { query_key_kernel(handle, info.KeyInformationClass) };
    unsafe { close_handle(handle) };
    match res {
        Ok(data) => unsafe {
            complete_buffer(
                info.KeyInformation,
                info.Length,
                info.ResultLength,
                &data,
            )
        },
        Err(st) => st,
    }
}

unsafe fn key_subkey_count(path: &[u16]) -> u32 {
    let Ok(handle) = (unsafe { reg_open_path(path, KEY_READ) }) else {
        return 0;
    };
    let res = unsafe { query_key_kernel(handle, KEY_FULL_INFORMATION) };
    unsafe { close_handle(handle) };
    match res {
        Ok(buf) if buf.len() >= 24 => {
            u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]])
        }
        _ => 0,
    }
}

unsafe fn query_key_at(path: &[u16], class: i32) -> Result<Vec<u8>, NTSTATUS> {
    let handle = unsafe { reg_open_path(path, KEY_READ) }?;
    let res = unsafe { query_key_kernel(handle, class) };
    unsafe { close_handle(handle) };
    res
}

unsafe fn query_full_value(path: &[u16], name: &[u16]) -> Result<(u32, Vec<u8>), NTSTATUS> {
    let handle = unsafe { reg_open_path(path, KEY_QUERY_VALUE) }?;
    let res = unsafe { query_value_kernel(handle, name, KEY_VALUE_FULL_INFORMATION) };
    unsafe { close_handle(handle) };
    let buf = res?;
    if buf.len() < 20 {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let typ = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let offset = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    let length = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    let Some(end) = offset.checked_add(length) else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    if end > buf.len() {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok((typ, buf[offset..end].to_vec()))
}

fn merged_subkey_names(ctx: &RegObjectCtx) -> Vec<Vec<u16>> {
    let mut merged = unsafe { enum_key_names_path(&ctx.virtual_native) }.unwrap_or_default();
    let tombstones = unsafe { enum_key_names_path(&ctx.tombstone_native) }.unwrap_or_default();
    if !key_tombstoned(&ctx.tombstone_native) {
        if let Some(host) = unsafe { enum_key_names_path(&ctx.host_native) } {
            for name in host {
                if merged.iter().any(|m| names_eq_ci(m, &name)) {
                    continue;
                }
                if tombstones.iter().any(|t| names_eq_ci(t, &name)) {
                    continue;
                }
                merged.push(name);
            }
        }
    }
    merged
}

fn merged_value_names(ctx: &RegObjectCtx) -> Vec<Vec<u16>> {
    let mut merged = unsafe { enum_value_names_path(&ctx.virtual_native) }.unwrap_or_default();
    let tombstones = unsafe { enum_value_names_path(&ctx.value_tomb_native) }.unwrap_or_default();
    if !key_tombstoned(&ctx.tombstone_native) {
        if let Some(host) = unsafe { enum_value_names_path(&ctx.host_native) } {
            for name in host {
                if merged.iter().any(|m| names_eq_ci(m, &name)) {
                    continue;
                }
                if tombstones.iter().any(|t| names_eq_ci(t, &name)) {
                    continue;
                }
                merged.push(name);
            }
        }
    }
    merged
}

fn max_name_bytes(names: &[Vec<u16>]) -> u32 {
    names
        .iter()
        .map(|name| (name.len().saturating_mul(2)) as u32)
        .max()
        .unwrap_or(0)
}

fn max_value_data_len(ctx: &RegObjectCtx, values: &[Vec<u16>]) -> u32 {
    let mut max_value_data = 0u32;
    for name in values {
        let res = if value_exists_in(&ctx.virtual_native, name) {
            unsafe { query_full_value(&ctx.virtual_native, name) }
        } else {
            unsafe { query_full_value(&ctx.host_native, name) }
        };
        if let Ok((_, value)) = res {
            max_value_data = max_value_data.max(value.len() as u32);
        }
    }
    max_value_data
}

unsafe fn reg_pre_query_key(argument2: PVOID) -> NTSTATUS {
    let info = argument2 as *mut wdk_sys::REG_QUERY_KEY_INFORMATION;
    if info.is_null() {
        return STATUS_SUCCESS;
    }
    let info = unsafe { &mut *info };
    let ctx_ptr = info.ObjectContext as *const RegObjectCtx;
    if ctx_ptr.is_null() {
        return STATUS_SUCCESS;
    }
    let ctx = unsafe { &*ctx_ptr };
    if info.KeyInformationClass == KEY_NAME_INFORMATION_CLASS {
        let name_bytes = ctx.host_native.len() * 2;
        let mut data = Vec::with_capacity(4 + name_bytes);
        data.extend_from_slice(&(name_bytes as u32).to_le_bytes());
        for &unit in &ctx.host_native {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        return unsafe {
            complete_buffer(info.KeyInformation, info.Length, info.ResultLength, &data)
        };
    }
    if matches!(
        info.KeyInformationClass,
        KEY_BASIC_INFORMATION | KEY_NODE_INFORMATION_CLASS | 5..=9
    ) {
        let class = info.KeyInformationClass;
        let host_hidden = key_tombstoned(&ctx.tombstone_native);
        let host_buf = if host_hidden {
            None
        } else {
            unsafe { query_key_at(&ctx.host_native, class) }.ok()
        };
        let data = match host_buf {
            Some(data) => Ok(data),
            None => unsafe { query_key_at(&ctx.virtual_native, class) },
        };
        let data = match data {
            Ok(data) => data,
            Err(status) if class >= 5 => return status,
            Err(_) => return STATUS_OBJECT_NAME_NOT_FOUND,
        };
        return unsafe {
            complete_buffer(info.KeyInformation, info.Length, info.ResultLength, &data)
        };
    }
    if info.KeyInformationClass != KEY_FULL_INFORMATION
        && info.KeyInformationClass != KEY_CACHED_INFORMATION_CLASS
    {
        return STATUS_SUCCESS;
    }
    let class = info.KeyInformationClass;
    let host_hidden = key_tombstoned(&ctx.tombstone_native);
    let host_buf = if host_hidden {
        None
    } else {
        unsafe { query_key_at(&ctx.host_native, class) }.ok()
    };
    let virtual_buf = unsafe { query_key_at(&ctx.virtual_native, class) }.ok();
    let Some(mut data) = host_buf.or(virtual_buf) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let min_len = if class == KEY_FULL_INFORMATION { 44 } else { 40 };
    if data.len() < min_len {
        data.resize(min_len, 0);
    }
    let subkeys = merged_subkey_names(ctx);
    let values = merged_value_names(ctx);
    let max_value_data = max_value_data_len(ctx, &values);
    let (subkeys_off, max_sub_off, values_off, max_val_name_off, max_val_data_off) =
        if class == KEY_FULL_INFORMATION {
            (20, 24, 32, 36, 40)
        } else {
            (12, 16, 20, 24, 28)
        };
    data[subkeys_off..subkeys_off + 4]
        .copy_from_slice(&(subkeys.len() as u32).to_le_bytes());
    data[max_sub_off..max_sub_off + 4]
        .copy_from_slice(&max_name_bytes(&subkeys).to_le_bytes());
    data[values_off..values_off + 4]
        .copy_from_slice(&(values.len() as u32).to_le_bytes());
    data[max_val_name_off..max_val_name_off + 4]
        .copy_from_slice(&max_name_bytes(&values).to_le_bytes());
    data[max_val_data_off..max_val_data_off + 4]
        .copy_from_slice(&max_value_data.to_le_bytes());
    unsafe { complete_buffer(info.KeyInformation, info.Length, info.ResultLength, &data) }
}

unsafe fn read_u32_pointer(ptr: PULONG) -> Result<u32, NTSTATUS> {
    if ptr.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if is_user_previous_mode() {
        unsafe { ProbeForRead(ptr as *const c_void, 4, 1) };
    }
    Ok(unsafe { *ptr })
}

unsafe fn reg_pre_query_multiple_value(argument2: PVOID) -> NTSTATUS {
    let info = argument2 as *mut wdk_sys::REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION;
    if info.is_null() {
        return STATUS_SUCCESS;
    }
    let info = unsafe { &mut *info };
    let ctx_ptr = info.ObjectContext as *const RegObjectCtx;
    if ctx_ptr.is_null() {
        return STATUS_SUCCESS;
    }
    let ctx = unsafe { &*ctx_ptr };
    let count = info.EntryCount as usize;
    if info.ValueEntries.is_null() || info.ValueBuffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if count == 0 {
        return STATUS_CALLBACK_BYPASS;
    }
    if count > 4096 {
        return STATUS_INVALID_PARAMETER;
    }
    let entries_bytes = match count.checked_mul(size_of::<wdk_sys::KEY_VALUE_ENTRY>()) {
        Some(v) => v,
        None => return STATUS_INVALID_PARAMETER,
    };
    if is_user_previous_mode() {
        unsafe { ProbeForRead(info.ValueEntries as *const c_void, entries_bytes as u64, 1) };
    }
    let mut entries: Vec<wdk_sys::KEY_VALUE_ENTRY> = Vec::with_capacity(count);
    for index in 0..count {
        entries.push(unsafe { core::ptr::read_unaligned(info.ValueEntries.add(index)) });
    }
    let mut names: Vec<Vec<u16>> = Vec::with_capacity(count);
    for entry in &entries {
        if entry.ValueName.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        if is_user_previous_mode() {
            unsafe {
                ProbeForRead(
                    entry.ValueName as *const c_void,
                    size_of::<UNICODE_STRING>() as u64,
                    1,
                )
            };
            let us = unsafe { &*entry.ValueName };
            if us.Length > 0 && !us.Buffer.is_null() {
                unsafe { ProbeForRead(us.Buffer as *const c_void, us.Length as u64, 1) };
            }
        }
        let Some(name) = (unsafe { read_unicode_name(entry.ValueName) }) else {
            return STATUS_INVALID_PARAMETER;
        };
        names.push(name);
    }
    let mut isolated_flags = Vec::with_capacity(names.len());
    for name in &names {
        let mut isolated = false;
        if let Some(hit) = evaluate_value_rule(ctx, name, rules::RULE_ACCESS_READ) {
            match hit.action {
                rules::RULE_ACTION_BLOCK => {
                    record_value_rule_hit(
                        ctx,
                        &hit,
                        audit::AUDIT_RESULT_BLOCKED,
                        rules::RULE_ACCESS_READ,
                    );
                    return STATUS_ACCESS_DENIED;
                }
                rules::RULE_ACTION_ISOLATE => {
                    record_value_rule_hit(
                        ctx,
                        &hit,
                        audit::AUDIT_RESULT_ISOLATED,
                        rules::RULE_ACCESS_READ,
                    );
                    isolated = true;
                }
                rules::RULE_ACTION_ALLOW => {
                    record_value_rule_hit(
                        ctx,
                        &hit,
                        audit::AUDIT_RESULT_ALLOWED,
                        rules::RULE_ACCESS_READ,
                    );
                }
                _ => {}
            }
        }
        isolated_flags.push(isolated);
    }
    let capacity = match unsafe { read_u32_pointer(info.BufferLength) } {
        Ok(v) => v,
        Err(_) if info.BufferLength.is_null() => 0,
        Err(status) => return status,
    };
    let host_hidden = key_tombstoned(&ctx.tombstone_native);
    let mut resolved: Vec<(u32, Vec<u8>)> = Vec::with_capacity(count);
    for (index, name) in names.iter().enumerate() {
        let virtual_found = value_exists_in(&ctx.virtual_native, name);
        let found = if virtual_found {
            match unsafe { query_full_value(&ctx.virtual_native, name) } {
                Ok(v) => Ok(v),
                Err(status) => Err(status),
            }
        } else if isolated_flags[index]
            || value_tombstoned(&ctx.value_tomb_native, name)
            || host_hidden
        {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        } else {
            unsafe { query_full_value(&ctx.host_native, name) }
        };
        match found {
            Ok(v) => resolved.push(v),
            Err(status) => return status,
        }
    }
    let mut blob: Vec<u8> = Vec::new();
    for (index, (typ, data)) in resolved.iter().enumerate() {
        entries[index].DataLength = data.len() as u32;
        entries[index].DataOffset = match u32::try_from(blob.len()) {
            Ok(v) => v,
            Err(_) => return STATUS_INVALID_PARAMETER,
        };
        entries[index].Type = *typ;
        blob.extend_from_slice(data);
    }
    let total = match u32::try_from(blob.len()) {
        Ok(v) => v,
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    if is_user_previous_mode() {
        unsafe { ProbeForWrite(info.ValueEntries as *mut c_void, entries_bytes as u64, 1) };
    }
    unsafe {
        core::ptr::copy_nonoverlapping(entries.as_ptr(), info.ValueEntries, count);
    }
    unsafe { write_result_length(info.RequiredBufferLength, total) };
    if capacity < total {
        unsafe { write_result_length(info.BufferLength, total) };
        return STATUS_BUFFER_OVERFLOW;
    }
    if total > 0 {
        if is_user_previous_mode() {
            unsafe { ProbeForWrite(info.ValueBuffer, total as u64, 1) };
        }
        unsafe { core::ptr::copy_nonoverlapping(blob.as_ptr(), info.ValueBuffer as *mut u8, total as usize) };
    }
    unsafe { write_result_length(info.BufferLength, total) };
    STATUS_CALLBACK_BYPASS
}

fn child_path(parent: &[u16], child: &[u16]) -> Option<Vec<u16>> {
    if parent.is_empty() || child.is_empty() || child.contains(&(b'\\' as u16)) {
        return None;
    }
    let mut out = Vec::with_capacity(parent.len() + child.len() + 1);
    out.extend_from_slice(parent);
    if out.last() != Some(&(b'\\' as u16)) {
        out.push(b'\\' as u16);
    }
    out.extend_from_slice(child);
    Some(out)
}

fn last_component(path: &[u16]) -> Option<&[u16]> {
    let pos = path.iter().rposition(|&c| c == b'\\' as u16)?;
    if pos + 1 < path.len() {
        Some(&path[pos + 1..])
    } else {
        None
    }
}

fn replace_last_component(path: &[u16], new_name: &[u16]) -> Option<Vec<u16>> {
    if new_name.is_empty()
        || new_name.len() > 255
        || new_name.contains(&0)
        || new_name.contains(&(b'\\' as u16))
        || new_name.contains(&(b'/' as u16))
    {
        return None;
    }
    let pos = path.iter().rposition(|&c| c == b'\\' as u16)?;
    if pos == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(pos + 1 + new_name.len());
    out.extend_from_slice(&path[..=pos]);
    out.extend_from_slice(new_name);
    Some(out)
}

unsafe fn ensure_key_path(path: &[u16]) -> Result<(), NTSTATUS> {
    if key_exists_path(path) {
        return Ok(());
    }
    let (handle, _) = unsafe {
        reg_create_with_ancestors(path, KEY_ALL_ACCESS, REG_OPTION_NON_VOLATILE)
    }?;
    unsafe { close_handle(handle) };
    Ok(())
}

unsafe fn set_value_at(
    path: &[u16],
    name: &[u16],
    typ: u32,
    data: &[u8],
) -> Result<(), NTSTATUS> {
    let handle = unsafe { reg_open_path(path, KEY_ALL_ACCESS) }?;
    let mut us = k_unicode(name);
    let mut empty = 0u8;
    let data_ptr = if data.is_empty() {
        &mut empty as *mut u8 as PVOID
    } else {
        data.as_ptr() as PVOID
    };
    let status = unsafe {
        with_suppressed(|| {
            ZwSetValueKey(
                handle,
                &mut us,
                0,
                typ,
                data_ptr,
                data.len() as u32,
            )
        })
    };
    unsafe { close_handle(handle) };
    if status < 0 { Err(status) } else { Ok(()) }
}

unsafe fn merge_host_key_into_virtual(
    host_native: &[u16],
    virtual_native: &[u16],
    tombstone_native: &[u16],
    value_tomb_native: &[u16],
    depth: u32,
    nodes: &mut usize,
) -> Result<(), NTSTATUS> {
    if depth > REG_COPY_MAX_DEPTH {
        return Err(STATUS_UNSUCCESSFUL);
    }
    *nodes += 1;
    if *nodes > REG_COPY_MAX_NODES {
        return Err(STATUS_UNSUCCESSFUL);
    }
    if let Some(host_values) = unsafe { enum_value_names_path(host_native) } {
        for name in host_values {
            if value_exists_in(virtual_native, &name)
                || value_tombstoned(value_tomb_native, &name)
            {
                continue;
            }
            match unsafe { query_full_value(host_native, &name) } {
                Ok((typ, data)) => unsafe { set_value_at(virtual_native, &name, typ, &data)? },
                Err(status)
                    if status == STATUS_OBJECT_NAME_NOT_FOUND
                        || status == STATUS_OBJECT_PATH_NOT_FOUND => {}
                Err(status) => return Err(status),
            }
        }
    }
    if let Some(host_children) = unsafe { enum_key_names_path(host_native) } {
        for child in host_children {
            let Some(child_host) = child_path(host_native, &child) else {
                continue;
            };
            let Some(child_virtual) = child_path(virtual_native, &child) else {
                continue;
            };
            let Some(child_tomb) = child_path(tombstone_native, &child) else {
                continue;
            };
            let Some(child_valtomb) = child_path(value_tomb_native, &child) else {
                continue;
            };
            if key_tombstoned(&child_tomb) {
                continue;
            }
            unsafe { ensure_key_path(&child_virtual)? };
            unsafe {
                merge_host_key_into_virtual(
                    &child_host,
                    &child_virtual,
                    &child_tomb,
                    &child_valtomb,
                    depth + 1,
                    nodes,
                )?;
            }
        }
    }
    Ok(())
}

unsafe fn reg_pre_rename_key(argument2: PVOID) -> NTSTATUS {
    let info = argument2 as *mut wdk_sys::REG_RENAME_KEY_INFORMATION;
    if info.is_null() {
        return STATUS_SUCCESS;
    }
    let info = unsafe { &mut *info };
    let ctx_ptr = info.ObjectContext as *const RegObjectCtx;
    if ctx_ptr.is_null() {
        return STATUS_SUCCESS;
    }
    let ctx = unsafe { &*ctx_ptr };
    let Some(new_name) = (unsafe { read_unicode_name(info.NewName) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    if new_name.is_empty()
        || new_name.len() > 255
        || new_name.contains(&0)
        || new_name.contains(&(b'\\' as u16))
        || new_name.contains(&(b'/' as u16))
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(old_name) = last_component(&ctx.host_native) else {
        return STATUS_INVALID_PARAMETER;
    };
    if names_eq_ci(old_name, &new_name) {
        return STATUS_SUCCESS;
    }
    let Some(new_host) = replace_last_component(&ctx.host_native, &new_name) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(new_virtual) = replace_last_component(&ctx.virtual_native, &new_name) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(new_tombstone) = replace_last_component(&ctx.tombstone_native, &new_name)
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(new_value_tomb) = replace_last_component(&ctx.value_tomb_native, &new_name)
    else {
        return STATUS_INVALID_PARAMETER;
    };
    if !key_exists_path(&ctx.virtual_native) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if key_exists_path(&new_virtual) {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    if !key_tombstoned(&new_tombstone) && key_exists_path(&new_host) {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    let Some(new_host_dos) = replace_last_component(&ctx.host_dos, &new_name) else {
        return STATUS_INVALID_PARAMETER;
    };
    if key_exists_path(&ctx.host_native) {
        if !key_tombstoned(&ctx.tombstone_native) {
            let mut nodes = 0usize;
            if let Err(status) = unsafe {
                merge_host_key_into_virtual(
                    &ctx.host_native,
                    &ctx.virtual_native,
                    &ctx.tombstone_native,
                    &ctx.value_tomb_native,
                    0,
                    &mut nodes,
                )
            } {
                return status;
            }
        }
        match unsafe {
            reg_create_with_ancestors(
                &ctx.tombstone_native,
                KEY_ALL_ACCESS,
                REG_OPTION_NON_VOLATILE,
            )
        } {
            Ok((handle, _)) => unsafe { close_handle(handle) },
            Err(status) => return status,
        }
    }
    if let Err(status) = unsafe {
        attach_context_paths(
            info.Object,
            ctx.box_id,
            new_host_dos,
            new_host,
            new_virtual,
            new_tombstone,
            new_value_tomb,
        )
    } {
        return status;
    }
    STATUS_SUCCESS
}

unsafe fn reg_pre_set_value(argument2: PVOID) -> NTSTATUS {
    let info = argument2 as *mut wdk_sys::REG_SET_VALUE_KEY_INFORMATION;
    if info.is_null() {
        return STATUS_SUCCESS;
    }
    let info = unsafe { &mut *info };
    let ctx_ptr = info.ObjectContext as *const RegObjectCtx;
    if ctx_ptr.is_null() {
        return STATUS_SUCCESS;
    }
    let ctx = unsafe { &*ctx_ptr };
    if let Some(name) = unsafe { read_unicode_name(info.ValueName) } {
        if let Some(hit) = evaluate_value_rule(ctx, &name, rules::RULE_ACCESS_WRITE) {
            match hit.action {
                rules::RULE_ACTION_BLOCK => {
                    record_value_rule_hit(
                        ctx,
                        &hit,
                        audit::AUDIT_RESULT_BLOCKED,
                        rules::RULE_ACCESS_WRITE,
                    );
                    return STATUS_ACCESS_DENIED;
                }
                rules::RULE_ACTION_ISOLATE => record_value_rule_hit(
                    ctx,
                    &hit,
                    audit::AUDIT_RESULT_ISOLATED,
                    rules::RULE_ACCESS_WRITE,
                ),
                rules::RULE_ACTION_ALLOW => record_value_rule_hit(
                    ctx,
                    &hit,
                    audit::AUDIT_RESULT_ALLOWED,
                    rules::RULE_ACCESS_WRITE,
                ),
                _ => {}
            }
        }
        if let Ok(handle) = unsafe { reg_open_path(&ctx.value_tomb_native, KEY_SET_VALUE) } {
            let mut us = k_unicode(&name);
            let _ = unsafe {
                with_suppressed(|| ZwDeleteValueKey(handle, &mut us))
            };
            unsafe { close_handle(handle) };
        }
    }
    STATUS_SUCCESS
}

unsafe fn reg_pre_delete_value(argument2: PVOID) -> NTSTATUS {
    let info = argument2 as *mut wdk_sys::REG_DELETE_VALUE_KEY_INFORMATION;
    if info.is_null() {
        return STATUS_SUCCESS;
    }
    let info = unsafe { &mut *info };
    let ctx_ptr = info.ObjectContext as *const RegObjectCtx;
    if ctx_ptr.is_null() {
        return STATUS_SUCCESS;
    }
    let ctx = unsafe { &*ctx_ptr };
    let Some(name) = (unsafe { read_unicode_name(info.ValueName) }) else {
        return wdk_sys::STATUS_INVALID_PARAMETER;
    };
    if let Some(hit) = evaluate_value_rule(ctx, &name, rules::RULE_ACCESS_DELETE) {
        match hit.action {
            rules::RULE_ACTION_BLOCK => {
                record_value_rule_hit(
                    ctx,
                    &hit,
                    audit::AUDIT_RESULT_BLOCKED,
                    rules::RULE_ACCESS_DELETE,
                );
                return STATUS_ACCESS_DENIED;
            }
            rules::RULE_ACTION_ISOLATE => record_value_rule_hit(
                ctx,
                &hit,
                audit::AUDIT_RESULT_ISOLATED,
                rules::RULE_ACCESS_DELETE,
            ),
            rules::RULE_ACTION_ALLOW => record_value_rule_hit(
                ctx,
                &hit,
                audit::AUDIT_RESULT_ALLOWED,
                rules::RULE_ACCESS_DELETE,
            ),
            _ => {}
        }
    }
    let v_exists = value_exists_in(&ctx.virtual_native, &name);
    let h_exists = value_exists_in(&ctx.host_native, &name);
    if !v_exists && !h_exists {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if v_exists {
        let Ok(handle) = (unsafe { reg_open_path(&ctx.virtual_native, KEY_SET_VALUE | KEY_READ) })
        else {
            return STATUS_ACCESS_DENIED;
        };
        let mut us = k_unicode(&name);
        let status = unsafe { with_suppressed(|| ZwDeleteValueKey(handle, &mut us)) };
        unsafe { close_handle(handle) };
        if status < 0 {
            return status;
        }
    }
    if h_exists {
        if let Err(st) = unsafe { ensure_value_tombstone(&ctx.value_tomb_native, &name) } {
            return st;
        }
    }
    STATUS_CALLBACK_BYPASS
}

unsafe fn reg_pre_delete_key(argument2: PVOID) -> NTSTATUS {
    let info = argument2 as *mut wdk_sys::REG_DELETE_KEY_INFORMATION;
    if info.is_null() {
        return STATUS_SUCCESS;
    }
    let info = unsafe { &mut *info };
    let ctx_ptr = info.ObjectContext as *const RegObjectCtx;
    if ctx_ptr.is_null() {
        return STATUS_SUCCESS;
    }
    let ctx = unsafe { &*ctx_ptr };
    if key_subkey_count(&ctx.virtual_native) > 0 || key_subkey_count(&ctx.host_native) > 0 {
        return STATUS_KEY_HAS_CHILDREN;
    }
    match unsafe {
        reg_create_with_ancestors(
            &ctx.tombstone_native,
            KEY_ALL_ACCESS,
            REG_OPTION_NON_VOLATILE,
        )
    } {
        Ok((handle, _)) => {
            unsafe { close_handle(handle) };
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

unsafe fn deny_hive_operation() -> NTSTATUS {
    let mut sid_buf = [0u8; isobox_driver_core::sid::SID_MAX_BYTES];
    let Some(sid_len) = (unsafe { current_process_sid(&mut sid_buf) }) else {
        return STATUS_SUCCESS;
    };
    let Some(policy) = POLICIES.lookup_by_sid(&sid_buf[..sid_len]) else {
        return STATUS_SUCCESS;
    };
    if policy.flags & wire::WIRE_FLAG_FILES == 0 {
        return STATUS_SUCCESS;
    }
    STATUS_ACCESS_DENIED
}

/// Host fall-through opens for unmapped HKLM/HKCR read/enum routes complete
/// with `STATUS_SUCCESS` and no callback context. Attach the same context in
/// the post callback so value-level rules can still filter host values and
/// enumeration on those handles.
unsafe fn reg_post_open(argument2: PVOID) -> NTSTATUS {
    let info = argument2 as *const wdk_sys::_REG_POST_OPERATION_INFORMATION;
    if info.is_null() {
        return STATUS_SUCCESS;
    }
    let info = unsafe { &*info };
    if info.Status < 0 || info.Object.is_null() || !info.ObjectContext.is_null() {
        return STATUS_SUCCESS;
    }
    let mut sid_buf = [0u8; isobox_driver_core::sid::SID_MAX_BYTES];
    let Some(sid_len) = (unsafe { current_process_sid(&mut sid_buf) }) else {
        return STATUS_SUCCESS;
    };
    let Some(policy) = POLICIES.lookup_by_sid(&sid_buf[..sid_len]) else {
        return STATUS_SUCCESS;
    };
    if policy.flags & wire::WIRE_FLAG_FILES == 0 {
        return STATUS_SUCCESS;
    }
    let object = info.Object;
    let mut cookie = current_cookie();
    let mut object_id: u64 = 0;
    let mut object_name: wdk_sys::PCUNICODE_STRING = null_mut();
    let status = unsafe {
        CmCallbackGetKeyObjectIDEx(
            &mut cookie,
            object,
            &mut object_id,
            &mut object_name,
            0,
        )
    };
    if status < 0 || object_name.is_null() {
        return STATUS_SUCCESS;
    }
    let name = unsafe { &*object_name };
    let native = if !name.Buffer.is_null() && name.Length > 0 {
        let units = unsafe {
            core::slice::from_raw_parts(name.Buffer as *const u16, name.Length as usize / 2)
        };
        units.to_vec()
    } else {
        Vec::new()
    };
    unsafe { CmCallbackReleaseKeyObjectIDEx(object_name) };
    if native.is_empty() {
        return STATUS_SUCCESS;
    }
    let Some(host_dos) = reg_virt::native_to_host_path(&policy.sid_string, &native) else {
        return STATUS_SUCCESS;
    };
    if route_for(&policy, &host_dos, reg_virt::RegAccess::Read)
        != reg_virt::RegRoute::VirtualRead
    {
        return STATUS_SUCCESS;
    }
    let _ = unsafe { attach_context(&policy, object, &host_dos) };
    STATUS_SUCCESS
}

unsafe extern "C" fn registry_callback(
    _callback_context: PVOID,
    argument1: PVOID,
    argument2: PVOID,
) -> NTSTATUS {
    use wdk_sys::_REG_NOTIFY_CLASS as RegNt;
    if argument2.is_null() {
        return STATUS_SUCCESS;
    }
    let notify_class = argument1 as usize as i32;
    if notify_class == RegNt::RegNtCallbackObjectContextCleanup {
        let info = argument2 as *mut wdk_sys::REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION;
        let ctx_ptr = unsafe { (*info).ObjectContext as *mut RegObjectCtx };
        if !ctx_ptr.is_null() {
            drop(unsafe { Box::from_raw(ctx_ptr) });
        }
        return STATUS_SUCCESS;
    }
    if POLICY_COUNT.load(Ordering::Acquire) == 0 {
        return STATUS_SUCCESS;
    }
    if unsafe { KeGetCurrentIrql() } != 0 || suppressed_now() {
        return STATUS_SUCCESS;
    }
    match notify_class {
        RegNt::RegNtPreCreateKeyEx => unsafe { reg_pre_create_open(argument2, true) },
        RegNt::RegNtPreOpenKeyEx => unsafe { reg_pre_create_open(argument2, false) },
        RegNt::RegNtPostCreateKeyEx | RegNt::RegNtPostOpenKeyEx => unsafe {
            reg_post_open(argument2)
        },
        RegNt::RegNtPreQueryValueKey => unsafe { reg_pre_query_value(argument2) },
        RegNt::RegNtPreQueryKey => unsafe { reg_pre_query_key(argument2) },
        RegNt::RegNtPreQueryMultipleValueKey => unsafe {
            reg_pre_query_multiple_value(argument2)
        },
        RegNt::RegNtPreRenameKey => unsafe { reg_pre_rename_key(argument2) },
        RegNt::RegNtPreEnumerateValueKey => unsafe { reg_pre_enumerate_value(argument2) },
        RegNt::RegNtPreEnumerateKey => unsafe { reg_pre_enumerate_key(argument2) },
        RegNt::RegNtPreSetValueKey => unsafe { reg_pre_set_value(argument2) },
        RegNt::RegNtPreDeleteValueKey => unsafe { reg_pre_delete_value(argument2) },
        RegNt::RegNtPreDeleteKey => unsafe { reg_pre_delete_key(argument2) },
        RegNt::RegNtPreLoadKey
        | RegNt::RegNtPreUnLoadKey
        | RegNt::RegNtPreRestoreKey
        | RegNt::RegNtPreSaveKey
        | RegNt::RegNtPreReplaceKey => unsafe { deny_hive_operation() },
        _ => STATUS_SUCCESS,
    }
}

pub unsafe fn register(driver: *mut wdk_sys::DRIVER_OBJECT) -> NTSTATUS {
    if REG_REGISTERED.load(Ordering::Acquire) {
        return STATUS_SUCCESS;
    }
    let mut altitude = k_unicode(&REG_ALTITUDE);
    let mut cookie = LARGE_INTEGER::default();
    let status = unsafe {
        CmRegisterCallbackEx(
            Some(registry_callback),
            &mut altitude,
            driver as PVOID,
            null_mut(),
            &mut cookie,
            null_mut(),
        )
    };
    if status < 0 {
        return status;
    }
    REG_COOKIE.store(cookie.QuadPart, Ordering::Release);
    REG_REGISTERED.store(true, Ordering::Release);
    STATUS_SUCCESS
}

pub unsafe fn unregister() {
    if !REG_REGISTERED.swap(false, Ordering::AcqRel) {
        return;
    }
    let raw = REG_COOKIE.swap(0, Ordering::AcqRel);
    let mut cookie = LARGE_INTEGER::default();
    cookie.QuadPart = raw;
    unsafe {
        let _ = CmUnRegisterCallback(cookie);
    }
}
