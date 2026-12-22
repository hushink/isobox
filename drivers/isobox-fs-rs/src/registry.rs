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

use isobox_driver_core::{reg_virt, wire};
use wdk_sys::ntddk::{
    CmCallbackGetKeyObjectIDEx, CmCallbackReleaseKeyObjectIDEx, CmRegisterCallbackEx,
    CmSetCallbackObjectContext, CmUnRegisterCallback, ExGetPreviousMode,
    KeAcquireSpinLockRaiseToDpc, KeGetCurrentIrql, KeInitializeSpinLock, KeReleaseSpinLock,
    ObReferenceObjectByHandle, ProbeForWrite, PsGetCurrentThreadId, ZwClose, ZwCreateKey,
    ZwDeleteValueKey, ZwEnumerateKey, ZwEnumerateValueKey, ZwOpenKey, ZwOpenKeyEx, ZwQueryKey,
    ZwQueryValueKey, ZwSetValueKey,
};
use wdk_sys::{
    HANDLE, KSPIN_LOCK, LARGE_INTEGER, NTSTATUS, OBJECT_ATTRIBUTES, PULONG, PUNICODE_STRING, PVOID,
    STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER,
    STATUS_SUCCESS, STATUS_UNSUCCESSFUL, UNICODE_STRING,
};

use super::{current_process_sid, Policy, POLICIES, POLICY_COUNT};

const STATUS_CALLBACK_BYPASS: NTSTATUS = wdk_sys::STATUS_CALLBACK_BYPASS;
const STATUS_KEY_HAS_CHILDREN: NTSTATUS = wdk_sys::STATUS_KEY_HAS_CHILDREN;
const STATUS_NO_MORE_ENTRIES: NTSTATUS = -2_147_483_622;
const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = wdk_sys::STATUS_OBJECT_NAME_NOT_FOUND;
const STATUS_OBJECT_PATH_NOT_FOUND: NTSTATUS = wdk_sys::STATUS_OBJECT_PATH_NOT_FOUND;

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
const KEY_BASIC_INFORMATION: i32 = 0;
const KEY_FULL_INFORMATION: i32 = 2;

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

fn k_unicode(units: &[u16]) -> UNICODE_STRING {
    UNICODE_STRING {
        Length: (units.len() * 2) as u16,
        MaximumLength: (units.len() * 2) as u16,
        Buffer: units.as_ptr() as *mut u16,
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
    let mut out: Vec<u16> = b"\\Registry\\Machine".iter().map(|&b| b as u16).collect();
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
    host_native: Vec<u16>,
    virtual_native: Vec<u16>,
    tombstone_native: Vec<u16>,
    value_tomb_native: Vec<u16>,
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
    let ctx_ptr = Box::into_raw(Box::new(RegObjectCtx {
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

fn key_tombstoned(path: &[u16]) -> bool {
    match unsafe { reg_open_path(path, KEY_READ) } {
        Ok(h) => {
            unsafe { close_handle(h) };
            true
        }
        Err(_) => false,
    }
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
    match route_for(&policy, &host_dos, access) {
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
    if is_user_previous_mode() {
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
        RegNt::RegNtPreQueryValueKey => unsafe { reg_pre_query_value(argument2) },
        RegNt::RegNtPreEnumerateValueKey => unsafe { reg_pre_enumerate_value(argument2) },
        RegNt::RegNtPreEnumerateKey => unsafe { reg_pre_enumerate_key(argument2) },
        RegNt::RegNtPreSetValueKey => unsafe { reg_pre_set_value(argument2) },
        RegNt::RegNtPreDeleteValueKey => unsafe { reg_pre_delete_value(argument2) },
        RegNt::RegNtPreDeleteKey => unsafe { reg_pre_delete_key(argument2) },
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
