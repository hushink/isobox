#![no_std]

extern crate alloc;
#[cfg(not(test))]
extern crate wdk_panic;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{addr_of, null_mut};
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use isobox_driver_core::{
    audit, dir_enum, icmp, precreate, reg_value_rules, rules, sid, virt, wire,
};
use wdk_alloc::WdkAllocator;
use wdk_sys::ntddk::{
    ExFreePool, IoCreateSymbolicLink, IoDeleteDevice, IoDeleteSymbolicLink, IoGetCurrentProcess,
    KeAcquireSpinLockRaiseToDpc, KeGetCurrentIrql, KeInitializeSpinLock, KeQuerySystemTimePrecise,
    KeReleaseSpinLock, PsDereferencePrimaryToken, PsGetCurrentProcessId, PsReferencePrimaryToken,
    SeQueryInformationToken,
};
use wdk_sys::{
    DRIVER_OBJECT, IO_NO_INCREMENT, IRP_MJ_CLEANUP, IRP_MJ_CLOSE, IRP_MJ_CREATE,
    IRP_MJ_DEVICE_CONTROL, KSPIN_LOCK, LARGE_INTEGER, NTSTATUS, PCUNICODE_STRING, PEPROCESS, PIRP,
    PVOID, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_END_OF_FILE,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_PARAMETER,
    STATUS_NAME_TOO_LONG, STATUS_NOT_A_DIRECTORY, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, STATUS_OBJECT_NAME_COLLISION,
    STATUS_NOT_SUPPORTED, STATUS_REPARSE, STATUS_SUCCESS, STATUS_UNSUCCESSFUL, TOKEN_USER,
};

#[allow(
    non_snake_case,
    non_camel_case_types,
    non_upper_case_globals,
    dead_code,
    clippy::all
)]
mod flt {
    include!(concat!(env!("OUT_DIR"), "/flt_bindings.rs"));
}

mod registry;
mod wfp;

#[global_allocator]
static GLOBAL_ALLOCATOR: WdkAllocator = WdkAllocator;

const IOCTL_SET_BOX_POLICY: u32 = 0x0022_A004;
const IOCTL_REMOVE_BOX: u32 = 0x0022_A008;
const IOCTL_SET_ICMP_POLICY: u32 = 0x0022_A00C;
const IOCTL_QUERY_DRIVER_VERSION: u32 = 0x0022_A010;
const IOCTL_QUERY_STATUS: u32 = 0x0022_6014;
const IOCTL_SET_BOX_RULES: u32 = 0x0022_A018;
const IOCTL_QUERY_AUDIT: u32 = 0x0022_601C;
const IOCTL_QUERY_AUDIT_DETAILS: u32 = 0x0022_6034;
const IOCTL_SET_BOX_AUDIT: u32 = 0x0022_A020;
const IOCTL_SET_BOX_REGISTRY_RULES: u32 = 0x0022_A024;
const IOCTL_SET_BOX_PROCESS_RULES: u32 = 0x0022_A028;
const IOCTL_SET_BOX_REGISTRY_VALUE_RULES: u32 = 0x0022_A02C;
const IOCTL_SET_ICMP_RULES: u32 = 0x0022_A030;
const DRIVER_CAPABILITY_STATUS_QUERY: u32 = 1;
const DRIVER_CAPABILITY_AUDIT_QUERY: u32 = 2;
const DRIVER_CAPABILITY_FILE_RULES: u32 = 4;
const DRIVER_CAPABILITY_REGISTRY_RULES: u32 = 8;
const DRIVER_CAPABILITY_PROCESS_RULES: u32 = 16;
const DRIVER_CAPABILITY_REGISTRY_VALUE_RULES: u32 = 32;
const DRIVER_CAPABILITY_ICMP_RULES: u32 = 64;
const DRIVER_CAPABILITY_AUDIT_DETAILS: u32 = 128;
const FLT_FILE_NAME_NORMALIZED: u32 = 0x0000_0001;
const FLT_FILE_NAME_OPENED: u32 = 0x0000_0002;
const FLT_FILE_NAME_QUERY_DEFAULT: u32 = 0x0000_0100;
const IRP_MJ_OPERATION_END: u8 = 0x80;
const IRP_MJ_SET_INFORMATION_MAJOR: u8 = 0x06;
const IRP_MJ_DIRECTORY_CONTROL_MAJOR: u8 = 0x0c;
const IRP_MN_QUERY_DIRECTORY: u8 = 0x01;
const FILE_RENAME_INFORMATION_CLASS: u32 = 10;
const FILE_LINK_INFORMATION_CLASS: u32 = 11;
const FILE_DISPOSITION_INFORMATION_CLASS: u32 = 13;
const FILE_LINK_INFORMATION_BYPASS_ACCESS_CHECK_CLASS: u32 = 57;
const FILE_DISPOSITION_INFORMATION_EX_CLASS: u32 = 64;
const FILE_RENAME_INFORMATION_EX_CLASS: u32 = 65;
const FILE_LINK_INFORMATION_EX_CLASS: u32 = 72;
const FILE_LINK_INFORMATION_EX_BYPASS_ACCESS_CHECK_CLASS: u32 = 73;
const FILE_DELETE_ON_CLOSE_OPTION: u32 = 0x0000_1000;
const FILE_DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_READ_DATA: u32 = 0x0000_0001;
const FILE_WRITE_DATA: u32 = 0x0000_0002;
const SL_RESTART_SCAN: u8 = 0x01;
const SL_RETURN_SINGLE_ENTRY: u8 = 0x02;
const APC_LEVEL_IRQL: u8 = 1;
const FILE_NAMES_INFORMATION_CLASS: u32 = 12;
const QUERY_DIR_BUFFER_SIZE: usize = 0x4000;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
const FILE_OPEN: u32 = 0x0000_0001;
const FILE_OPEN_IF: u32 = 0x0000_0003;
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const OBJ_KERNEL_HANDLE: u32 = 0x0000_0200;
const FO_VOLUME_OPEN: u32 = 0x0040_0000;
const SL_OPEN_TARGET_DIRECTORY: u8 = 0x04;
const DIR_TOMBSTONE_MARKER: &[u8] = b":$isobox_dir_tombstone";
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

// Compile-time contract with crates/isobox/src/driver.rs.
const _: () = assert!(IOCTL_SET_BOX_POLICY == ctl_code(0x22, 0x801, 0, 2));
const _: () = assert!(IOCTL_REMOVE_BOX == ctl_code(0x22, 0x802, 0, 2));
const _: () = assert!(IOCTL_SET_ICMP_POLICY == ctl_code(0x22, 0x803, 0, 2));
const _: () = assert!(IOCTL_QUERY_DRIVER_VERSION == ctl_code(0x22, 0x804, 0, 2));
const _: () = assert!(IOCTL_QUERY_STATUS == ctl_code(0x22, 0x805, 0, 1));
const _: () = assert!(IOCTL_SET_BOX_RULES == ctl_code(0x22, 0x806, 0, 2));
const _: () = assert!(IOCTL_QUERY_AUDIT == ctl_code(0x22, 0x807, 0, 1));
const _: () = assert!(IOCTL_QUERY_AUDIT_DETAILS == ctl_code(0x22, 0x80D, 0, 1));
const _: () = assert!(IOCTL_SET_BOX_AUDIT == ctl_code(0x22, 0x808, 0, 2));
const _: () = assert!(IOCTL_SET_BOX_REGISTRY_RULES == ctl_code(0x22, 0x809, 0, 2));
const _: () = assert!(IOCTL_SET_BOX_PROCESS_RULES == ctl_code(0x22, 0x80A, 0, 2));
const _: () = assert!(IOCTL_SET_BOX_REGISTRY_VALUE_RULES == ctl_code(0x22, 0x80B, 0, 2));
const _: () = assert!(IOCTL_SET_ICMP_RULES == ctl_code(0x22, 0x80C, 0, 2));

const fn wide_ascii<const N: usize>(s: &str) -> [u16; N] {
    let bytes = s.as_bytes();
    let mut out = [0u16; N];
    let mut i = 0;
    while i < bytes.len() && i < N {
        out[i] = bytes[i] as u16;
        i += 1;
    }
    out
}

static DEVICE_NAME: [u16; 21] = wide_ascii(r"\Device\IsoboxControl");
static SYMLINK_NAME: [u16; 25] = wide_ascii(r"\DosDevices\IsoboxControl");
static SDDL: [u16; 27] = wide_ascii(r"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
static STATUS_DEVICE_NAME: [u16; 20] = wide_ascii(r"\Device\IsoboxStatus");
static STATUS_SYMLINK_NAME: [u16; 24] = wide_ascii(r"\DosDevices\IsoboxStatus");
static STATUS_SDDL: [u16; 39] = wide_ascii(r"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;IU)");

const ISOBOX_DEVICE_CLASS_GUID: flt::GUID = flt::GUID {
    Data1: 0x7c3e_2f10,
    Data2: 0x5b4a,
    Data3: 0x4c8d,
    Data4: [0x9e, 0x21, 0x3a, 0xb4, 0x5c, 0x6d, 0x7e, 0x8f],
};

unsafe extern "C" {
    fn IoCompleteRequest(irp: PIRP, priority_boost: wdk_sys::CCHAR);
    fn PsGetProcessImageFileName(process: PEPROCESS) -> *const u8;
}

static FILTER: AtomicPtr<flt::_FLT_FILTER> = AtomicPtr::new(null_mut());
static CONTROL_DEVICE: AtomicPtr<flt::_DEVICE_OBJECT> = AtomicPtr::new(null_mut());
static STATUS_DEVICE: AtomicPtr<flt::_DEVICE_OBJECT> = AtomicPtr::new(null_mut());

struct VolumeMap {
    nt_name: Vec<u16>,
    drive: u8,
}

struct FileMapping {
    path: Vec<u16>,
    dos_path: Vec<u16>,
    access: u32,
}

#[allow(dead_code)]
struct RegistryMapping {
    key: Vec<u16>,
    access: u32,
}

struct Policy {
    box_id: [u8; 32],
    flags: u32,
    sid: [u8; sid::SID_MAX_BYTES],
    sid_size: usize,
    sid_string: Vec<u16>,
    box_dir: Vec<u16>,
    box_dir_dos: Vec<u16>,
    profile_dir: Vec<u16>,
    profile_dir_dos: Vec<u16>,
    virtual_root: Vec<u16>,
    reg_virtual_base: Vec<u16>,
    volumes: Vec<VolumeMap>,
    mappings: Vec<FileMapping>,
    #[allow(dead_code)]
    registry_mappings: Vec<RegistryMapping>,
}

struct PolicyTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    items: UnsafeCell<Vec<Arc<Policy>>>,
}

// SAFETY: accesses to `lock` and `items` are serialized by the spinlock.
unsafe impl Sync for PolicyTable {}

impl PolicyTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            items: UnsafeCell::new(Vec::new()),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Vec<Arc<Policy>>) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.items.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    fn lookup_by_sid(&self, sid: &[u8]) -> Option<Arc<Policy>> {
        self.locked(|items| {
            items
                .iter()
                .find(|p| p.sid_size == sid.len() && &p.sid[..p.sid_size] == sid)
                .cloned()
        })
    }

    fn insert_or_replace(&self, policy: Arc<Policy>) -> Option<Arc<Policy>> {
        self.locked(|items| {
            let existing = items.iter().position(|p| p.box_id == policy.box_id);
            let old = existing.map(|i| items.remove(i));
            items.push(policy);
            if old.is_none() {
                POLICY_COUNT.fetch_add(1, Ordering::AcqRel);
            }
            old
        })
    }

    fn remove_by_box_id(&self, box_id: &[u8]) -> Option<Arc<Policy>> {
        self.locked(|items| {
            let removed = items
                .iter()
                .position(|p| p.box_id.as_slice() == box_id)
                .map(|i| items.remove(i));
            if removed.is_some() {
                POLICY_COUNT.fetch_sub(1, Ordering::AcqRel);
            }
            removed
        })
    }

    fn clear(&self) -> Vec<Arc<Policy>> {
        self.locked(|items| {
            let old = core::mem::take(items);
            if !old.is_empty() {
                POLICY_COUNT.store(0, Ordering::Release);
            }
            old
        })
    }
}

static POLICIES: PolicyTable = PolicyTable::new();
static POLICY_COUNT: AtomicUsize = AtomicUsize::new(0);

struct CompiledRule {
    enabled: bool,
    index: u32,
    id: u64,
    action: u32,
    access: u32,
    process: Vec<u16>,
    path: Vec<u16>,
}

struct RuleTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    items: UnsafeCell<Vec<([u8; 32], Arc<Vec<CompiledRule>>)>>,
}

// SAFETY: accesses to `lock` and `items` are serialized by the spinlock.
unsafe impl Sync for RuleTable {}

impl RuleTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            items: UnsafeCell::new(Vec::new()),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Vec<([u8; 32], Arc<Vec<CompiledRule>>)>) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.items.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    fn lookup(&self, box_id: &[u8; 32]) -> Option<Arc<Vec<CompiledRule>>> {
        self.locked(|items| {
            items
                .iter()
                .find(|(id, _)| id == box_id)
                .map(|(_, rules)| Arc::clone(rules))
        })
    }

    fn insert_or_replace(&self, box_id: [u8; 32], rules: Arc<Vec<CompiledRule>>) -> Option<Arc<Vec<CompiledRule>>> {
        self.locked(|items| {
            if let Some(pos) = items.iter().position(|(id, _)| *id == box_id) {
                Some(core::mem::replace(&mut items[pos].1, rules))
            } else {
                items.push((box_id, rules));
                None
            }
        })
    }

    fn remove_by_box_id(&self, box_id: &[u8]) -> Option<Arc<Vec<CompiledRule>>> {
        self.locked(|items| {
            items
                .iter()
                .position(|(id, _)| id.as_slice() == box_id)
                .map(|pos| items.remove(pos).1)
        })
    }

    fn clear(&self) -> Vec<Arc<Vec<CompiledRule>>> {
        self.locked(|items| core::mem::take(items).into_iter().map(|(_, rules)| rules).collect())
    }
}

static RULES: RuleTable = RuleTable::new();
pub(crate) static REG_RULES: RuleTable = RuleTable::new();

struct CompiledValueRule {
    enabled: bool,
    index: u32,
    action: u32,
    access: u32,
    process: Vec<u16>,
    path: Vec<u16>,
    value: Vec<u16>,
}

struct ValueRuleTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    items: UnsafeCell<Vec<([u8; 32], Arc<Vec<CompiledValueRule>>)>>,
}

// SAFETY: accesses to `lock` and `items` are serialized by the spinlock.
unsafe impl Sync for ValueRuleTable {}

impl ValueRuleTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            items: UnsafeCell::new(Vec::new()),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Vec<([u8; 32], Arc<Vec<CompiledValueRule>>)>) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.items.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    fn lookup(&self, box_id: &[u8; 32]) -> Option<Arc<Vec<CompiledValueRule>>> {
        self.locked(|items| {
            items
                .iter()
                .find(|(id, _)| id == box_id)
                .map(|(_, rules)| Arc::clone(rules))
        })
    }

    fn insert_or_replace(
        &self,
        box_id: [u8; 32],
        rules: Arc<Vec<CompiledValueRule>>,
    ) -> Option<Arc<Vec<CompiledValueRule>>> {
        self.locked(|items| {
            if let Some(pos) = items.iter().position(|(id, _)| *id == box_id) {
                Some(core::mem::replace(&mut items[pos].1, rules))
            } else {
                items.push((box_id, rules));
                None
            }
        })
    }

    fn remove_by_box_id(&self, box_id: &[u8]) -> Option<Arc<Vec<CompiledValueRule>>> {
        self.locked(|items| {
            items
                .iter()
                .position(|(id, _)| id.as_slice() == box_id)
                .map(|pos| items.remove(pos).1)
        })
    }

    fn clear(&self) -> Vec<Arc<Vec<CompiledValueRule>>> {
        self.locked(|items| core::mem::take(items).into_iter().map(|(_, rules)| rules).collect())
    }
}

pub(crate) static REG_VALUE_RULES: ValueRuleTable = ValueRuleTable::new();

const AUDIT_MAX_PROCESS_CHARS: usize = 64;
const AUDIT_MAX_PATH_CHARS: usize = 512;
const AUDIT_MAX_REDIRECT_CHARS: usize = 1024;

#[derive(Clone)]
struct StoredAuditRecord {
    seq: u64,
    timestamp_ticks: u64,
    result: u32,
    access: u32,
    rule_index: u32,
    rule_id: u64,
    pid: u32,
    process: Vec<u16>,
    path: Vec<u16>,
    redirect: Vec<u16>,
}

struct AuditEntry {
    box_id: [u8; 32],
    token: [u8; audit::AUDIT_TOKEN_BYTES],
    records: Vec<StoredAuditRecord>,
    next_seq: u64,
    dropped: u64,
}

struct AuditTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    items: UnsafeCell<Vec<AuditEntry>>,
}

// SAFETY: accesses to `lock` and `items` are serialized by the spinlock.
unsafe impl Sync for AuditTable {}

impl AuditTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            items: UnsafeCell::new(Vec::new()),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Vec<AuditEntry>) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.items.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    fn configure(
        &self,
        box_id: [u8; 32],
        token: Option<[u8; audit::AUDIT_TOKEN_BYTES]>,
    ) -> Option<AuditEntry> {
        self.locked(|items| {
            let old = items
                .iter()
                .position(|entry| entry.box_id == box_id)
                .map(|pos| items.remove(pos));
            if let Some(token) = token {
                items.push(AuditEntry {
                    box_id,
                    token,
                    records: Vec::new(),
                    next_seq: 1,
                    dropped: 0,
                });
            }
            old
        })
    }

    fn remove_by_box_id(&self, box_id: &[u8]) -> Option<AuditEntry> {
        self.locked(|items| {
            items
                .iter()
                .position(|entry| entry.box_id.as_slice() == box_id)
                .map(|pos| items.remove(pos))
        })
    }

    fn clear(&self) -> Vec<AuditEntry> {
        self.locked(|items| core::mem::take(items))
    }
}

static AUDITS: AuditTable = AuditTable::new();

fn truncate_units(input: &[u16], max: usize) -> Vec<u16> {
    input.iter().take(max).copied().collect()
}

fn current_time_ticks() -> u64 {
    let mut now = LARGE_INTEGER::default();
    unsafe {
        KeQuerySystemTimePrecise(&mut now);
        now.QuadPart.max(0) as u64
    }
}

pub(crate) fn record_audit(
    box_id: &[u8; 32],
    pid: u32,
    process: &[u16],
    path: &[u16],
    result: u32,
    access: u32,
    rule_index: u32,
) {
    record_audit_detail(
        box_id,
        pid,
        process,
        path,
        &[],
        result,
        access,
        rule_index,
        0,
    );
}

pub(crate) fn record_audit_detail(
    box_id: &[u8; 32],
    pid: u32,
    process: &[u16],
    path: &[u16],
    redirect: &[u16],
    result: u32,
    access: u32,
    rule_index: u32,
    rule_id: u64,
) {
    let timestamp_ticks = current_time_ticks();
    AUDITS.locked(|items| {
        let Some(entry) = items.iter_mut().find(|entry| &entry.box_id == box_id) else {
            return;
        };
        if entry.records.len() >= audit::AUDIT_RING_CAPACITY {
            entry.records.remove(0);
            entry.dropped = entry.dropped.saturating_add(1);
        }
        let seq = entry.next_seq;
        entry.next_seq = entry.next_seq.wrapping_add(1);
        entry.records.push(StoredAuditRecord {
            seq,
            timestamp_ticks,
            result,
            access,
            rule_index,
            rule_id,
            pid,
            process: truncate_units(process, AUDIT_MAX_PROCESS_CHARS),
            path: truncate_units(path, AUDIT_MAX_PATH_CHARS),
            redirect: truncate_units(redirect, AUDIT_MAX_REDIRECT_CHARS),
        });
    });
}

pub(crate) fn audit_configured(box_id: &[u8; 32]) -> bool {
    AUDITS.locked(|items| items.iter().any(|entry| &entry.box_id == box_id))
}

struct DirQueryState {
    class: u32,
    tombstones: Vec<Vec<u16>>,
    pending: Vec<Vec<u8>>,
    backlog: Vec<Vec<u8>>,
}

struct DirStateTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    entries: UnsafeCell<Vec<(usize, *mut DirQueryState)>>,
}

// SAFETY: accesses to `lock` and `entries` are serialized by the spinlock.
unsafe impl Sync for DirStateTable {}

impl DirStateTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            entries: UnsafeCell::new(Vec::new()),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Vec<(usize, *mut DirQueryState)>) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.entries.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    fn get(&self, key: usize, class: u32, restart: bool) -> Option<*mut DirQueryState> {
        self.locked(|entries| {
            entries.iter().find_map(|(k, ptr)| {
                if *k == key && !restart && unsafe { (**ptr).class } == class {
                    Some(*ptr)
                } else {
                    None
                }
            })
        })
    }

    fn replace(&self, key: usize, ptr: *mut DirQueryState) -> Option<*mut DirQueryState> {
        self.locked(|entries| {
            if let Some(pos) = entries.iter().position(|(k, _)| *k == key) {
                let old = entries[pos].1;
                entries[pos] = (key, ptr);
                Some(old)
            } else {
                entries.push((key, ptr));
                None
            }
        })
    }

    fn remove(&self, key: usize) -> Option<*mut DirQueryState> {
        self.locked(|entries| {
            entries
                .iter()
                .position(|(k, _)| *k == key)
                .map(|pos| entries.remove(pos).1)
        })
    }

    fn clear(&self) -> Vec<*mut DirQueryState> {
        self.locked(|entries| {
            core::mem::take(entries)
                .into_iter()
                .map(|(_, ptr)| ptr)
                .collect()
        })
    }
}

static DIR_STATES: DirStateTable = DirStateTable::new();

#[derive(Clone, Copy)]
struct DeleteOpenState {
    virtual_is_dir: bool,
    tombstone_is_dir: bool,
    created_tombstone: bool,
    created_virtual: bool,
    committed: bool,
}

fn delete_open_key(path: &[u16]) -> Vec<u16> {
    path.iter().map(|&unit| fold_unit(unit)).collect()
}

struct DeleteOpenEntry {
    key: Vec<u16>,
    tombstone: Vec<u16>,
    state: DeleteOpenState,
}

struct DeleteOpenTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    entries: UnsafeCell<Vec<DeleteOpenEntry>>,
}

// SAFETY: accesses to `lock` and `entries` are serialized by the spinlock.
unsafe impl Sync for DeleteOpenTable {}

impl DeleteOpenTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            entries: UnsafeCell::new(Vec::new()),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Vec<DeleteOpenEntry>) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.entries.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    fn set(&self, key: Vec<u16>, tombstone: Vec<u16>, state: DeleteOpenState) {
        self.locked(|entries| {
            if let Some(pos) = entries.iter().position(|entry| entry.key == key) {
                entries[pos].tombstone = tombstone;
                entries[pos].state = state;
            } else {
                if entries.len() >= 4096 {
                    entries.remove(0);
                }
                entries.push(DeleteOpenEntry {
                    key,
                    tombstone,
                    state,
                });
            }
        });
    }

    fn contains(&self, key: &[u16]) -> bool {
        self.locked(|entries| entries.iter().any(|entry| entry.key.as_slice() == key))
    }

    fn pending_uncommitted(&self, key: &[u16]) -> Option<DeleteOpenState> {
        self.locked(|entries| {
            entries
                .iter()
                .find(|entry| entry.key.as_slice() == key && !entry.state.committed)
                .map(|entry| entry.state)
        })
    }

    fn set_committed(&self, key: &[u16], committed: bool) {
        self.locked(|entries| {
            if let Some(entry) = entries.iter_mut().find(|entry| entry.key.as_slice() == key) {
                entry.state.committed = committed;
            }
        });
    }

    fn take(&self, key: &[u16]) -> Option<(Vec<u16>, DeleteOpenState)> {
        let entry = self.locked(|entries| {
            entries
                .iter()
                .position(|entry| entry.key.as_slice() == key)
                .map(|pos| entries.remove(pos))
        });
        entry.map(|entry| (entry.tombstone, entry.state))
    }

    fn is_empty(&self) -> bool {
        self.locked(|entries| entries.is_empty())
    }

    fn clear(&self) {
        let old = self.locked(|entries| core::mem::take(entries));
        drop(old);
    }
}

static DELETE_OPENS: DeleteOpenTable = DeleteOpenTable::new();

struct PendingDisposition {
    file_object: usize,
    key: Vec<u16>,
    delete_flag: bool,
}

struct PendingDispositionTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    entries: UnsafeCell<Vec<PendingDisposition>>,
}

// SAFETY: accesses to `lock` and `entries` are serialized by the spinlock.
unsafe impl Sync for PendingDispositionTable {}

impl PendingDispositionTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            entries: UnsafeCell::new(Vec::new()),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Vec<PendingDisposition>) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.entries.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    fn set(&self, file_object: usize, key: Vec<u16>, delete_flag: bool) {
        self.locked(|entries| {
            if let Some(pos) = entries.iter().position(|entry| entry.file_object == file_object) {
                entries[pos].key = key;
                entries[pos].delete_flag = delete_flag;
            } else {
                if entries.len() >= 4096 {
                    entries.remove(0);
                }
                entries.push(PendingDisposition {
                    file_object,
                    key,
                    delete_flag,
                });
            }
        });
    }

    fn take(&self, file_object: usize) -> Option<PendingDisposition> {
        self.locked(|entries| {
            entries
                .iter()
                .position(|entry| entry.file_object == file_object)
                .map(|pos| entries.remove(pos))
        })
    }

    fn clear(&self) {
        let old = self.locked(|entries| core::mem::take(entries));
        drop(old);
    }
}

static PENDING_DISPOSITIONS: PendingDispositionTable = PendingDispositionTable::new();

unsafe fn drop_dir_state(ptr: *mut DirQueryState) {
    if !ptr.is_null() {
        drop(unsafe { Box::from_raw(ptr) });
    }
}

struct SyncWrapper<T>(T);
// SAFETY: only immutable WDK registration tables are stored in this wrapper.
unsafe impl<T> Sync for SyncWrapper<T> {}

static CALLBACKS: SyncWrapper<[flt::FLT_OPERATION_REGISTRATION; 5]> = SyncWrapper([
    flt::FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_CREATE as u8,
        Flags: 0,
        PreOperation: Some(isobox_pre_create),
        PostOperation: None,
        Reserved1: null_mut(),
    },
    flt::FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_SET_INFORMATION_MAJOR,
        Flags: 0,
        PreOperation: Some(isobox_pre_set_info),
        PostOperation: Some(isobox_post_set_info),
        Reserved1: null_mut(),
    },
    flt::FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_DIRECTORY_CONTROL_MAJOR,
        Flags: 0,
        PreOperation: Some(isobox_pre_dir_control),
        PostOperation: Some(isobox_post_dir_control),
        Reserved1: null_mut(),
    },
    flt::FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_CLEANUP as u8,
        Flags: 0,
        PreOperation: Some(isobox_pre_cleanup),
        PostOperation: None,
        Reserved1: null_mut(),
    },
    flt::FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_OPERATION_END,
        Flags: 0,
        PreOperation: None,
        PostOperation: None,
        Reserved1: null_mut(),
    },
]);

static REGISTRATION: SyncWrapper<flt::FLT_REGISTRATION> = SyncWrapper(flt::FLT_REGISTRATION {
    Size: size_of::<flt::FLT_REGISTRATION>() as u16,
    Version: 0x0203,
    Flags: 0,
    ContextRegistration: core::ptr::null(),
    OperationRegistration: addr_of!(CALLBACKS.0) as *const flt::FLT_OPERATION_REGISTRATION,
    FilterUnloadCallback: Some(isobox_unload),
    InstanceSetupCallback: None,
    InstanceQueryTeardownCallback: None,
    InstanceTeardownStartCallback: None,
    InstanceTeardownCompleteCallback: None,
    GenerateFileNameCallback: Some(isobox_generate_file_name),
    NormalizeNameComponentCallback: Some(isobox_normalize_name_component),
    NormalizeContextCleanupCallback: Some(isobox_normalize_context_cleanup),
    TransactionNotificationCallback: None,
    NormalizeNameComponentExCallback: None,
    SectionNotificationCallback: None,
});

fn flt_unicode(units: &[u16]) -> flt::UNICODE_STRING {
    flt::UNICODE_STRING {
        Length: (units.len() * 2) as u16,
        MaximumLength: (units.len() * 2) as u16,
        Buffer: units.as_ptr() as *mut u16,
    }
}

fn wdk_unicode(units: &[u16]) -> wdk_sys::UNICODE_STRING {
    wdk_sys::UNICODE_STRING {
        Length: (units.len() * 2) as u16,
        MaximumLength: (units.len() * 2) as u16,
        Buffer: units.as_ptr() as *mut u16,
    }
}

pub(crate) fn wire_units(bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        out.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    Some(out)
}

unsafe fn query_volume_name(volume: flt::PFLT_VOLUME) -> Result<Vec<u16>, NTSTATUS> {
    let mut volume_name = flt::UNICODE_STRING::default();
    let mut needed: u32 = 0;
    let _ = flt::FltGetVolumeName(volume, &mut volume_name, &mut needed);
    if needed == 0 || needed > 0xFFF0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut buffer: Vec<u16> = vec![0u16; (needed as usize + 1) / 2 + 1];
    volume_name.Buffer = buffer.as_mut_ptr();
    volume_name.Length = 0;
    volume_name.MaximumLength = needed as u16;
    let status = flt::FltGetVolumeName(volume, &mut volume_name, &mut needed);
    if status < 0 || volume_name.Length == 0 {
        return Err(if status < 0 { status } else { STATUS_UNSUCCESSFUL });
    }
    let max_units = core::cmp::min(volume_name.Length as usize / 2, buffer.len());
    let mut volume_len = max_units;
    while volume_len > 0 && buffer[volume_len - 1] == b'\\' as u16 {
        volume_len -= 1;
    }
    buffer.truncate(volume_len);
    Ok(buffer)
}

fn normalize_nt_stored(mut units: Vec<u16>) -> Vec<u16> {
    for c in units.iter_mut() {
        if *c == b'/' as u16 {
            *c = b'\\' as u16;
        }
    }
    while units.len() > 1 && units[units.len() - 1] == b'\\' as u16 {
        units.pop();
    }
    units
}

unsafe fn probe_volume_map(filter: flt::PFLT_FILTER) -> Vec<VolumeMap> {
    let mut map = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = [letter as u16, b':' as u16, 0];
        let drive_string = flt::UNICODE_STRING {
            Length: 4,
            MaximumLength: 6,
            Buffer: drive.as_ptr() as *mut u16,
        };
        let mut volume: flt::PFLT_VOLUME = null_mut();
        let status = flt::FltGetVolumeFromName(filter, &drive_string, &mut volume);
        if status < 0 || volume.is_null() {
            continue;
        }
        let name = query_volume_name(volume);
        flt::FltObjectDereference(volume as *mut c_void);
        if let Ok(nt_name) = name {
            if !nt_name.is_empty() {
                map.push(VolumeMap { nt_name, drive: letter });
            }
        }
    }
    map
}

unsafe fn convert_dos_path_to_nt(units: &[u16]) -> Result<Vec<u16>, NTSTATUS> {
    if units.len() < 3 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let drive_letter = units[0];
    let is_alpha = (b'A' as u16..=b'Z' as u16).contains(&drive_letter)
        || (b'a' as u16..=b'z' as u16).contains(&drive_letter);
    if !is_alpha || units[1] != b':' as u16 || units[2] != b'\\' as u16 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let filter = FILTER.load(Ordering::Acquire);
    if filter.is_null() {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let drive = [drive_letter, b':' as u16, 0];
    let drive_string = flt::UNICODE_STRING {
        Length: 4,
        MaximumLength: 6,
        Buffer: drive.as_ptr() as *mut u16,
    };
    let mut volume: flt::PFLT_VOLUME = null_mut();
    let status = flt::FltGetVolumeFromName(filter, &drive_string, &mut volume);
    if status < 0 {
        return Err(status);
    }
    let volume_name = query_volume_name(volume);
    flt::FltObjectDereference(volume as *mut c_void);
    let volume_name = volume_name?;
    let rest = &units[2..];
    let total = volume_name.len() + rest.len();
    if total * 2 > 0xFFFC {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&volume_name);
    out.extend_from_slice(rest);
    Ok(normalize_nt_stored(out))
}

unsafe fn build_box_policy(view: &wire::BoxPolicyView<'_>) -> Result<Policy, NTSTATUS> {
    let Some((sid_bytes, sid_size)) = sid::parse_sid_utf16(view.sid) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let sid_string = wire_units(view.sid).ok_or(STATUS_INVALID_PARAMETER)?;
    let mut reg_virtual_base: Vec<u16> = Vec::new();
    for b in b"\\Registry\\User\\" {
        reg_virtual_base.push(*b as u16);
    }
    reg_virtual_base.extend_from_slice(&sid_string);
    for b in b"\\Software\\IsoboxVirtual" {
        reg_virtual_base.push(*b as u16);
    }
    if view.box_id.len() != 32 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut box_id = [0u8; 32];
    box_id.copy_from_slice(view.box_id);

    let box_dir_units = wire_units(view.box_dir).ok_or(STATUS_INVALID_PARAMETER)?;
    let box_dir = convert_dos_path_to_nt(&box_dir_units)?;
    let profile_units = wire_units(view.profile_dir).ok_or(STATUS_INVALID_PARAMETER)?;
    let profile_dir = convert_dos_path_to_nt(&profile_units)?;
    let mut virtual_root = box_dir.clone();
    virtual_root.extend(b"\\virtual".iter().map(|&b| b as u16));
    let filter = FILTER.load(Ordering::Acquire);
    if filter.is_null() {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let volumes = probe_volume_map(filter);

    let mut mappings = Vec::new();
    let mut cursor = view.mappings;
    for _ in 0..view.mapping_count {
        let mapping = wire::next_mapping(&mut cursor).ok_or(STATUS_INVALID_PARAMETER)?;
        let units = wire_units(mapping.path).ok_or(STATUS_INVALID_PARAMETER)?;
        let path = convert_dos_path_to_nt(&units)?;
        mappings.push(FileMapping { path, dos_path: units, access: mapping.access });
    }

    let mut registry_mappings = Vec::new();
    let mut registry_cursor = view.registry_mappings;
    for _ in 0..view.registry_mapping_count {
        let mapping = wire::next_mapping(&mut registry_cursor).ok_or(STATUS_INVALID_PARAMETER)?;
        let key = wire_units(mapping.path).ok_or(STATUS_INVALID_PARAMETER)?;
        registry_mappings.push(RegistryMapping { key, access: mapping.access });
    }

    Ok(Policy {
        box_id,
        flags: view.flags,
        sid: sid_bytes,
        sid_size,
        sid_string,
        box_dir,
        box_dir_dos: box_dir_units,
        profile_dir,
        profile_dir_dos: profile_units,
        virtual_root,
        reg_virtual_base,
        volumes,
        mappings,
        registry_mappings,
    })
}

unsafe fn handle_set_box_policy(buf: &[u8]) -> NTSTATUS {
    let Some(view) = wire::parse_box_policy(buf) else {
        return STATUS_INVALID_PARAMETER;
    };
    match build_box_policy(&view) {
        Ok(policy) => {
            let old = POLICIES.insert_or_replace(Arc::new(policy));
            drop(old);
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

unsafe fn compile_box_rules(
    buf: &[u8],
) -> Result<([u8; 32], Vec<CompiledRule>), NTSTATUS> {
    let Some(view) = rules::parse_box_rules(buf) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if view.box_id.len() != 32 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut box_id = [0u8; 32];
    box_id.copy_from_slice(view.box_id);
    let mut compiled = Vec::with_capacity(view.rule_count as usize);
    let mut cursor = view.rules;
    for index in 0..view.rule_count {
        let Some(rule) = rules::next_rule(&mut cursor) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let Some(process) = wire_units(rule.process) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let Some(path) = wire_units(rule.path) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        compiled.push(CompiledRule {
            enabled: rule.enabled == 1,
            index,
            id: rules::rule_id(rule.action, rule.access, &process, &path),
            action: rule.action,
            access: rule.access,
            process,
            path,
        });
    }
    Ok((box_id, compiled))
}

unsafe fn handle_set_box_rules(buf: &[u8]) -> NTSTATUS {
    match unsafe { compile_box_rules(buf) } {
        Ok((box_id, compiled)) => {
            let old = RULES.insert_or_replace(box_id, Arc::new(compiled));
            drop(old);
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

unsafe fn handle_set_box_registry_rules(buf: &[u8]) -> NTSTATUS {
    match unsafe { compile_box_rules(buf) } {
        Ok((box_id, compiled)) => {
            let old = REG_RULES.insert_or_replace(box_id, Arc::new(compiled));
            drop(old);
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

unsafe fn compile_box_value_rules(
    buf: &[u8],
) -> Result<([u8; 32], Vec<CompiledValueRule>), NTSTATUS> {
    let Some(view) = reg_value_rules::parse_box_value_rules(buf) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if view.box_id.len() != 32 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut box_id = [0u8; 32];
    box_id.copy_from_slice(view.box_id);
    let mut compiled = Vec::with_capacity(view.rule_count as usize);
    let mut cursor = view.rules;
    for index in 0..view.rule_count {
        let Some(rule) = reg_value_rules::next_value_rule(&mut cursor) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let Some(process) = wire_units(rule.process) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let Some(path) = wire_units(rule.path) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let Some(value) = wire_units(rule.value) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        compiled.push(CompiledValueRule {
            enabled: rule.enabled == 1,
            index,
            action: rule.action,
            access: rule.access,
            process,
            path,
            value,
        });
    }
    if !cursor.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok((box_id, compiled))
}

unsafe fn handle_set_box_registry_value_rules(buf: &[u8]) -> NTSTATUS {
    match unsafe { compile_box_value_rules(buf) } {
        Ok((box_id, compiled)) => {
            let old = REG_VALUE_RULES.insert_or_replace(box_id, Arc::new(compiled));
            drop(old);
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

unsafe fn handle_set_box_audit(buf: &[u8]) -> NTSTATUS {
    let Some(view) = audit::parse_audit_config(buf) else {
        return STATUS_INVALID_PARAMETER;
    };
    if view.box_id.len() != 32 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut box_id = [0u8; 32];
    box_id.copy_from_slice(view.box_id);
    let token = match view.token {
        None => None,
        Some(bytes) => {
            if bytes.len() != audit::AUDIT_TOKEN_BYTES {
                return STATUS_INVALID_PARAMETER;
            }
            let mut token = [0u8; audit::AUDIT_TOKEN_BYTES];
            token.copy_from_slice(bytes);
            Some(token)
        }
    };
    let old = AUDITS.configure(box_id, token);
    drop(old);
    STATUS_SUCCESS
}

unsafe fn handle_query_audit(
    buffer: *mut u8,
    input_len: u32,
    output_len: u32,
) -> Result<u32, NTSTATUS> {
    if buffer.is_null()
        || input_len == 0
        || output_len < audit::AUDIT_RESPONSE_HEADER_BYTES as u32
    {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    let (box_id, token, after_seq, max_records) = {
        let input = unsafe { core::slice::from_raw_parts(buffer as *const u8, input_len as usize) };
        let Some(view) = audit::parse_audit_query(input) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        if view.box_id.len() != 32 || view.token.len() != audit::AUDIT_TOKEN_BYTES {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut box_id = [0u8; 32];
        box_id.copy_from_slice(view.box_id);
        let mut token = [0u8; audit::AUDIT_TOKEN_BYTES];
        token.copy_from_slice(view.token);
        (box_id, token, view.after_seq, view.max_records)
    };
    let snapshot = AUDITS.locked(|items| {
        let entry = items.iter().find(|entry| entry.box_id == box_id)?;
        if !audit::tokens_equal(&entry.token, &token) {
            return None;
        }
        let dropped = entry.dropped;
        let records: Vec<StoredAuditRecord> = entry
            .records
            .iter()
            .filter(|record| record.seq > after_seq)
            .cloned()
            .collect();
        Some((dropped, records))
    });
    let Some((dropped, records)) = snapshot else {
        return Err(STATUS_ACCESS_DENIED);
    };
    let refs: Vec<audit::AuditRecordRef<'_>> = records
        .iter()
        .map(|record| audit::AuditRecordRef {
            seq: record.seq,
            timestamp_ticks: record.timestamp_ticks,
            result: record.result,
            access: record.access,
            rule_index: record.rule_index,
            pid: record.pid,
            process: &record.process,
            path: &record.path,
        })
        .collect();
    let response = audit::encode_audit_response(
        &refs,
        after_seq,
        dropped,
        max_records,
        output_len as usize,
    );
    if response.is_empty() || response.len() > output_len as usize {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(response.as_ptr(), buffer, response.len());
    }
    Ok(response.len() as u32)
}

unsafe fn handle_query_audit_details(
    buffer: *mut u8,
    input_len: u32,
    output_len: u32,
) -> Result<u32, NTSTATUS> {
    if buffer.is_null()
        || input_len == 0
        || output_len < audit::AUDIT_RESPONSE_HEADER_BYTES as u32
    {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    let (box_id, token, after_seq, max_records) = {
        let input = unsafe { core::slice::from_raw_parts(buffer as *const u8, input_len as usize) };
        let Some(view) = audit::parse_audit_detail_query(input) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        if view.box_id.len() != 32 || view.token.len() != audit::AUDIT_TOKEN_BYTES {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut box_id = [0u8; 32];
        box_id.copy_from_slice(view.box_id);
        let mut token = [0u8; audit::AUDIT_TOKEN_BYTES];
        token.copy_from_slice(view.token);
        (box_id, token, view.after_seq, view.max_records)
    };
    let snapshot = AUDITS.locked(|items| {
        let entry = items.iter().find(|entry| entry.box_id == box_id)?;
        if !audit::tokens_equal(&entry.token, &token) {
            return None;
        }
        let dropped = entry.dropped;
        let records: Vec<StoredAuditRecord> = entry
            .records
            .iter()
            .filter(|record| record.seq > after_seq)
            .cloned()
            .collect();
        Some((dropped, records))
    });
    let Some((dropped, records)) = snapshot else {
        return Err(STATUS_ACCESS_DENIED);
    };
    let refs: Vec<audit::AuditDetailRecordRef<'_>> = records
        .iter()
        .map(|record| audit::AuditDetailRecordRef {
            seq: record.seq,
            timestamp_ticks: record.timestamp_ticks,
            result: record.result,
            access: record.access,
            rule_index: record.rule_index,
            rule_id: record.rule_id,
            pid: record.pid,
            process: &record.process,
            path: &record.path,
            redirect: &record.redirect,
        })
        .collect();
    let response = audit::encode_audit_detail_response(
        &refs,
        after_seq,
        dropped,
        max_records,
        output_len as usize,
    );
    if response.is_empty() || response.len() > output_len as usize {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(response.as_ptr(), buffer, response.len());
    }
    Ok(response.len() as u32)
}

unsafe fn handle_remove_box(buf: &[u8]) -> NTSTATUS {
    let Some(box_id) = wire::parse_remove_box(buf) else {
        return STATUS_INVALID_PARAMETER;
    };
    let old = POLICIES.remove_by_box_id(box_id);
    drop(old);
    let old_rules = RULES.remove_by_box_id(box_id);
    drop(old_rules);
    let old_reg_rules = REG_RULES.remove_by_box_id(box_id);
    drop(old_reg_rules);
    let old_reg_value_rules = REG_VALUE_RULES.remove_by_box_id(box_id);
    drop(old_reg_value_rules);
    let old_audit = AUDITS.remove_by_box_id(box_id);
    drop(old_audit);
    wfp::remove_box_policy(box_id);
    STATUS_SUCCESS
}

unsafe fn handle_set_icmp_policy(buf: &[u8]) -> NTSTATUS {
    unsafe { wfp::set_policy_from_wire(buf) }
}

pub(crate) unsafe fn query_process_sid(
    process: PEPROCESS,
    out: &mut [u8; sid::SID_MAX_BYTES],
) -> Option<usize> {
    if process.is_null() {
        return None;
    }
    let token = unsafe { PsReferencePrimaryToken(process) };
    if token.is_null() {
        return None;
    }
    let mut info: PVOID = null_mut();
    // TokenUser = 1.
    let status = unsafe { SeQueryInformationToken(token, 1, &mut info) };
    unsafe { PsDereferencePrimaryToken(token) };
    if status < 0 || info.is_null() {
        if !info.is_null() {
            unsafe { ExFreePool(info) };
        }
        return None;
    }
    let user = info as *const TOKEN_USER;
    let sid_ptr = unsafe { (*user).User.Sid as *const u8 };
    if sid_ptr.is_null() {
        unsafe { ExFreePool(info) };
        return None;
    }
    let count = unsafe { *sid_ptr.add(1) } as usize;
    let sid_len = 8 + 4 * count;
    if sid_len > sid::SID_MAX_BYTES {
        unsafe { ExFreePool(info) };
        return None;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(sid_ptr, out.as_mut_ptr(), sid_len);
        ExFreePool(info);
    }
    Some(sid_len)
}

unsafe fn current_process_sid(out: &mut [u8; sid::SID_MAX_BYTES]) -> Option<usize> {
    unsafe { query_process_sid(IoGetCurrentProcess(), out) }
}

pub(crate) unsafe fn process_short_image_name(process: PEPROCESS) -> Vec<u16> {
    let mut out = Vec::new();
    let ptr = unsafe { PsGetProcessImageFileName(process) };
    if ptr.is_null() {
        return out;
    }
    // The process image name is a fixed 15-byte buffer in KPROCESS.
    for i in 0..15 {
        let byte = unsafe { *ptr.add(i) };
        if byte == 0 {
            break;
        }
        out.push(u16::from(byte));
    }
    out
}

pub(crate) unsafe fn current_process_image_name() -> Vec<u16> {
    unsafe { process_short_image_name(IoGetCurrentProcess()) }
}

pub(crate) unsafe fn current_process_id() -> u32 {
    unsafe { PsGetCurrentProcessId() as usize as u32 }
}

unsafe fn complete_status(
    data: flt::PFLT_CALLBACK_DATA,
    status: NTSTATUS,
) -> flt::FLT_PREOP_CALLBACK_STATUS {
    if !data.is_null() {
        unsafe {
            (*data).IoStatus.__bindgen_anon_1.Status = status;
            (*data).IoStatus.Information = 0;
        }
    }
    flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_COMPLETE
}

unsafe fn deny_pre_create(data: flt::PFLT_CALLBACK_DATA) -> flt::FLT_PREOP_CALLBACK_STATUS {
    unsafe { complete_status(data, STATUS_ACCESS_DENIED) }
}

fn is_missing_status(status: NTSTATUS) -> bool {
    status == STATUS_OBJECT_NAME_NOT_FOUND
        || status == STATUS_OBJECT_PATH_NOT_FOUND
        || status == STATUS_NO_SUCH_FILE
}

unsafe fn flt_create_ex(
    instance: flt::PFLT_INSTANCE,
    path: &[u16],
    desired_access: u32,
    create_disposition: u32,
    create_options: u32,
    file_attributes: u32,
    want_file_object: bool,
) -> Result<(flt::HANDLE, flt::PFILE_OBJECT), NTSTATUS> {
    if path.is_empty()
        || path
            .len()
            .checked_mul(2)
            .map_or(true, |bytes| bytes > u16::MAX as usize)
    {
        return Err(STATUS_NAME_TOO_LONG);
    }
    let filter = FILTER.load(Ordering::Acquire);
    if filter.is_null() {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let mut name = flt::UNICODE_STRING {
        Length: (path.len() * 2) as u16,
        MaximumLength: (path.len() * 2) as u16,
        Buffer: path.as_ptr() as *mut u16,
    };
    let mut object_attributes = flt::OBJECT_ATTRIBUTES {
        Length: size_of::<flt::OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: null_mut(),
        ObjectName: &mut name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        SecurityDescriptor: null_mut(),
        SecurityQualityOfService: null_mut(),
    };
    let mut iosb = flt::IO_STATUS_BLOCK::default();
    let mut handle: flt::HANDLE = null_mut();
    let mut file_object: flt::PFILE_OBJECT = null_mut();
    let status = unsafe {
        flt::FltCreateFileEx2(
            filter,
            instance,
            &mut handle,
            if want_file_object {
                &mut file_object
            } else {
                null_mut()
            },
            desired_access,
            &mut object_attributes,
            &mut iosb,
            null_mut(),
            file_attributes,
            SHARE_ALL,
            create_disposition,
            create_options,
            null_mut(),
            0,
            0,
            null_mut(),
        )
    };
    if status < 0 {
        return Err(status);
    }
    Ok((handle, file_object))
}

unsafe fn flt_create(
    instance: flt::PFLT_INSTANCE,
    path: &[u16],
    desired_access: u32,
    create_disposition: u32,
    create_options: u32,
    file_attributes: u32,
) -> Result<flt::HANDLE, NTSTATUS> {
    unsafe {
        flt_create_ex(
            instance,
            path,
            desired_access,
            create_disposition,
            create_options,
            file_attributes,
            false,
        )
    }
    .map(|(handle, _)| handle)
}

unsafe fn probe_kind(
    instance: flt::PFLT_INSTANCE,
    path: &[u16],
) -> Result<Option<bool>, NTSTATUS> {
    match unsafe {
        flt_create(
            instance,
            path,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            0,
        )
    } {
        Ok(handle) => {
            let _ = unsafe { flt::FltClose(handle) };
            return Ok(Some(false));
        }
        Err(status) => {
            if is_missing_status(status) {
                return Ok(None);
            }
            if status != STATUS_FILE_IS_A_DIRECTORY {
                return Err(status);
            }
        }
    }
    match unsafe {
        flt_create(
            instance,
            path,
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            0,
        )
    } {
        Ok(handle) => {
            let _ = unsafe { flt::FltClose(handle) };
            Ok(Some(true))
        }
        Err(status) => {
            if is_missing_status(status) || status == STATUS_NOT_A_DIRECTORY {
                Ok(None)
            } else {
                Err(status)
            }
        }
    }
}

unsafe fn ensure_directory(instance: flt::PFLT_INSTANCE, path: &[u16]) -> NTSTATUS {
    match unsafe {
        flt_create(
            instance,
            path,
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_OPEN_IF,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            FILE_ATTRIBUTE_DIRECTORY,
        )
    } {
        Ok(handle) => {
            let _ = unsafe { flt::FltClose(handle) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

unsafe fn ensure_file(instance: flt::PFLT_INSTANCE, path: &[u16]) -> NTSTATUS {
    match unsafe {
        flt_create(
            instance,
            path,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            FILE_ATTRIBUTE_NORMAL,
        )
    } {
        Ok(handle) => {
            let _ = unsafe { flt::FltClose(handle) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

unsafe fn ensure_parent_dirs(box_dir: &[u16], target: &[u16]) -> NTSTATUS {
    if !precreate::path_within(box_dir, target) {
        return STATUS_INVALID_PARAMETER;
    }
    let mut i = box_dir.len();
    while i < target.len() {
        if target[i] == b'\\' as u16 && i > box_dir.len() && i + 1 < target.len() {
            let status = unsafe { ensure_directory(null_mut(), &target[..i]) };
            if status < 0 {
                return status;
            }
        }
        i += 1;
    }
    STATUS_SUCCESS
}

unsafe fn redirect_create(
    data: flt::PFLT_CALLBACK_DATA,
    path: &mut [u16],
) -> Option<flt::FLT_PREOP_CALLBACK_STATUS> {
    if path.is_empty()
        || path
            .len()
            .checked_mul(2)
            .map_or(true, |bytes| bytes > u16::MAX as usize)
    {
        return None;
    }
    let iopb = unsafe { (*data).Iopb };
    if iopb.is_null() {
        return None;
    }
    let file_object = unsafe { (*iopb).TargetFileObject };
    if file_object.is_null() {
        return None;
    }
    let status = unsafe {
        flt::IoReplaceFileObjectName(file_object, path.as_mut_ptr(), (path.len() * 2) as u16)
    };
    if status < 0 {
        return None;
    }
    unsafe {
        (*file_object).RelatedFileObject = null_mut();
        (*data).IoStatus.__bindgen_anon_1.Status = STATUS_REPARSE;
        (*data).IoStatus.Information = 0;
        flt::FltSetCallbackDataDirty(data);
    }
    Some(flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_COMPLETE)
}

unsafe fn build_virt_path(
    policy: &Policy,
    drive: u8,
    volume: &[u16],
    host_path: &[u16],
    tombstone: bool,
) -> Option<Vec<u16>> {
    let cap = policy
        .box_dir
        .len()
        .saturating_add(host_path.len())
        .saturating_add(32);
    let mut out = vec![0u16; cap];
    let len =
        virt::build_virtual_path_nt(&policy.box_dir, drive, volume, host_path, tombstone, &mut out)?;
    out.truncate(len);
    Some(out)
}

/// Convert a native path inside `<box_dir>\virtual` into its DOS storage path
/// (`<box_dir_dos>\virtual\...`) for audit redirect reporting.
fn virtual_storage_dos_path(policy: &Policy, virtual_nt: &[u16]) -> Option<Vec<u16>> {
    if virtual_nt.len() <= policy.virtual_root.len()
        || !precreate::path_within(&policy.virtual_root, virtual_nt)
    {
        return None;
    }
    let mut out = policy.box_dir_dos.clone();
    out.extend(b"\\virtual".iter().map(|&b| b as u16));
    out.extend_from_slice(&virtual_nt[policy.virtual_root.len()..]);
    Some(out)
}

fn tombstone_marker_path(path: &[u16]) -> Option<Vec<u16>> {
    if path.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(path.len() + DIR_TOMBSTONE_MARKER.len());
    out.extend_from_slice(path);
    for &b in DIR_TOMBSTONE_MARKER {
        out.push(b as u16);
    }
    Some(out)
}

unsafe fn tombstone_kind_at(
    instance: flt::PFLT_INSTANCE,
    path: &[u16],
) -> Result<Option<bool>, NTSTATUS> {
    match unsafe { probe_kind(instance, path) } {
        Ok(Some(false)) => Ok(Some(false)),
        Ok(Some(true)) => {
            let Some(marker) = tombstone_marker_path(path) else {
                return Ok(None);
            };
            match unsafe { probe_kind(instance, &marker) } {
                Ok(Some(false)) => Ok(Some(true)),
                Ok(_) => Ok(None),
                Err(status) => Err(status),
            }
        }
        Ok(None) => Ok(None),
        Err(status) => Err(status),
    }
}

unsafe fn create_tombstone(
    instance: flt::PFLT_INSTANCE,
    path: &[u16],
    is_dir: bool,
) -> NTSTATUS {
    if is_dir {
        let status = unsafe { ensure_directory(instance, path) };
        if status < 0 {
            return status;
        }
        let Some(marker) = tombstone_marker_path(path) else {
            return STATUS_INVALID_PARAMETER;
        };
        unsafe { ensure_file(instance, &marker) }
    } else {
        unsafe { ensure_file(instance, path) }
    }
}

unsafe fn remove_tombstone(instance: flt::PFLT_INSTANCE, path: &[u16], is_dir: bool) {
    if is_dir {
        if let Some(marker) = tombstone_marker_path(path) {
            let _ = unsafe { delete_path_if_exists(instance, &marker, false) };
        }
        let _ = unsafe { delete_path_if_exists(instance, path, true) };
    } else {
        let _ = unsafe { delete_path_if_exists(instance, path, false) };
    }
}

unsafe fn tombstone_blocks(
    policy: &Policy,
    volume: &VolumeMap,
    host_path: &[u16],
) -> Result<bool, NTSTATUS> {
    let mut end = host_path.len();
    while end > volume.nt_name.len() {
        if let Some(tpath) = unsafe {
            build_virt_path(policy, volume.drive, &volume.nt_name, &host_path[..end], true)
        } {
            match unsafe { tombstone_kind_at(null_mut(), &tpath) } {
                Ok(Some(_)) => return Ok(true),
                Ok(None) => {}
                Err(status) if is_missing_status(status) => {}
                Err(status) => return Err(status),
            }
        }
        let mut prev = end.saturating_sub(1);
        while prev > 0 && host_path[prev] != b'\\' as u16 {
            prev -= 1;
        }
        if prev == 0 {
            break;
        }
        end = prev;
    }
    Ok(false)
}

struct ResolvedHostPath<'a> {
    volume: &'a VolumeMap,
    nt_path: Vec<u16>,
    dos_path: Vec<u16>,
}

fn resolve_host_path<'a>(policy: &'a Policy, raw: &[u16]) -> Option<ResolvedHostPath<'a>> {
    for volume in &policy.volumes {
        if let Some(dos_path) = virt::nt_path_to_dos(raw, &volume.nt_name, volume.drive) {
            return Some(ResolvedHostPath {
                volume,
                nt_path: raw.to_vec(),
                dos_path,
            });
        }
    }
    let dos_raw = virt::opened_dos_path(raw)?;
    let drive = (dos_raw[0] as u8).to_ascii_uppercase();
    let volume = policy
        .volumes
        .iter()
        .find(|volume| volume.drive.to_ascii_uppercase() == drive)?;
    let nt_path = virt::dos_path_to_nt(dos_raw, &volume.nt_name)?;
    Some(ResolvedHostPath {
        volume,
        nt_path,
        dos_path: dos_raw.to_vec(),
    })
}

fn fold_unit(c: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&c) {
        c - (b'a' as u16) + (b'A' as u16)
    } else if c == b'/' as u16 {
        b'\\' as u16
    } else {
        c
    }
}

fn paths_eq_ci(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| fold_unit(x) == fold_unit(y))
}

unsafe fn delete_path_if_exists(
    instance: flt::PFLT_INSTANCE,
    path: &[u16],
    is_dir: bool,
) -> Result<(), NTSTATUS> {
    let options = (if is_dir {
        FILE_DIRECTORY_FILE
    } else {
        FILE_NON_DIRECTORY_FILE
    }) | FILE_SYNCHRONOUS_IO_NONALERT;
    let (handle, file_object) = match unsafe {
        flt_create_ex(
            instance,
            path,
            FILE_DELETE_ACCESS | SYNCHRONIZE,
            FILE_OPEN,
            options,
            0,
            true,
        )
    } {
        Ok(pair) => pair,
        Err(status) if is_missing_status(status) => return Ok(()),
        Err(status) => return Err(status),
    };
    let mut disposition = [1u8; 1];
    let status = unsafe {
        flt::FltSetInformationFile(
            instance,
            file_object,
            disposition.as_mut_ptr() as *mut c_void,
            disposition.len() as u32,
            FILE_DISPOSITION_INFORMATION_CLASS as flt::FILE_INFORMATION_CLASS,
        )
    };
    unsafe { close_dir_object(handle, file_object) };
    if status < 0 {
        Err(status)
    } else {
        Ok(())
    }
}

unsafe fn copy_host_security_descriptor(
    host_instance: flt::PFLT_INSTANCE,
    host_object: flt::PFILE_OBJECT,
    virtual_instance: flt::PFLT_INSTANCE,
    virt_object: flt::PFILE_OBJECT,
    policy: &Policy,
) -> Result<(), NTSTATUS> {
    if policy.sid_size == 0 || policy.sid_size > policy.sid.len() {
        return Ok(());
    }
    let query_info = 0x1u32 | 0x2 | 0x4; // OWNER | GROUP | DACL
    let mut cap = 0x1000usize;
    let mut buffer;
    let mut needed = 0u32;
    loop {
        buffer = vec![0u8; cap];
        let status = unsafe {
            flt::FltQuerySecurityObject(
                host_instance,
                host_object,
                query_info,
                buffer.as_mut_ptr() as *mut c_void,
                cap as u32,
                &mut needed,
            )
        };
        if status >= 0 {
            break;
        }
        if status == wdk_sys::STATUS_BUFFER_TOO_SMALL || needed as usize > cap {
            let next = (needed as usize).max(cap.saturating_mul(2));
            if next > 0x10000 {
                return Ok(());
            }
            cap = next;
            continue;
        }
        return Ok(());
    }
    let len = if needed > 0 && (needed as usize) <= buffer.len() {
        needed as usize
    } else {
        buffer.len()
    };
    let bytes = &buffer[..len];
    if bytes.len() < 20 || bytes[0] != 1 {
        return Ok(());
    }
    let control = u16::from_le_bytes([bytes[2], bytes[3]]);
    if control & 0x8000 == 0 {
        return Ok(());
    }
    let owner_off = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let group_off = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let dacl_off = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    if dacl_off == 0 || dacl_off + 8 > bytes.len() {
        return Ok(());
    }
    let dacl_bytes = &bytes[dacl_off..];
    let acl_size = u16::from_le_bytes([dacl_bytes[2], dacl_bytes[3]]) as usize;
    if acl_size < 8 || acl_size > dacl_bytes.len() {
        return Ok(());
    }
    let old_acl = &dacl_bytes[..acl_size];
    let old_ace_count = u16::from_le_bytes([old_acl[4], old_acl[5]]);
    let sid = &policy.sid[..policy.sid_size];
    let sid_padded = (sid.len() + 3) & !3;
    let ace_size = 8 + sid_padded;
    let new_acl_size = 8 + ace_size + (acl_size - 8);
    if new_acl_size > u16::MAX as usize {
        return Ok(());
    }
    let mut new_acl = vec![0u8; new_acl_size];
    new_acl[0] = 2; // ACL_REVISION
    new_acl[2..4].copy_from_slice(&(new_acl_size as u16).to_le_bytes());
    new_acl[4..6].copy_from_slice(&(old_ace_count.wrapping_add(1)).to_le_bytes());
    new_acl[8] = 0; // ACCESS_ALLOWED_ACE_TYPE
    new_acl[10..12].copy_from_slice(&(ace_size as u16).to_le_bytes());
    new_acl[12..16].copy_from_slice(&0x001F_01FFu32.to_le_bytes());
    new_acl[16..16 + sid.len()].copy_from_slice(sid);
    new_acl[8 + ace_size..].copy_from_slice(&old_acl[8..]);

    let mut out = vec![0u8; 20];
    out[0] = 1;
    let new_control = 0x8000u16 | 0x0004u16 | 0x1000u16;
    let mut sec_info = 0x4u32 | 0x8000_0000;
    if owner_off != 0 && owner_off + 8 <= bytes.len() {
        let count = bytes[owner_off + 1] as usize;
        let sid_len = 8 + 4 * count;
        if owner_off + sid_len <= bytes.len() {
            let new_off = out.len() as u32;
            out.extend_from_slice(&bytes[owner_off..owner_off + sid_len]);
            out[4..8].copy_from_slice(&new_off.to_le_bytes());
            sec_info |= 0x1;
        }
    }
    if group_off != 0 && group_off + 8 <= bytes.len() {
        let count = bytes[group_off + 1] as usize;
        let sid_len = 8 + 4 * count;
        if group_off + sid_len <= bytes.len() {
            let new_off = out.len() as u32;
            out.extend_from_slice(&bytes[group_off..group_off + sid_len]);
            out[8..12].copy_from_slice(&new_off.to_le_bytes());
            sec_info |= 0x2;
        }
    }
    let dacl_new_off = out.len() as u32;
    out.extend_from_slice(&new_acl);
    out[16..20].copy_from_slice(&dacl_new_off.to_le_bytes());
    out[2..4].copy_from_slice(&new_control.to_le_bytes());
    let status = unsafe {
        flt::FltSetSecurityObject(
            virtual_instance,
            virt_object,
            sec_info,
            out.as_mut_ptr() as *mut c_void,
        )
    };
    if status >= 0 {
        return Ok(());
    }
    let dacl_only = sec_info & (0x4 | 0x8000_0000 | 0x2000_0000);
    let status = unsafe {
        flt::FltSetSecurityObject(
            virtual_instance,
            virt_object,
            dacl_only,
            out.as_mut_ptr() as *mut c_void,
        )
    };
    if status < 0 {
        return Err(status);
    }
    Ok(())
}

unsafe fn copy_file_contents(
    policy: &Policy,
    host_instance: flt::PFLT_INSTANCE,
    host_path: &[u16],
    virtual_instance: flt::PFLT_INSTANCE,
    virtual_path: &[u16],
) -> Result<(), NTSTATUS> {
    let (host_handle, host_object) = unsafe {
        flt_create_ex(
            host_instance,
            host_path,
            FILE_READ_DATA | 0x0080 | 0x0002_0000 | SYNCHRONIZE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            0,
            true,
        )
    }?;
    let (virt_handle, virt_object) = match unsafe {
        flt_create_ex(
            virtual_instance,
            virtual_path,
            FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | 0x0100 | 0x0004_0000 | SYNCHRONIZE,
            5, // FILE_OVERWRITE_IF
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            FILE_ATTRIBUTE_NORMAL,
            true,
        )
    } {
        Ok(pair) => pair,
        Err(status) => {
            unsafe { close_dir_object(host_handle, host_object) };
            return Err(status);
        }
    };
    let mut basic = [0u8; 40];
    let mut returned = 0u32;
    let basic_ok = unsafe {
        flt::FltQueryInformationFile(
            host_instance,
            host_object,
            basic.as_mut_ptr() as *mut c_void,
            basic.len() as u32,
            4, // FileBasicInformation
            &mut returned,
        )
    } >= 0;
    let host_attrs = if basic_ok {
        u32::from_le_bytes([basic[32], basic[33], basic[34], basic[35]])
    } else {
        0
    };
    let host_sparse = host_attrs & 0x200 != 0;
    let mut standard = [0u8; 24];
    let mut host_eof = 0i64;
    if unsafe {
        flt::FltQueryInformationFile(
            host_instance,
            host_object,
            standard.as_mut_ptr() as *mut c_void,
            standard.len() as u32,
            5, // FileStandardInformation
            &mut returned,
        )
    } >= 0
    {
        host_eof = i64::from_le_bytes([
            standard[8], standard[9], standard[10], standard[11], standard[12], standard[13],
            standard[14], standard[15],
        ]);
    }
    let mut result = Ok(());
    if host_sparse {
        let set = 1u8;
        let mut length_returned = 0u32;
        let status = unsafe {
            flt::FltFsControlFile(
                virtual_instance,
                virt_object,
                0x0009_00C4, // FSCTL_SET_SPARSE
                &set as *const u8 as *mut c_void,
                1,
                null_mut(),
                0,
                &mut length_returned,
            )
        };
        if status < 0 {
            result = Err(status);
        }
    }
    let mut buffer = vec![0u8; 0x10000];
    let mut chunk_offset = 0u64;
    while result.is_ok() {
        let mut read = 0u32;
        let status = unsafe {
            flt::FltReadFile(
                host_instance,
                host_object,
                null_mut(),
                buffer.len() as u32,
                buffer.as_mut_ptr() as *mut c_void,
                0,
                &mut read,
                None,
                null_mut(),
            )
        };
        if status == STATUS_END_OF_FILE {
            break;
        }
        if status < 0 {
            result = Err(status);
            break;
        }
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read as usize];
        let skip_zero = host_sparse && chunk.iter().all(|&byte| byte == 0);
        if !skip_zero {
            let mut offset = 0usize;
            while offset < read as usize {
                let mut written = 0u32;
                let mut byte_offset = flt::LARGE_INTEGER {
                    QuadPart: (chunk_offset + offset as u64) as i64,
                };
                let status = unsafe {
                    flt::FltWriteFile(
                        virtual_instance,
                        virt_object,
                        &mut byte_offset,
                        (read as usize - offset) as u32,
                        buffer[offset..].as_ptr() as *mut c_void,
                        0,
                        &mut written,
                        None,
                        null_mut(),
                    )
                };
                if status < 0 {
                    result = Err(status);
                    break;
                }
                if written == 0 {
                    result = Err(STATUS_UNSUCCESSFUL);
                    break;
                }
                offset += written as usize;
            }
        }
        chunk_offset = chunk_offset.saturating_add(read as u64);
    }
    if result.is_ok() && host_sparse && host_eof > 0 {
        let mut eof = flt::LARGE_INTEGER { QuadPart: host_eof };
        let status = unsafe {
            flt::FltSetInformationFile(
                virtual_instance,
                virt_object,
                &mut eof as *mut flt::LARGE_INTEGER as *mut c_void,
                size_of::<flt::LARGE_INTEGER>() as u32,
                20, // FileEndOfFileInformation
            )
        };
        if status < 0 {
            result = Err(status);
        }
    }
    if result.is_ok() && basic_ok {
        let _ = unsafe {
            flt::FltSetInformationFile(
                virtual_instance,
                virt_object,
                basic.as_mut_ptr() as *mut c_void,
                basic.len() as u32,
                4, // FileBasicInformation
            )
        };
        if host_sparse {
            let set = 1u8;
            let mut length_returned = 0u32;
            let status = unsafe {
                flt::FltFsControlFile(
                    virtual_instance,
                    virt_object,
                    0x0009_00C4, // FSCTL_SET_SPARSE
                    &set as *const u8 as *mut c_void,
                    1,
                    null_mut(),
                    0,
                    &mut length_returned,
                )
            };
            if status < 0 {
                result = Err(status);
            }
        }
    }
    if result.is_ok() {
        if let Err(status) = unsafe {
            copy_host_security_descriptor(
                host_instance,
                host_object,
                virtual_instance,
                virt_object,
                policy,
            )
        } {
            result = Err(status);
        }
    }
    unsafe {
        close_dir_object(host_handle, host_object);
        close_dir_object(virt_handle, virt_object);
    }
    result
}

fn ads_base_path(path: &[u16]) -> Option<&[u16]> {
    let mut last_sep = None;
    for (index, &unit) in path.iter().enumerate() {
        if unit == b'\\' as u16 {
            last_sep = Some(index);
        }
    }
    let start = last_sep.map(|index| index + 1).unwrap_or(0);
    let colon = path
        .iter()
        .enumerate()
        .skip(start)
        .find_map(|(index, &unit)| (unit == b':' as u16).then_some(index))?;
    if colon == 0 {
        return None;
    }
    Some(&path[..colon])
}

unsafe fn copy_up_host_file_if_missing(
    policy: &Policy,
    host_instance: flt::PFLT_INSTANCE,
    volume: &VolumeMap,
    host_path: &[u16],
    virtual_path: &[u16],
    overwrite_empty_placeholder: bool,
) -> Result<(), NTSTATUS> {
    if host_instance.is_null() {
        return Ok(());
    }
    let virtual_kind = unsafe { probe_kind(null_mut(), virtual_path) }?;
    match virtual_kind {
        None => {}
        Some(false) if overwrite_empty_placeholder => {}
        Some(_) => return Ok(()),
    }
    let host_kind = unsafe { probe_kind(host_instance, host_path) }?;
    if host_kind != Some(false) {
        return Ok(());
    }
    if !overwrite_empty_placeholder && unsafe { tombstone_blocks(policy, volume, host_path) }? {
        return Ok(());
    }
    let Some(box_instance) = (unsafe { instance_for_policy_box(policy) }) else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    if overwrite_empty_placeholder
        && !unsafe { virtual_file_is_empty(box_instance, virtual_path) }
    {
        unsafe { flt::FltObjectDereference(box_instance as *mut c_void) };
        return Ok(());
    }
    let copied = unsafe { copy_file_contents(policy, host_instance, host_path, box_instance, virtual_path) };
    unsafe { flt::FltObjectDereference(box_instance as *mut c_void) };
    copied
}

const MAX_COPY_DIR_DEPTH: u32 = 32;

unsafe fn copy_dir_contents(
    policy: &Policy,
    host_instance: flt::PFLT_INSTANCE,
    host_path: &[u16],
    virtual_instance: flt::PFLT_INSTANCE,
    virtual_path: &[u16],
    tombstone_path: &[u16],
) -> Result<(), NTSTATUS> {
    unsafe {
        copy_dir_contents_at(
            policy,
            host_instance,
            host_path,
            virtual_instance,
            virtual_path,
            tombstone_path,
            0,
        )
    }
}

unsafe fn copy_dir_contents_at(
    policy: &Policy,
    host_instance: flt::PFLT_INSTANCE,
    host_path: &[u16],
    virtual_instance: flt::PFLT_INSTANCE,
    virtual_path: &[u16],
    tombstone_path: &[u16],
    depth: u32,
) -> Result<(), NTSTATUS> {
    if depth >= MAX_COPY_DIR_DEPTH {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (host_handle, host_object) = unsafe {
        flt_create_ex(
            host_instance,
            host_path,
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            0,
            true,
        )
    }?;
    let entries = unsafe {
        query_dir_entries(
            host_instance,
            host_object,
            FILE_NAMES_INFORMATION_CLASS,
            null_mut(),
        )
    };
    unsafe { close_dir_object(host_handle, host_object) };
    for entry in entries? {
        let Some(name) = dir_enum::entry_name(&entry, FILE_NAMES_INFORMATION_CLASS) else {
            continue;
        };
        if name == [b'.' as u16] || name == [b'.' as u16, b'.' as u16] {
            continue;
        }
        let Some(host_child) = host_child_path(host_path, &name) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let Some(virtual_child) = host_child_path(virtual_path, &name) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let Some(tombstone_child) = host_child_path(tombstone_path, &name) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        match unsafe { tombstone_kind_at(virtual_instance, &tombstone_child) } {
            Ok(Some(_)) => continue,
            Ok(None) => {}
            Err(status) => return Err(status),
        }
        let virtual_kind = match unsafe { probe_kind(virtual_instance, &virtual_child) } {
            Ok(kind) => kind,
            Err(status) => return Err(status),
        };
        let is_dir = match unsafe { probe_kind(host_instance, &host_child) } {
            Ok(Some(kind)) => kind,
            Ok(None) => continue,
            Err(status) => return Err(status),
        };
        if is_dir {
            match virtual_kind {
                Some(false) => continue,
                Some(true) => {}
                None => {
                    let status = unsafe { ensure_directory(virtual_instance, &virtual_child) };
                    if status < 0 {
                        return Err(status);
                    }
                }
            }
            unsafe {
                copy_dir_contents_at(
                    policy,
                    host_instance,
                    &host_child,
                    virtual_instance,
                    &virtual_child,
                    &tombstone_child,
                    depth + 1,
                )?
            };
        } else {
            if virtual_kind.is_some() {
                continue;
            }
            unsafe {
                copy_file_contents(
                    policy,
                    host_instance,
                    &host_child,
                    virtual_instance,
                    &virtual_child,
                )?
            };
        }
    }
    Ok(())
}

unsafe fn parse_rename_info<'a>(
    info: *const c_void,
    length: u32,
    class: u32,
) -> Option<(bool, flt::HANDLE, &'a [u16])> {
    if info.is_null() || length < 20 {
        return None;
    }
    let bytes = unsafe { core::slice::from_raw_parts(info as *const u8, length as usize) };
    let root = unsafe { core::ptr::read_unaligned(bytes.as_ptr().add(8) as *const flt::HANDLE) };
    let name_len = u32::from_le_bytes(bytes[16..20].try_into().ok()?) as usize;
    if name_len == 0 || name_len % 2 != 0 || 20usize.checked_add(name_len)? > bytes.len() {
        return None;
    }
    let replace = if class == FILE_RENAME_INFORMATION_CLASS {
        bytes[0] != 0
    } else {
        let flags = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
        (flags & 1) != 0
    };
    let units =
        unsafe { core::slice::from_raw_parts(bytes.as_ptr().add(20) as *const u16, name_len / 2) };
    Some((replace, root, units))
}

unsafe fn file_object_direct_name(file_object: flt::PFILE_OBJECT) -> Option<Vec<u16>> {
    if file_object.is_null() {
        return None;
    }
    let name = unsafe { &(*file_object).FileName };
    if name.Buffer.is_null() || name.Length == 0 || name.Length % 2 != 0 {
        return None;
    }
    let raw = unsafe {
        core::slice::from_raw_parts(name.Buffer as *const u16, name.Length as usize / 2)
    };
    Some(raw.to_vec())
}

fn path_starts_with_ci(path: &[u16], prefix: &[u16]) -> bool {
    path.len() >= prefix.len()
        && path
            .iter()
            .zip(prefix)
            .all(|(&a, &b)| fold_unit(a) == fold_unit(b))
}

unsafe fn normalized_file_object_name(
    file_object: flt::PFILE_OBJECT,
    raw: &[u16],
) -> Option<Vec<u16>> {
    let filter = FILTER.load(Ordering::Acquire);
    let mut volume_name = None;
    if !filter.is_null() && !file_object.is_null() {
        let mut volume: flt::PFLT_VOLUME = null_mut();
        let status =
            unsafe { flt::FltGetVolumeFromFileObject(filter, file_object, &mut volume) };
        if status >= 0 && !volume.is_null() {
            if let Ok(name) = unsafe { query_volume_name(volume) } {
                volume_name = Some(name);
            }
            unsafe { flt::FltObjectDereference(volume as *mut c_void) };
        }
    }
    if let Some(ref volume) = volume_name {
        if path_starts_with_ci(raw, volume) {
            return Some(raw.to_vec());
        }
    }
    let mut rest = raw;
    if rest.len() >= 7
        && rest[0] == b'\\' as u16
        && rest[1] == b'?' as u16
        && rest[2] == b'?' as u16
        && rest[3] == b'\\' as u16
    {
        rest = &rest[4..];
    }
    if rest.len() >= 3
        && (b'A' as u16..=b'Z' as u16).contains(&fold_unit(rest[0]))
        && rest[1] == b':' as u16
        && rest[2] == b'\\' as u16
    {
        rest = &rest[2..];
    }
    if rest.first() == Some(&(b'\\' as u16)) {
        if let Some(mut volume) = volume_name {
            volume.extend_from_slice(rest);
            return Some(volume);
        }
    }
    Some(raw.to_vec())
}

unsafe extern "C" fn isobox_generate_file_name(
    _instance: flt::PFLT_INSTANCE,
    file_object: flt::PFILE_OBJECT,
    _callback_data: flt::PFLT_CALLBACK_DATA,
    _name_options: flt::FLT_FILE_NAME_OPTIONS,
    cache_file_name_information: *mut flt::BOOLEAN,
    file_name: flt::PFLT_NAME_CONTROL,
) -> NTSTATUS {
    if cache_file_name_information.is_null() || file_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(raw) = (unsafe { file_object_direct_name(file_object) }) else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(name) = (unsafe { normalized_file_object_name(file_object, &raw) }) else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(bytes) = name.len().checked_mul(2) else {
        return STATUS_NAME_TOO_LONG;
    };
    if bytes > (u16::MAX as usize - 2) {
        return STATUS_NAME_TOO_LONG;
    }
    let status =
        unsafe { flt::FltCheckAndGrowNameControl(file_name, (bytes + 2) as u16) };
    if status < 0 {
        return status;
    }
    let ctrl = unsafe { &mut *file_name };
    if ctrl.Name.Buffer.is_null() || (ctrl.Name.MaximumLength as usize) < bytes {
        return STATUS_BUFFER_OVERFLOW;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(name.as_ptr(), ctrl.Name.Buffer, name.len());
        ctrl.Name.Length = bytes as u16;
        if (ctrl.Name.MaximumLength as usize) >= bytes + 2 {
            *ctrl.Name.Buffer.add(name.len()) = 0;
        }
        *cache_file_name_information = 1;
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn isobox_normalize_name_component(
    _instance: flt::PFLT_INSTANCE,
    _parent_directory: flt::PCUNICODE_STRING,
    _volume_name_length: u16,
    component: flt::PCUNICODE_STRING,
    expand_component_name: flt::PFILE_NAMES_INFORMATION,
    expand_component_name_length: u32,
    _flags: flt::FLT_NORMALIZE_NAME_FLAGS,
    _normalization_context: *mut PVOID,
) -> NTSTATUS {
    if component.is_null() || expand_component_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let comp = unsafe { &*component };
    if comp.Buffer.is_null() || comp.Length % 2 != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let needed = 12usize.saturating_add(comp.Length as usize);
    if (expand_component_name_length as usize) < needed {
        return STATUS_BUFFER_OVERFLOW;
    }
    unsafe {
        (*expand_component_name).NextEntryOffset = 0;
        (*expand_component_name).FileIndex = 0;
        (*expand_component_name).FileNameLength = comp.Length as u32;
        core::ptr::copy_nonoverlapping(
            comp.Buffer,
            (*expand_component_name).FileName.as_mut_ptr(),
            comp.Length as usize / 2,
        );
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn isobox_normalize_context_cleanup(_normalization_context: *mut PVOID) {}

unsafe fn resolve_direct_file_name<'a>(
    policy: &'a Policy,
    file_object: flt::PFILE_OBJECT,
) -> Option<ResolvedHostPath<'a>> {
    let raw = unsafe { file_object_direct_name(file_object) }?;
    if let Some(resolved) = resolve_host_path(policy, &raw) {
        return Some(resolved);
    }
    if raw.first() == Some(&(b'\\' as u16)) {
        for volume in &policy.volumes {
            let mut full = Vec::with_capacity(volume.nt_name.len() + raw.len());
            full.extend_from_slice(&volume.nt_name);
            full.extend_from_slice(&raw);
            if let Some(resolved) = resolve_host_path(policy, &full) {
                return Some(resolved);
            }
        }
    }
    None
}

unsafe fn resolve_file_object_path<'a>(
    policy: &'a Policy,
    instance: flt::PFLT_INSTANCE,
    file_object: flt::PFILE_OBJECT,
) -> Option<ResolvedHostPath<'a>> {
    if let Some(resolved) = unsafe { resolve_direct_file_name(policy, file_object) } {
        return Some(resolved);
    }
    let info = unsafe { query_name_info_unsafe(file_object, instance) }?;
    let resolved = {
        let name = unsafe { &(*info).Name };
        if name.Buffer.is_null() {
            None
        } else {
            let raw = unsafe {
                core::slice::from_raw_parts(name.Buffer as *const u16, name.Length as usize / 2)
            };
            resolve_host_path(policy, raw)
        }
    };
    unsafe { flt::FltReleaseFileNameInformation(info) };
    resolved
}

unsafe fn resolve_root_handle_path<'a>(
    policy: &'a Policy,
    root: flt::HANDLE,
) -> Option<ResolvedHostPath<'a>> {
    let mut object: *mut c_void = null_mut();
    let status = unsafe {
        flt::ObReferenceObjectByHandle(
            root,
            0,
            *flt::IoFileObjectType,
            1,
            &mut object,
            null_mut(),
        )
    };
    if status < 0 || object.is_null() {
        return None;
    }
    let resolved =
        unsafe { resolve_direct_file_name(policy, object as flt::PFILE_OBJECT) };
    unsafe { flt::ObfDereferenceObject(object) };
    resolved
}

unsafe fn virtual_file_is_empty(instance: flt::PFLT_INSTANCE, path: &[u16]) -> bool {
    let Ok((handle, file_object)) = (unsafe {
        flt_create_ex(
            instance,
            path,
            FILE_READ_DATA | SYNCHRONIZE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            0,
            true,
        )
    }) else {
        return false;
    };
    let mut byte = 0u8;
    let mut read = 0u32;
    let status = unsafe {
        flt::FltReadFile(
            instance,
            file_object,
            null_mut(),
            1,
            &mut byte as *mut u8 as *mut c_void,
            0,
            &mut read,
            None,
            null_mut(),
        )
    };
    unsafe { close_dir_object(handle, file_object) };
    status == STATUS_END_OF_FILE || (status >= 0 && read == 0)
}

unsafe fn virtual_dir_is_empty(instance: flt::PFLT_INSTANCE, path: &[u16]) -> bool {
    let Ok((handle, file_object)) = (unsafe { open_dir_object(instance, path) }) else {
        return false;
    };
    let entries = unsafe {
        query_dir_entries(
            instance,
            file_object,
            FILE_NAMES_INFORMATION_CLASS,
            null_mut(),
        )
    };
    unsafe { close_dir_object(handle, file_object) };
    let Ok(entries) = entries else {
        return false;
    };
    for entry in entries {
        if let Some(name) = dir_enum::entry_name(&entry, FILE_NAMES_INFORMATION_CLASS) {
            if name != [b'.' as u16] && name != [b'.' as u16, b'.' as u16] {
                return false;
            }
        }
    }
    true
}

unsafe fn restore_source_after_failed_rename(
    box_instance: flt::PFLT_INSTANCE,
    src_virtual_nt: &[u16],
    src_tombstone_nt: &[u16],
    pending: Option<DeleteOpenState>,
) {
    let Some(pending) = pending else {
        return;
    };
    if pending.created_virtual {
        let empty = if pending.virtual_is_dir {
            unsafe { virtual_dir_is_empty(box_instance, src_virtual_nt) }
        } else {
            unsafe { virtual_file_is_empty(box_instance, src_virtual_nt) }
        };
        if empty {
            let _ = unsafe {
                delete_path_if_exists(box_instance, src_virtual_nt, pending.virtual_is_dir)
            };
        }
    }
    if pending.created_tombstone {
        unsafe { remove_tombstone(box_instance, src_tombstone_nt, pending.tombstone_is_dir) };
    }
}

unsafe fn restore_pending_delete_source(
    policy: &Policy,
    source_resolved: &ResolvedHostPath<'_>,
    pending: Option<DeleteOpenState>,
) {
    let Some(pending) = pending else {
        return;
    };
    let Some(source_dos) =
        virt::virtual_path_to_dos(&policy.virtual_root, &source_resolved.nt_path)
    else {
        return;
    };
    let source_drive = source_dos
        .first()
        .copied()
        .map(|c| (c as u8).to_ascii_uppercase())
        .unwrap_or(0);
    let Some(volume) = policy
        .volumes
        .iter()
        .find(|volume| volume.drive.to_ascii_uppercase() == source_drive)
    else {
        return;
    };
    let Some(source_host_nt) = virt::dos_path_to_nt(&source_dos, &volume.nt_name) else {
        return;
    };
    let Some(source_tombstone_nt) = build_virt_path(
        policy,
        volume.drive,
        &volume.nt_name,
        &source_host_nt,
        true,
    ) else {
        return;
    };
    let Some(box_instance) = (unsafe { instance_for_policy_box(policy) }) else {
        return;
    };
    unsafe {
        restore_source_after_failed_rename(
            box_instance,
            &source_resolved.nt_path,
            &source_tombstone_nt,
            Some(pending),
        );
        flt::FltObjectDereference(box_instance as *mut c_void);
    }
}

unsafe fn handle_virtual_rename(
    policy: &Policy,
    box_instance: flt::PFLT_INSTANCE,
    host_instance: flt::PFLT_INSTANCE,
    target_host_instance: flt::PFLT_INSTANCE,
    src_virtual_nt: &[u16],
    src_host_nt: &[u16],
    src_tombstone_nt: &[u16],
    target_host_nt: &[u16],
    target_virtual_nt: &[u16],
    replace: bool,
    target_host_hidden: bool,
    pending: Option<DeleteOpenState>,
) -> NTSTATUS {
    let src_is_dir = match unsafe { probe_kind(box_instance, src_virtual_nt) } {
        Ok(Some(kind)) => kind,
        Ok(None) => {
            unsafe {
                restore_source_after_failed_rename(
                    box_instance,
                    src_virtual_nt,
                    src_tombstone_nt,
                    pending,
                )
            };
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        Err(status) => {
            unsafe {
                restore_source_after_failed_rename(
                    box_instance,
                    src_virtual_nt,
                    src_tombstone_nt,
                    pending,
                )
            };
            return status;
        }
    };
    let host_kind = match unsafe { probe_kind(host_instance, src_host_nt) } {
        Ok(kind) => kind,
        Err(status) => {
            unsafe {
                restore_source_after_failed_rename(
                    box_instance,
                    src_virtual_nt,
                    src_tombstone_nt,
                    pending,
                )
            };
            return status;
        }
    };
    let tombstone_kind = match unsafe { tombstone_kind_at(box_instance, src_tombstone_nt) } {
        Ok(kind) => kind,
        Err(status) => {
            unsafe {
                restore_source_after_failed_rename(
                    box_instance,
                    src_virtual_nt,
                    src_tombstone_nt,
                    pending,
                )
            };
            return status;
        }
    };
    let target_virtual_kind = match unsafe { probe_kind(box_instance, target_virtual_nt) } {
        Ok(kind) => kind,
        Err(status) => {
            unsafe {
                restore_source_after_failed_rename(
                    box_instance,
                    src_virtual_nt,
                    src_tombstone_nt,
                    pending,
                )
            };
            return status;
        }
    };
    let target_host_kind = match unsafe { probe_kind(target_host_instance, target_host_nt) } {
        Ok(kind) => kind,
        Err(status) => {
            unsafe {
                restore_source_after_failed_rename(
                    box_instance,
                    src_virtual_nt,
                    src_tombstone_nt,
                    pending,
                )
            };
            return status;
        }
    };
    let target_host_visible = target_host_kind.is_some() && !target_host_hidden;
    if target_virtual_kind.is_some() || target_host_visible {
        if !replace {
            unsafe {
                restore_source_after_failed_rename(
                    box_instance,
                    src_virtual_nt,
                    src_tombstone_nt,
                    pending,
                )
            };
            return STATUS_OBJECT_NAME_COLLISION;
        }
        let target_is_dir = match target_virtual_kind {
            Some(kind) => kind,
            None => target_host_visible && target_host_kind == Some(true),
        };
        if target_is_dir {
            unsafe {
                restore_source_after_failed_rename(
                    box_instance,
                    src_virtual_nt,
                    src_tombstone_nt,
                    pending,
                )
            };
            return STATUS_ACCESS_DENIED;
        }
    }
    if let Some(host_is_dir) = host_kind {
        if host_is_dir != src_is_dir {
            unsafe {
                restore_source_after_failed_rename(
                    box_instance,
                    src_virtual_nt,
                    src_tombstone_nt,
                    pending,
                )
            };
            return STATUS_ACCESS_DENIED;
        }
        if tombstone_kind.is_some() {
            let copied = if src_is_dir {
                unsafe {
                    copy_dir_contents(
                        policy,
                        host_instance,
                        src_host_nt,
                        box_instance,
                        src_virtual_nt,
                        src_tombstone_nt,
                    )
                }
            } else if pending.is_some_and(|state| state.created_virtual)
                && unsafe { virtual_file_is_empty(box_instance, src_virtual_nt) }
            {
                unsafe {
                    copy_file_contents(
                        policy,
                        host_instance,
                        src_host_nt,
                        box_instance,
                        src_virtual_nt,
                    )
                }
            } else {
                Ok(())
            };
            if let Err(status) = copied {
                return status;
            }
        }
    }
    if unsafe { ensure_parent_dirs(&policy.box_dir, target_virtual_nt) } < 0 {
        unsafe {
            restore_source_after_failed_rename(
                box_instance,
                src_virtual_nt,
                src_tombstone_nt,
                pending,
            )
        };
        return STATUS_UNSUCCESSFUL;
    }
    let mut created_tombstone = false;
    if host_kind.is_some() && tombstone_kind.is_none() {
        let status = unsafe { create_tombstone(box_instance, src_tombstone_nt, src_is_dir) };
        if status < 0 {
            unsafe {
                restore_source_after_failed_rename(
                    box_instance,
                    src_virtual_nt,
                    src_tombstone_nt,
                    pending,
                )
            };
            return status;
        }
        created_tombstone = true;
    }
    let options = (if src_is_dir {
        FILE_DIRECTORY_FILE
    } else {
        FILE_NON_DIRECTORY_FILE
    }) | FILE_SYNCHRONOUS_IO_NONALERT;
    let (handle, file_object) = match unsafe {
        flt_create_ex(
            box_instance,
            src_virtual_nt,
            FILE_DELETE_ACCESS | SYNCHRONIZE,
            FILE_OPEN,
            options,
            0,
            true,
        )
    } {
        Ok(pair) => pair,
        Err(status) => {
            if created_tombstone {
                unsafe {
                    remove_tombstone(box_instance, src_tombstone_nt, src_is_dir);
                }
            }
            unsafe {
                restore_source_after_failed_rename(
                    box_instance,
                    src_virtual_nt,
                    src_tombstone_nt,
                    pending,
                )
            };
            return status;
        }
    };
    let name_len = target_virtual_nt.len() * 2;
    let mut info = vec![0u8; 20 + name_len];
    info[0] = u8::from(replace);
    info[16..20].copy_from_slice(&(name_len as u32).to_le_bytes());
    for (index, unit) in target_virtual_nt.iter().enumerate() {
        let off = 20 + index * 2;
        info[off..off + 2].copy_from_slice(&unit.to_le_bytes());
    }
    let status = unsafe {
        flt::FltSetInformationFile(
            box_instance,
            file_object,
            info.as_mut_ptr() as *mut c_void,
            info.len() as u32,
            FILE_RENAME_INFORMATION_CLASS as flt::FILE_INFORMATION_CLASS,
        )
    };
    unsafe { close_dir_object(handle, file_object) };
    if status < 0 {
        if created_tombstone {
            unsafe { remove_tombstone(box_instance, src_tombstone_nt, src_is_dir) };
        }
        unsafe {
            restore_source_after_failed_rename(
                box_instance,
                src_virtual_nt,
                src_tombstone_nt,
                pending,
            )
        };
    }
    status
}

unsafe fn handle_virtual_rename_request(
    data: flt::PFLT_CALLBACK_DATA,
    policy: &Policy,
    file_object: flt::PFILE_OBJECT,
    instance: flt::PFLT_INSTANCE,
    replace: bool,
    root: flt::HANDLE,
    target_raw: &[u16],
) -> flt::FLT_PREOP_CALLBACK_STATUS {
    let Some(source_resolved) =
        (unsafe { resolve_file_object_path(policy, instance, file_object) })
    else {
        return unsafe { complete_status(data, STATUS_OBJECT_NAME_NOT_FOUND) };
    };
    let pending = DELETE_OPENS
        .take(&delete_open_key(&source_resolved.nt_path))
        .map(|(_, state)| state);
    let resolved_target = if root.is_null() {
        resolve_host_path(policy, target_raw)
    } else {
        match unsafe { resolve_root_handle_path(policy, root) } {
            Some(root_resolved) => {
                let mut joined = root_resolved.nt_path.clone();
                while joined.len() > 1 && joined.last() == Some(&(b'\\' as u16)) {
                    joined.pop();
                }
                joined.push(b'\\' as u16);
                joined.extend_from_slice(target_raw);
                resolve_host_path(policy, &joined)
            }
            None => None,
        }
    };
    let Some(target_resolved) = resolved_target else {
        unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
        return unsafe { complete_status(data, STATUS_OBJECT_PATH_NOT_FOUND) };
    };
    let mapping_views: Vec<virt::VirtMapping> = policy
        .mappings
        .iter()
        .map(|mapping| virt::VirtMapping {
            path: &mapping.dos_path,
            access: mapping.access,
        })
        .collect();
    let system_drive: &[u16] = policy.box_dir_dos.get(..2).unwrap_or(&[]);
    let cfg = virt::VirtConfig {
        box_dir: &policy.box_dir_dos,
        profile_dir: &policy.profile_dir_dos,
        system_drive,
        mappings: &mapping_views,
        files_enabled: true,
        deny_writes: false,
    };
    let source_virtual =
        precreate::path_within(&policy.virtual_root, &source_resolved.nt_path);
    let source_route = virt::route_path(&cfg, &source_resolved.dos_path, virt::Access::Write);
    let target_in_virtual =
        precreate::path_within(&policy.virtual_root, &target_resolved.nt_path);
    let target_dos: Vec<u16>;
    let target_host_nt: Vec<u16>;
    let target_virtual_nt: Vec<u16>;
    let target_volume: &VolumeMap;
    if target_in_virtual {
        let Some(dos) =
            virt::virtual_path_to_dos(&policy.virtual_root, &target_resolved.nt_path)
        else {
            unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
            return unsafe { complete_status(data, STATUS_ACCESS_DENIED) };
        };
        let drive = dos
            .first()
            .copied()
            .map(|c| (c as u8).to_ascii_uppercase())
            .unwrap_or(0);
        let Some(volume) = policy
            .volumes
            .iter()
            .find(|volume| volume.drive.to_ascii_uppercase() == drive)
        else {
            unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
            return unsafe { complete_status(data, STATUS_OBJECT_PATH_NOT_FOUND) };
        };
        let Some(host_nt) = virt::dos_path_to_nt(&dos, &volume.nt_name) else {
            unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
            return unsafe { complete_status(data, STATUS_INVALID_PARAMETER) };
        };
        target_dos = dos;
        target_host_nt = host_nt;
        target_virtual_nt = target_resolved.nt_path.clone();
        target_volume = volume;
    } else {
        let Some(virt_nt) = build_virt_path(
            policy,
            target_resolved.volume.drive,
            &target_resolved.volume.nt_name,
            &target_resolved.nt_path,
            false,
        ) else {
            unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
            return unsafe { complete_status(data, STATUS_INVALID_PARAMETER) };
        };
        target_dos = target_resolved.dos_path.clone();
        target_host_nt = target_resolved.nt_path.clone();
        target_virtual_nt = virt_nt;
        target_volume = target_resolved.volume;
    }
    let mut target_route = virt::route_path(&cfg, &target_dos, virt::Access::Write);
    let target_protected = matches!(
        target_route,
        virt::Route::Invalid
            | virt::Route::Box
            | virt::Route::DenyBoxInternal
            | virt::Route::DenySystemCritical
    );
    let rule_set = RULES.lookup(&policy.box_id);
    let has_rules = rule_set.as_ref().is_some_and(|rules| !rules.is_empty());
    let audit_on = audit_configured(&policy.box_id);
    let access_mask = rules::RULE_ACCESS_WRITE;
    let process_name = if has_rules || audit_on {
        unsafe { current_process_image_name() }
    } else {
        Vec::new()
    };
    let pid = if has_rules || audit_on {
        unsafe { current_process_id() }
    } else {
        0
    };
    let redirect_dos: Vec<u16> = if audit_on {
        virtual_storage_dos_path(policy, &target_virtual_nt).unwrap_or_default()
    } else {
        Vec::new()
    };
    let outside = !precreate::path_within(&policy.box_dir, &target_host_nt)
        && !precreate::path_within(&policy.profile_dir, &target_host_nt);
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
                    &target_dos,
                    &process_name,
                    access_mask,
                ) {
                    continue;
                }
                match rule.action {
                    rules::RULE_ACTION_BLOCK => {
                        record_audit_detail(
                            &policy.box_id,
                            pid,
                            &process_name,
                            &target_dos,
                            &[],
                            audit::AUDIT_RESULT_BLOCKED,
                            access_mask,
                            rule.index,
                            rule.id,
                        );
                        unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
                        return unsafe { complete_status(data, STATUS_ACCESS_DENIED) };
                    }
                    rules::RULE_ACTION_ALLOW => {
                        if outside && !target_protected {
                            record_audit_detail(
                                &policy.box_id,
                                pid,
                                &process_name,
                                &target_dos,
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
                        if outside && !target_protected {
                            target_route = virt::Route::VirtualWrite;
                            record_audit_detail(
                                &policy.box_id,
                                pid,
                                &process_name,
                                &target_dos,
                                &redirect_dos,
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
        if let Some(result) = audit::file_route_audit_result(target_route) {
            let redirect: &[u16] = if result == audit::AUDIT_RESULT_ISOLATED {
                &redirect_dos
            } else {
                &[]
            };
            record_audit_detail(
                &policy.box_id,
                pid,
                &process_name,
                &target_dos,
                redirect,
                result,
                access_mask,
                u32::MAX,
                0,
            );
        }
    }
    if !source_virtual {
        if matches!(source_route, virt::Route::Host | virt::Route::Box)
            && matches!(target_route, virt::Route::Host | virt::Route::Box)
        {
            return flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
        return unsafe { complete_status(data, STATUS_ACCESS_DENIED) };
    }
    if !matches!(target_route, virt::Route::VirtualWrite) {
        unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
        return unsafe { complete_status(data, STATUS_NOT_SUPPORTED) };
    }
    let Some(source_dos) =
        virt::virtual_path_to_dos(&policy.virtual_root, &source_resolved.nt_path)
    else {
        unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
        return unsafe { complete_status(data, STATUS_ACCESS_DENIED) };
    };
    if paths_eq_ci(&source_dos, &target_dos) {
        unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
        return unsafe { complete_status(data, STATUS_SUCCESS) };
    }
    let source_drive = source_dos
        .first()
        .copied()
        .map(|c| (c as u8).to_ascii_uppercase())
        .unwrap_or(0);
    let Some(source_volume) = policy
        .volumes
        .iter()
        .find(|volume| volume.drive.to_ascii_uppercase() == source_drive)
    else {
        unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
        return unsafe { complete_status(data, STATUS_OBJECT_PATH_NOT_FOUND) };
    };
    let Some(source_host_nt) = virt::dos_path_to_nt(&source_dos, &source_volume.nt_name) else {
        unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
        return unsafe { complete_status(data, STATUS_INVALID_PARAMETER) };
    };
    let Some(source_tombstone_nt) = build_virt_path(
        policy,
        source_volume.drive,
        &source_volume.nt_name,
        &source_host_nt,
        true,
    ) else {
        unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
        return unsafe { complete_status(data, STATUS_INVALID_PARAMETER) };
    };
    let target_host_hidden = match unsafe { tombstone_blocks(policy, target_volume, &target_host_nt) } {
        Ok(hidden) => hidden,
        Err(status) => {
            unsafe { restore_pending_delete_source(policy, &source_resolved, pending) };
            return unsafe { complete_status(data, status) };
        }
    };
    let Some(box_instance) = (unsafe { instance_for_policy_box(policy) }) else {
        return unsafe { complete_status(data, STATUS_UNSUCCESSFUL) };
    };
    let Some(host_instance) = (unsafe {
        instance_for_drive(source_volume.drive as u16)
    }) else {
        unsafe {
            restore_source_after_failed_rename(
                box_instance,
                &source_resolved.nt_path,
                &source_tombstone_nt,
                pending,
            );
            flt::FltObjectDereference(box_instance as *mut c_void);
        }
        return unsafe { complete_status(data, STATUS_UNSUCCESSFUL) };
    };
    let Some(target_host_instance) = (unsafe {
        instance_for_drive(target_volume.drive as u16)
    }) else {
        unsafe {
            restore_source_after_failed_rename(
                box_instance,
                &source_resolved.nt_path,
                &source_tombstone_nt,
                pending,
            );
            flt::FltObjectDereference(host_instance as *mut c_void);
            flt::FltObjectDereference(box_instance as *mut c_void);
        }
        return unsafe { complete_status(data, STATUS_UNSUCCESSFUL) };
    };
    let status = unsafe {
        handle_virtual_rename(
            policy,
            box_instance,
            host_instance,
            target_host_instance,
            &source_resolved.nt_path,
            &source_host_nt,
            &source_tombstone_nt,
            &target_host_nt,
            &target_virtual_nt,
            replace,
            target_host_hidden,
            pending,
        )
    };
    unsafe {
        flt::FltObjectDereference(target_host_instance as *mut c_void);
        flt::FltObjectDereference(host_instance as *mut c_void);
        flt::FltObjectDereference(box_instance as *mut c_void);
    }
    unsafe { complete_status(data, status) }
}

unsafe fn handle_link_request(
    data: flt::PFLT_CALLBACK_DATA,
    policy: &Policy,
    flt_objects: flt::PCFLT_RELATED_OBJECTS,
    class: u32,
    info_buffer: *const c_void,
    info_len: u32,
) -> flt::FLT_PREOP_CALLBACK_STATUS {
    let no_callback = flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;
    if class != FILE_LINK_INFORMATION_CLASS && class != FILE_LINK_INFORMATION_EX_CLASS {
        return unsafe { complete_status(data, STATUS_ACCESS_DENIED) };
    }
    let Some((_, root, target_raw)) =
        (unsafe { parse_rename_info(info_buffer, info_len, class) })
    else {
        return unsafe { complete_status(data, STATUS_INVALID_PARAMETER) };
    };
    let (instance, file_object) = unsafe { ((*flt_objects).Instance, (*flt_objects).FileObject) };
    if instance.is_null() || file_object.is_null() {
        return unsafe { complete_status(data, STATUS_ACCESS_DENIED) };
    }
    let Some(source_resolved) =
        (unsafe { resolve_file_object_path(policy, instance, file_object) })
    else {
        return unsafe { complete_status(data, STATUS_ACCESS_DENIED) };
    };
    if !precreate::path_within(&policy.profile_dir_dos, &source_resolved.dos_path) {
        return unsafe { complete_status(data, STATUS_ACCESS_DENIED) };
    }
    let target_resolved = if root.is_null() {
        resolve_host_path(policy, target_raw)
    } else {
        match unsafe { resolve_root_handle_path(policy, root) } {
            Some(root_resolved) => {
                let mut joined = root_resolved.nt_path.clone();
                while joined.len() > 1 && joined.last() == Some(&(b'\\' as u16)) {
                    joined.pop();
                }
                joined.push(b'\\' as u16);
                joined.extend_from_slice(target_raw);
                resolve_host_path(policy, &joined)
            }
            None => None,
        }
    };
    let Some(target_resolved) = target_resolved else {
        return unsafe { complete_status(data, STATUS_ACCESS_DENIED) };
    };
    if !precreate::path_within(&policy.profile_dir_dos, &target_resolved.dos_path) {
        return unsafe { complete_status(data, STATUS_ACCESS_DENIED) };
    }
    if let Some(rule_set) = RULES.lookup(&policy.box_id) {
        if !rule_set.is_empty() {
            let process_name = unsafe { current_process_image_name() };
            let pid = unsafe { current_process_id() };
            let access_mask = rules::RULE_ACCESS_WRITE;
            for rule in rule_set.iter() {
                if !rules::rule_matches(
                    u32::from(rule.enabled),
                    rule.action,
                    rule.access,
                    &rule.process,
                    &rule.path,
                    &target_resolved.dos_path,
                    &process_name,
                    access_mask,
                ) {
                    continue;
                }
                match rule.action {
                    rules::RULE_ACTION_BLOCK => {
                        record_audit_detail(
                            &policy.box_id,
                            pid,
                            &process_name,
                            &target_resolved.dos_path,
                            &[],
                            audit::AUDIT_RESULT_BLOCKED,
                            access_mask,
                            rule.index,
                            rule.id,
                        );
                        return unsafe { complete_status(data, STATUS_ACCESS_DENIED) };
                    }
                    rules::RULE_ACTION_ALLOW => {
                        record_audit_detail(
                            &policy.box_id,
                            pid,
                            &process_name,
                            &target_resolved.dos_path,
                            &[],
                            audit::AUDIT_RESULT_ALLOWED,
                            access_mask,
                            rule.index,
                            rule.id,
                        );
                    }
                    rules::RULE_ACTION_ISOLATE => {
                        record_audit_detail(
                            &policy.box_id,
                            pid,
                            &process_name,
                            &target_resolved.dos_path,
                            &[],
                            audit::AUDIT_RESULT_ISOLATED,
                            access_mask,
                            rule.index,
                            rule.id,
                        );
                    }
                    _ => {}
                }
                break;
            }
        }
    }
    no_callback
}

unsafe extern "C" fn isobox_pre_set_info(
    data: flt::PFLT_CALLBACK_DATA,
    flt_objects: flt::PCFLT_RELATED_OBJECTS,
    _completion_context: *mut PVOID,
) -> flt::FLT_PREOP_CALLBACK_STATUS {
    let no_callback = flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;
    if data.is_null()
        || flt_objects.is_null()
        || POLICY_COUNT.load(Ordering::Acquire) == 0
        || unsafe { KeGetCurrentIrql() } != wdk_sys::PASSIVE_LEVEL as u8
    {
        return no_callback;
    }
    let (class, info_buffer, info_len) = unsafe {
        let iopb = (*data).Iopb;
        if iopb.is_null() {
            return no_callback;
        }
        let info = (*iopb).Parameters.SetFileInformation;
        (
            info.FileInformationClass as u32,
            info.InfoBuffer,
            info.Length,
        )
    };
    let is_rename = class == FILE_RENAME_INFORMATION_CLASS
        || class == FILE_RENAME_INFORMATION_EX_CLASS;
    let is_link = matches!(
        class,
        FILE_LINK_INFORMATION_CLASS
            | FILE_LINK_INFORMATION_BYPASS_ACCESS_CHECK_CLASS
            | FILE_LINK_INFORMATION_EX_CLASS
            | FILE_LINK_INFORMATION_EX_BYPASS_ACCESS_CHECK_CLASS
    );
    let is_disposition = class == FILE_DISPOSITION_INFORMATION_CLASS
        || class == FILE_DISPOSITION_INFORMATION_EX_CLASS;
    if !is_rename && !is_link && !is_disposition {
        return no_callback;
    }
    let mut sid_buf = [0u8; sid::SID_MAX_BYTES];
    let Some(sid_len) = (unsafe { current_process_sid(&mut sid_buf) }) else {
        return no_callback;
    };
    let Some(policy) = POLICIES.lookup_by_sid(&sid_buf[..sid_len]) else {
        return no_callback;
    };
    if (policy.flags & wire::WIRE_FLAG_FILES) == 0 {
        return no_callback;
    }
    if is_link {
        return unsafe {
            handle_link_request(data, &policy, flt_objects, class, info_buffer, info_len)
        };
    }
    if (policy.flags & wire::WIRE_FLAG_DENY_WRITES) != 0 {
        return no_callback;
    }
    if is_disposition {
        let Some(delete_flag) = parse_disposition_delete(class, info_buffer, info_len) else {
            return no_callback;
        };
        let (instance, file_object) =
            unsafe { ((*flt_objects).Instance, (*flt_objects).FileObject) };
        if instance.is_null() || file_object.is_null() {
            return no_callback;
        }
        let Some(source_resolved) =
            (unsafe { resolve_file_object_path(&policy, instance, file_object) })
        else {
            return no_callback;
        };
        let key = delete_open_key(&source_resolved.nt_path);
        if !DELETE_OPENS.contains(&key) {
            return no_callback;
        }
        PENDING_DISPOSITIONS.set(file_object as usize, key, delete_flag);
        return flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }
    let Some((replace, root, target_raw)) =
        (unsafe { parse_rename_info(info_buffer, info_len, class) })
    else {
        return unsafe { complete_status(data, STATUS_INVALID_PARAMETER) };
    };
    let (instance, file_object) = unsafe { ((*flt_objects).Instance, (*flt_objects).FileObject) };
    if instance.is_null() || file_object.is_null() {
        return unsafe { complete_status(data, STATUS_UNSUCCESSFUL) };
    }
    unsafe {
        handle_virtual_rename_request(
            data,
            &policy,
            file_object,
            instance,
            replace,
            root,
            target_raw,
        )
    }
}

fn parse_disposition_delete(class: u32, info_buffer: *const c_void, info_len: u32) -> Option<bool> {
    if info_buffer.is_null() {
        return None;
    }
    if class == FILE_DISPOSITION_INFORMATION_CLASS {
        if info_len < 1 {
            return None;
        }
        return Some(unsafe { *(info_buffer as *const u8) } != 0);
    }
    if info_len < 4 {
        return None;
    }
    let bytes = unsafe { core::slice::from_raw_parts(info_buffer as *const u8, 4) };
    let flags = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    Some((flags & 1) != 0)
}

unsafe extern "C" fn isobox_post_set_info(
    data: flt::PFLT_CALLBACK_DATA,
    flt_objects: flt::PCFLT_RELATED_OBJECTS,
    _completion_context: PVOID,
    _flags: flt::FLT_POST_OPERATION_FLAGS,
) -> flt::FLT_POSTOP_CALLBACK_STATUS {
    let finished = flt::_FLT_POSTOP_CALLBACK_STATUS::FLT_POSTOP_FINISHED_PROCESSING;
    if data.is_null() || flt_objects.is_null() {
        return finished;
    }
    let file_object = unsafe { (*flt_objects).FileObject };
    if file_object.is_null() {
        return finished;
    }
    let Some(pending) = PENDING_DISPOSITIONS.take(file_object as usize) else {
        return finished;
    };
    let status = unsafe { (*data).IoStatus.__bindgen_anon_1.Status };
    if status >= 0 {
        DELETE_OPENS.set_committed(&pending.key, pending.delete_flag);
    }
    finished
}

unsafe fn virtualize_with_name(
    data: flt::PFLT_CALLBACK_DATA,
    flt_objects: flt::PCFLT_RELATED_OBJECTS,
    policy: &Policy,
    access: virt::Access,
    options: u32,
    name_info: flt::PFLT_FILE_NAME_INFORMATION,
) -> flt::FLT_PREOP_CALLBACK_STATUS {
    let no_callback = flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;
    let name = unsafe { &(*name_info).Name };
    if name.Buffer.is_null() {
        return unsafe { deny_pre_create(data) };
    }
    let raw_path =
        unsafe { core::slice::from_raw_parts(name.Buffer as *const u16, name.Length as usize / 2) };
    let Some(resolved) = resolve_host_path(policy, raw_path) else {
        return if access == virt::Access::Read {
            no_callback
        } else {
            unsafe { deny_pre_create(data) }
        };
    };
    if precreate::path_within(&policy.virtual_root, &resolved.nt_path) {
        return no_callback;
    }
    let iopb = unsafe { (*data).Iopb };

    let mut mapping_views = Vec::with_capacity(policy.mappings.len());
    for mapping in &policy.mappings {
        mapping_views.push(virt::VirtMapping {
            path: &mapping.dos_path,
            access: mapping.access,
        });
    }
    let system_drive: &[u16] = policy.box_dir_dos.get(..2).unwrap_or(&[]);
    let cfg = virt::VirtConfig {
        box_dir: &policy.box_dir_dos,
        profile_dir: &policy.profile_dir_dos,
        system_drive,
        mappings: &mapping_views,
        files_enabled: true,
        deny_writes: false,
    };
    let volume = resolved.volume;
    let host_path: &[u16] = &resolved.nt_path;
    let base_route = virt::route_path(&cfg, &resolved.dos_path, access);
    let protected = matches!(
        base_route,
        virt::Route::Invalid
            | virt::Route::Box
            | virt::Route::DenyBoxInternal
            | virt::Route::DenySystemCritical
    );
    let rule_set = RULES.lookup(&policy.box_id);
    let has_rules = rule_set.as_ref().is_some_and(|rules| !rules.is_empty());
    let audit_on = audit_configured(&policy.box_id);
    let access_mask = match access {
        virt::Access::Read | virt::Access::Enum => rules::RULE_ACCESS_READ,
        virt::Access::Write => rules::RULE_ACCESS_WRITE,
        virt::Access::Delete => rules::RULE_ACCESS_DELETE,
    };
    let process_name = if has_rules || audit_on {
        unsafe { current_process_image_name() }
    } else {
        Vec::new()
    };
    let pid = if has_rules || audit_on {
        unsafe { current_process_id() }
    } else {
        0
    };
    let mut rule_route: Option<virt::Route> = None;
    let mut audited = false;
    let redirect_dos: Vec<u16> =
        if audit_on && matches!(access, virt::Access::Write | virt::Access::Delete) {
            build_virt_path(policy, volume.drive, &volume.nt_name, host_path, false)
                .and_then(|vpath| virtual_storage_dos_path(policy, &vpath))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
    if let Some(rule_set) = rule_set {
        if !rule_set.is_empty() {
            let outside = !precreate::path_within(&policy.box_dir, host_path)
                && !precreate::path_within(&policy.profile_dir, host_path);
            for rule in rule_set.iter() {
                if !rules::rule_matches(
                    u32::from(rule.enabled),
                    rule.action,
                    rule.access,
                    &rule.process,
                    &rule.path,
                    &resolved.dos_path,
                    &process_name,
                    access_mask,
                ) {
                    continue;
                }
                match rule.action {
                    rules::RULE_ACTION_BLOCK => {
                        record_audit_detail(
                            &policy.box_id,
                            pid,
                            &process_name,
                            &resolved.dos_path,
                            &[],
                            audit::AUDIT_RESULT_BLOCKED,
                            access_mask,
                            rule.index,
                            rule.id,
                        );
                        return unsafe { deny_pre_create(data) };
                    }
                    rules::RULE_ACTION_ALLOW => {
                        if outside && !protected {
                            rule_route = Some(virt::Route::Host);
                            record_audit_detail(
                                &policy.box_id,
                                pid,
                                &process_name,
                                &resolved.dos_path,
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
                        if outside && !protected {
                            match access {
                                virt::Access::Write => rule_route = Some(virt::Route::VirtualWrite),
                                virt::Access::Delete => rule_route = Some(virt::Route::VirtualDelete),
                                _ => {}
                            }
                            record_audit_detail(
                                &policy.box_id,
                                pid,
                                &process_name,
                                &resolved.dos_path,
                                &redirect_dos,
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
    let route = match rule_route {
        Some(route) if !protected => route,
        _ => base_route,
    };
    if !audited && audit_on {
        if let Some(result) = audit::file_route_audit_result(route) {
            let redirect: &[u16] = if result == audit::AUDIT_RESULT_ISOLATED {
                &redirect_dos
            } else {
                &[]
            };
            record_audit_detail(
                &policy.box_id,
                pid,
                &process_name,
                &resolved.dos_path,
                redirect,
                result,
                access_mask,
                u32::MAX,
                0,
            );
        }
    }
    let instance = if flt_objects.is_null() {
        null_mut()
    } else {
        unsafe { (*flt_objects).Instance }
    };
    let sl_open_target = !iopb.is_null()
        && (unsafe { (*iopb).OperationFlags } & SL_OPEN_TARGET_DIRECTORY) != 0;
    let box_drive = policy
        .box_dir_dos
        .first()
        .map(|&c| (c as u8).to_ascii_uppercase());
    let host_drive = Some(resolved.volume.drive.to_ascii_uppercase()).filter(|&d| d != 0);
    if sl_open_target
        && box_drive.is_some()
        && host_drive != box_drive
        && matches!(
            route,
            virt::Route::VirtualRead
                | virt::Route::VirtualEnum
                | virt::Route::VirtualWrite
                | virt::Route::VirtualDelete
        )
        && !instance.is_null()
    {
        let host_visible_dir = match unsafe { probe_kind(instance, host_path) } {
            Ok(Some(true)) => match unsafe { tombstone_blocks(policy, volume, host_path) } {
                Ok(hidden) => !hidden,
                Err(_) => return unsafe { deny_pre_create(data) },
            },
            Ok(_) => false,
            Err(_) => return unsafe { deny_pre_create(data) },
        };
        let Some(mut vpath) =
            (unsafe { build_virt_path(policy, volume.drive, &volume.nt_name, host_path, false) })
        else {
            return unsafe { deny_pre_create(data) };
        };
        let virtual_dir_exists =
            matches!(unsafe { probe_kind(null_mut(), &vpath) }, Ok(Some(true)));
        if host_visible_dir || virtual_dir_exists {
            if unsafe { ensure_parent_dirs(&policy.box_dir, &vpath) } < 0
                || unsafe { ensure_directory(null_mut(), &vpath) } < 0
            {
                return unsafe { deny_pre_create(data) };
            }
            return unsafe { redirect_create(data, &mut vpath) }
                .unwrap_or_else(|| unsafe { deny_pre_create(data) });
        }
    }

    match route {
        virt::Route::Host | virt::Route::Box => no_callback,
        virt::Route::VirtualWrite => {
            let sl_open_target = !iopb.is_null()
                && (unsafe { (*iopb).OperationFlags } & SL_OPEN_TARGET_DIRECTORY) != 0;
            if sl_open_target {
                let host_visible = if instance.is_null() {
                    false
                } else {
                    match unsafe { probe_kind(instance, host_path) } {
                        Ok(Some(true)) => match unsafe { tombstone_blocks(policy, volume, host_path) }
                        {
                            Ok(false) => true,
                            Ok(true) => false,
                            Err(_) => return unsafe { deny_pre_create(data) },
                        },
                        Ok(_) => false,
                        Err(_) => return unsafe { deny_pre_create(data) },
                    }
                };
                if host_visible {
                    let sc = unsafe { (*iopb).Parameters.Create.SecurityContext };
                    if !sc.is_null() {
                        unsafe {
                            (*sc).DesiredAccess = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
                            flt::FltSetCallbackDataDirty(data);
                        }
                    }
                    return no_callback;
                }
                let Some(mut vpath) = (unsafe {
                    build_virt_path(policy, volume.drive, &volume.nt_name, host_path, false)
                }) else {
                    return unsafe { deny_pre_create(data) };
                };
                return match unsafe { probe_kind(null_mut(), &vpath) } {
                    Ok(Some(true)) => unsafe { redirect_create(data, &mut vpath) }
                        .unwrap_or_else(|| unsafe { deny_pre_create(data) }),
                    Ok(Some(false)) => {
                        unsafe { complete_status(data, STATUS_NOT_A_DIRECTORY) }
                    }
                    Ok(None) => {
                        unsafe { complete_status(data, STATUS_OBJECT_PATH_NOT_FOUND) }
                    }
                    Err(_) => unsafe { deny_pre_create(data) },
                };
            }
            let Some(mut vpath) =
                (unsafe { build_virt_path(policy, volume.drive, &volume.nt_name, host_path, false) })
            else {
                return unsafe { deny_pre_create(data) };
            };
            if unsafe { ensure_parent_dirs(&policy.box_dir, &vpath) } < 0 {
                return unsafe { deny_pre_create(data) };
            }
            if let Some(host_base) = ads_base_path(host_path) {
                if let Some(virtual_base) = ads_base_path(&vpath) {
                    if unsafe {
                        copy_up_host_file_if_missing(
                            policy,
                            instance,
                            volume,
                            host_base,
                            virtual_base,
                            false,
                        )
                    }
                    .is_err()
                    {
                        return unsafe { deny_pre_create(data) };
                    }
                }
            }
            let disposition = (options >> 24) & 0xFF;
            let overwrite_empty_placeholder = DELETE_OPENS
                .pending_uncommitted(&delete_open_key(&vpath))
                .map_or(false, |state| {
                    state.created_virtual && state.created_tombstone && !state.virtual_is_dir
                });
            if matches!(disposition, 1 | 3)
                && unsafe {
                    copy_up_host_file_if_missing(
                        policy,
                        instance,
                        volume,
                        host_path,
                        &vpath,
                        overwrite_empty_placeholder,
                    )
                }
                .is_err()
            {
                return unsafe { deny_pre_create(data) };
            }
            unsafe { redirect_create(data, &mut vpath) }
                .unwrap_or_else(|| unsafe { deny_pre_create(data) })
        }
        virt::Route::VirtualDelete => {
            let create_options = options & 0x00FF_FFFF;
            let force_dir = create_options & FILE_DIRECTORY_FILE != 0;
            let forbid_dir = create_options & FILE_NON_DIRECTORY_FILE != 0;
            if instance.is_null() {
                return unsafe { deny_pre_create(data) };
            }
            let Some(mut vpath) =
                (unsafe { build_virt_path(policy, volume.drive, &volume.nt_name, host_path, false) })
            else {
                return unsafe { deny_pre_create(data) };
            };
            let virtual_kind = match unsafe { probe_kind(null_mut(), &vpath) } {
                Ok(kind) => kind,
                Err(_) => return unsafe { deny_pre_create(data) },
            };
            let host_kind = match unsafe { probe_kind(instance, host_path) } {
                Ok(kind) => kind,
                Err(_) => return unsafe { deny_pre_create(data) },
            };
            if force_dir {
                if virtual_kind == Some(false) || host_kind == Some(false) {
                    return unsafe { complete_status(data, STATUS_NOT_A_DIRECTORY) };
                }
            } else if forbid_dir {
                if virtual_kind == Some(true) || host_kind == Some(true) {
                    return unsafe { complete_status(data, STATUS_FILE_IS_A_DIRECTORY) };
                }
            }
            let is_dir = if force_dir {
                true
            } else if forbid_dir {
                false
            } else {
                virtual_kind.or(host_kind).unwrap_or(false)
            };
            let virtual_exists = virtual_kind.is_some();
            let host_exists = host_kind.is_some();
            if !virtual_exists && !host_exists {
                return unsafe { complete_status(data, STATUS_OBJECT_NAME_NOT_FOUND) };
            }
            let mut created_tombstone = false;
            let mut created_virtual = false;
            let mut tombstone_path: Vec<u16> = Vec::new();
            if host_exists {
                let Some(tpath) = (unsafe {
                    build_virt_path(policy, volume.drive, &volume.nt_name, host_path, true)
                }) else {
                    return unsafe { deny_pre_create(data) };
                };
                tombstone_path = tpath.clone();
                match unsafe { tombstone_kind_at(null_mut(), &tpath) } {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        if unsafe { ensure_parent_dirs(&policy.box_dir, &tpath) } < 0 {
                            return unsafe { deny_pre_create(data) };
                        }
                        let status = unsafe {
                            create_tombstone(null_mut(), &tpath, host_kind == Some(true))
                        };
                        if status < 0 {
                            return unsafe { deny_pre_create(data) };
                        }
                        created_tombstone = true;
                    }
                    Err(_) => return unsafe { deny_pre_create(data) },
                }
            }
            if !virtual_exists {
                if unsafe { ensure_parent_dirs(&policy.box_dir, &vpath) } < 0 {
                    return unsafe { deny_pre_create(data) };
                }
                let status = if is_dir {
                    unsafe { ensure_directory(null_mut(), &vpath) }
                } else {
                    unsafe { ensure_file(null_mut(), &vpath) }
                };
                if status < 0 {
                    return unsafe { deny_pre_create(data) };
                }
                created_virtual = true;
            }
            if created_tombstone || created_virtual {
                DELETE_OPENS.set(
                    delete_open_key(&vpath),
                    tombstone_path,
                    DeleteOpenState {
                        virtual_is_dir: is_dir,
                        tombstone_is_dir: host_kind == Some(true),
                        created_tombstone,
                        created_virtual,
                        committed: (create_options & FILE_DELETE_ON_CLOSE_OPTION) != 0,
                    },
                );
            } else {
                let _ = DELETE_OPENS.take(&delete_open_key(&vpath));
            }
            unsafe { redirect_create(data, &mut vpath) }
                .unwrap_or_else(|| unsafe { deny_pre_create(data) })
        }
        virt::Route::VirtualRead | virt::Route::VirtualEnum => {
            let Some(mut vpath) =
                (unsafe { build_virt_path(policy, volume.drive, &volume.nt_name, host_path, false) })
            else {
                return unsafe { deny_pre_create(data) };
            };
            let pending_uncommitted =
                DELETE_OPENS.pending_uncommitted(&delete_open_key(&vpath));
            match unsafe { probe_kind(null_mut(), &vpath) } {
                Ok(Some(is_dir)) => {
                    if let Some(state) = pending_uncommitted {
                        if state.created_virtual && !instance.is_null() {
                            match unsafe { probe_kind(instance, host_path) } {
                                Ok(Some(host_is_dir)) if host_is_dir == is_dir => {
                                    return no_callback;
                                }
                                Ok(_) => {}
                                Err(_) => return unsafe { deny_pre_create(data) },
                            }
                        }
                    }
                    if is_dir {
                        if instance.is_null() {
                            return unsafe { deny_pre_create(data) };
                        }
                        match unsafe { probe_kind(instance, host_path) } {
                            Ok(Some(true)) => {
                                match unsafe { tombstone_blocks(policy, volume, host_path) } {
                                    Ok(true) => unsafe { redirect_create(data, &mut vpath) }
                                        .unwrap_or_else(|| unsafe { deny_pre_create(data) }),
                                    Ok(false) => no_callback,
                                    Err(_) => unsafe { deny_pre_create(data) },
                                }
                            }
                            Ok(_) => unsafe { redirect_create(data, &mut vpath) }
                                .unwrap_or_else(|| unsafe { deny_pre_create(data) }),
                            Err(_) => unsafe { deny_pre_create(data) },
                        }
                    } else {
                        unsafe { redirect_create(data, &mut vpath) }
                            .unwrap_or_else(|| unsafe { deny_pre_create(data) })
                    }
                }
                Ok(None) => {
                    match unsafe { tombstone_blocks(policy, volume, host_path) } {
                        Ok(true) => {
                            unsafe { complete_status(data, STATUS_OBJECT_NAME_NOT_FOUND) }
                        }
                        Ok(false) => no_callback,
                        Err(_) => unsafe { deny_pre_create(data) },
                    }
                }
                Err(_) => unsafe { deny_pre_create(data) },
            }
        }
        _ => unsafe { deny_pre_create(data) },
    }
}

unsafe fn handle_virtualize(
    data: flt::PFLT_CALLBACK_DATA,
    flt_objects: flt::PCFLT_RELATED_OBJECTS,
    policy: &Policy,
    access: virt::Access,
    options: u32,
) -> flt::FLT_PREOP_CALLBACK_STATUS {
    let no_callback = flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;
    let formats = [
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT,
    ];
    for format in formats {
        let mut name_info: flt::PFLT_FILE_NAME_INFORMATION = null_mut();
        let status = unsafe { flt::FltGetFileNameInformation(data, format, &mut name_info) };
        if status < 0 || name_info.is_null() {
            continue;
        }
        let parse_status = unsafe { flt::FltParseFileNameInformation(name_info) };
        if parse_status < 0 {
            unsafe { flt::FltReleaseFileNameInformation(name_info) };
            continue;
        }
        let result =
            unsafe { virtualize_with_name(data, flt_objects, policy, access, options, name_info) };
        unsafe { flt::FltReleaseFileNameInformation(name_info) };
        return result;
    }
    if access == virt::Access::Read {
        no_callback
    } else {
        unsafe { deny_pre_create(data) }
    }
}

unsafe fn create_has_transaction(data: flt::PFLT_CALLBACK_DATA) -> bool {
    let iopb = unsafe { (*data).Iopb };
    if iopb.is_null() {
        return false;
    }
    let target = unsafe { (*iopb).TargetFileObject };
    if target.is_null() {
        return false;
    }
    !unsafe { flt::IoGetTransactionParameterBlock(target) }.is_null()
}

unsafe extern "C" fn isobox_pre_create(
    data: flt::PFLT_CALLBACK_DATA,
    flt_objects: flt::PCFLT_RELATED_OBJECTS,
    _completion_context: *mut PVOID,
) -> flt::FLT_PREOP_CALLBACK_STATUS {
    let no_callback = flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;
    if data.is_null() || POLICY_COUNT.load(Ordering::Acquire) == 0 {
        return no_callback;
    }
    let (desired_access, options) = unsafe {
        if (*data).Iopb.is_null() || KeGetCurrentIrql() != wdk_sys::PASSIVE_LEVEL as u8 {
            return no_callback;
        }
        let iopb = (*data).Iopb;
        let target = (*iopb).TargetFileObject;
        if !target.is_null() && ((*target).Flags & FO_VOLUME_OPEN) != 0 {
            return no_callback;
        }
        let mut desired_access = 0u32;
        let security_context = (*iopb).Parameters.Create.SecurityContext;
        if !security_context.is_null() {
            desired_access = (*security_context).DesiredAccess;
        }
        (desired_access, (*iopb).Parameters.Create.Options)
    };

    let mut sid_buf = [0u8; sid::SID_MAX_BYTES];
    let Some(sid_len) = (unsafe { current_process_sid(&mut sid_buf) }) else {
        return no_callback;
    };
    let Some(policy) = POLICIES.lookup_by_sid(&sid_buf[..sid_len]) else {
        return no_callback;
    };
    if (policy.flags & wire::WIRE_FLAG_FILES) == 0 {
        return no_callback;
    }
    if unsafe { create_has_transaction(data) } {
        return unsafe { complete_status(data, STATUS_NOT_SUPPORTED) };
    }
    if (policy.flags & wire::WIRE_FLAG_DENY_WRITES) == 0 {
        let access = precreate::classify_create_access(desired_access, options);
        return unsafe { handle_virtualize(data, flt_objects, &policy, access, options) };
    }
    if !precreate::is_write_like_create(desired_access, options) {
        return no_callback;
    }

    let mut name_info: flt::PFLT_FILE_NAME_INFORMATION = null_mut();
    let status = unsafe {
        flt::FltGetFileNameInformation(
            data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &mut name_info,
        )
    };
    if status < 0 || name_info.is_null() {
        return unsafe { deny_pre_create(data) };
    }
    let status = unsafe { flt::FltParseFileNameInformation(name_info) };
    let allowed = if status >= 0 {
        unsafe {
            let name = &(*name_info).Name;
            let units = name.Length as usize / 2;
            if name.Buffer.is_null() {
                false
            } else {
                let path = core::slice::from_raw_parts(name.Buffer as *const u16, units);
                if precreate::path_within(&policy.profile_dir, path) {
                    true
                } else if precreate::path_within(&policy.box_dir, path) {
                    false
                } else {
                    let mut allowed = false;
                    for mapping in &policy.mappings {
                        if precreate::path_within(&mapping.path, path) {
                            allowed = mapping.access == 1;
                            break;
                        }
                    }
                    allowed
                }
            }
        }
    } else {
        false
    };
    unsafe { flt::FltReleaseFileNameInformation(name_info) };
    if allowed {
        no_callback
    } else {
        unsafe { deny_pre_create(data) }
    }
}

unsafe fn open_dir_object(
    instance: flt::PFLT_INSTANCE,
    path: &[u16],
) -> Result<(flt::HANDLE, flt::PFILE_OBJECT), NTSTATUS> {
    let (handle, file_object) = unsafe {
        flt_create_ex(
            instance,
            path,
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            0,
            true,
        )
    }?;
    if handle.is_null() || file_object.is_null() {
        unsafe {
            if !handle.is_null() {
                let _ = flt::FltClose(handle);
            }
            if !file_object.is_null() {
                let _ = flt::ObfDereferenceObject(file_object as *mut c_void);
            }
        }
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok((handle, file_object))
}

unsafe fn close_dir_object(handle: flt::HANDLE, file_object: flt::PFILE_OBJECT) {
    unsafe {
        if !handle.is_null() {
            let _ = flt::FltClose(handle);
        }
        if !file_object.is_null() {
            let _ = flt::ObfDereferenceObject(file_object as *mut c_void);
        }
    }
}

unsafe fn query_dir_entries(
    instance: flt::PFLT_INSTANCE,
    file_object: flt::PFILE_OBJECT,
    class: u32,
    pattern: flt::PUNICODE_STRING,
) -> Result<Vec<Vec<u8>>, NTSTATUS> {
    let mut entries = Vec::new();
    let mut buffer = vec![0u8; QUERY_DIR_BUFFER_SIZE];
    let mut restart: flt::BOOLEAN = 1;
    loop {
        let mut returned: u32 = 0;
        let status = unsafe {
            flt::FltQueryDirectoryFile(
                instance,
                file_object,
                buffer.as_mut_ptr() as *mut c_void,
                QUERY_DIR_BUFFER_SIZE as u32,
                class as flt::FILE_INFORMATION_CLASS,
                0,
                pattern,
                restart,
                &mut returned,
            )
        };
        if status == STATUS_NO_MORE_FILES {
            break;
        }
        if status < 0 && status != STATUS_BUFFER_OVERFLOW {
            return Err(status);
        }
        if returned == 0 {
            break;
        }
        let mut part =
            match dir_enum::split_directory_buffer(&buffer[..returned as usize], class) {
                Some(part) => part,
                None => return Err(STATUS_INVALID_PARAMETER),
            };
        entries.append(&mut part);
        restart = 0;
    }
    Ok(entries)
}

fn host_child_path(dir: &[u16], name: &[u16]) -> Option<Vec<u16>> {
    if dir.is_empty() || name.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(dir.len() + 1 + name.len());
    out.extend_from_slice(dir);
    if out[out.len() - 1] != b'\\' as u16 {
        out.push(b'\\' as u16);
    }
    out.extend_from_slice(name);
    Some(out)
}

unsafe fn build_dir_state(
    policy: &Policy,
    host_dir: &[u16],
    volume: &VolumeMap,
    instance: flt::PFLT_INSTANCE,
    class: u32,
    pattern: flt::PUNICODE_STRING,
) -> DirQueryState {
    let mut tombstones = Vec::new();
    if let Some(tpath) =
        unsafe { build_virt_path(policy, volume.drive, &volume.nt_name, host_dir, true) }
    {
        if let Ok((handle, file_object)) = unsafe { open_dir_object(instance, &tpath) } {
            if let Ok(entries) = unsafe {
                query_dir_entries(
                    instance,
                    file_object,
                    FILE_NAMES_INFORMATION_CLASS,
                    null_mut(),
                )
            } {
                for entry in entries {
                    if let Some(name) =
                        dir_enum::entry_name(&entry, FILE_NAMES_INFORMATION_CLASS)
                    {
                        if name != [b'.' as u16] && name != [b'.' as u16, b'.' as u16] {
                            tombstones.push(name);
                        }
                    }
                }
            }
            unsafe { close_dir_object(handle, file_object) };
        }
    }
    let mut pending = Vec::new();
    if let Some(vpath) =
        unsafe { build_virt_path(policy, volume.drive, &volume.nt_name, host_dir, false) }
    {
        if let Ok((handle, file_object)) = unsafe { open_dir_object(instance, &vpath) } {
            if let Ok(entries) =
                unsafe { query_dir_entries(instance, file_object, class, pattern) }
            {
                for entry in entries {
                    let Some(name) = dir_enum::entry_name(&entry, class) else {
                        continue;
                    };
                    if name == [b'.' as u16] || name == [b'.' as u16, b'.' as u16] {
                        continue;
                    }
                    let hidden = tombstones
                        .iter()
                        .any(|t| dir_enum::names_eq_ci(t, &name));
                    let host_exists = match host_child_path(host_dir, &name) {
                        Some(child) => {
                            matches!(unsafe { probe_kind(instance, &child) }, Ok(Some(_)))
                        }
                        None => false,
                    };
                    if host_exists && !hidden {
                        continue;
                    }
                    pending.push(entry);
                }
            }
            unsafe { close_dir_object(handle, file_object) };
        }
    }
    DirQueryState {
        class,
        tombstones,
        pending,
        backlog: Vec::new(),
    }
}

unsafe fn query_name_info_unsafe(
    file_object: flt::PFILE_OBJECT,
    instance: flt::PFLT_INSTANCE,
) -> Option<flt::PFLT_FILE_NAME_INFORMATION> {
    let formats = [
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT,
    ];
    for format in formats {
        let mut info: flt::PFLT_FILE_NAME_INFORMATION = null_mut();
        let status = unsafe {
            flt::FltGetFileNameInformationUnsafe(file_object, instance, format, &mut info)
        };
        if status < 0 || info.is_null() {
            if !info.is_null() {
                unsafe { flt::FltReleaseFileNameInformation(info) };
            }
            continue;
        }
        let parse_status = unsafe { flt::FltParseFileNameInformation(info) };
        if parse_status >= 0 {
            return Some(info);
        }
        unsafe { flt::FltReleaseFileNameInformation(info) };
    }
    None
}

unsafe fn instance_for_drive(letter: u16) -> Option<flt::PFLT_INSTANCE> {
    let is_alpha = (b'A' as u16..=b'Z' as u16).contains(&letter)
        || (b'a' as u16..=b'z' as u16).contains(&letter);
    if !is_alpha {
        return None;
    }
    let filter = FILTER.load(Ordering::Acquire);
    if filter.is_null() {
        return None;
    }
    let drive = [letter, b':' as u16, 0];
    let drive_string = flt::UNICODE_STRING {
        Length: 4,
        MaximumLength: 6,
        Buffer: drive.as_ptr() as *mut u16,
    };
    let mut volume: flt::PFLT_VOLUME = null_mut();
    let status = unsafe { flt::FltGetVolumeFromName(filter, &drive_string, &mut volume) };
    if status < 0 || volume.is_null() {
        return None;
    }
    let mut instance: flt::PFLT_INSTANCE = null_mut();
    let status = unsafe {
        flt::FltGetVolumeInstanceFromName(filter, volume, core::ptr::null(), &mut instance)
    };
    unsafe { flt::FltObjectDereference(volume as *mut c_void) };
    if status < 0 || instance.is_null() {
        None
    } else {
        Some(instance)
    }
}

unsafe fn instance_for_policy_box(policy: &Policy) -> Option<flt::PFLT_INSTANCE> {
    let letter = *policy.box_dir_dos.first()?;
    unsafe { instance_for_drive(letter) }
}

unsafe fn prepare_dir_merge(
    data: flt::PFLT_CALLBACK_DATA,
    _flt_objects: flt::PCFLT_RELATED_OBJECTS,
    policy: &Policy,
    instance: flt::PFLT_INSTANCE,
    file_object: flt::PFILE_OBJECT,
    class: u32,
    pattern: flt::PUNICODE_STRING,
    restart: bool,
    single_entry: bool,
    name_info: flt::PFLT_FILE_NAME_INFORMATION,
    completion_context: *mut PVOID,
) -> flt::FLT_PREOP_CALLBACK_STATUS {
    let no_callback = flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;
    let name = unsafe { &(*name_info).Name };
    if name.Buffer.is_null() {
        return no_callback;
    }
    let raw_path =
        unsafe { core::slice::from_raw_parts(name.Buffer as *const u16, name.Length as usize / 2) };
    let Some(resolved) = resolve_host_path(policy, raw_path) else {
        return no_callback;
    };
    if precreate::path_within(&policy.virtual_root, &resolved.nt_path) {
        return no_callback;
    }
    let mut mapping_views = Vec::with_capacity(policy.mappings.len());
    for mapping in &policy.mappings {
        mapping_views.push(virt::VirtMapping {
            path: &mapping.dos_path,
            access: mapping.access,
        });
    }
    let system_drive: &[u16] = policy.box_dir_dos.get(..2).unwrap_or(&[]);
    let cfg = virt::VirtConfig {
        box_dir: &policy.box_dir_dos,
        profile_dir: &policy.profile_dir_dos,
        system_drive,
        mappings: &mapping_views,
        files_enabled: true,
        deny_writes: false,
    };
    if virt::route_path(&cfg, &resolved.dos_path, virt::Access::Enum)
        != virt::Route::VirtualEnum
    {
        return no_callback;
    }
    let _ = data;
    let key = file_object as usize;
    let state_ptr = match DIR_STATES.get(key, class, restart) {
        Some(ptr) => ptr,
        None => {
            let box_instance = unsafe { instance_for_policy_box(policy) };
            let query_instance = box_instance.unwrap_or(instance);
            let state = unsafe {
                build_dir_state(
                    policy,
                    &resolved.nt_path,
                    resolved.volume,
                    query_instance,
                    class,
                    pattern,
                )
            };
            if let Some(owned) = box_instance {
                unsafe { flt::FltObjectDereference(owned as *mut c_void) };
            }
            let new_ptr = Box::into_raw(Box::new(state));
            let old = DIR_STATES.replace(key, new_ptr);
            if let Some(old_ptr) = old {
                unsafe { drop_dir_state(old_ptr) };
            }
            new_ptr
        }
    };
    let tagged = (state_ptr as usize) | usize::from(single_entry);
    unsafe { *completion_context = tagged as *mut c_void };
    flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_WITH_CALLBACK
}

unsafe extern "C" fn isobox_pre_dir_control(
    data: flt::PFLT_CALLBACK_DATA,
    flt_objects: flt::PCFLT_RELATED_OBJECTS,
    completion_context: *mut PVOID,
) -> flt::FLT_PREOP_CALLBACK_STATUS {
    let no_callback = flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;
    if data.is_null()
        || flt_objects.is_null()
        || completion_context.is_null()
        || POLICY_COUNT.load(Ordering::Acquire) == 0
    {
        return no_callback;
    }
    let (class, pattern, restart, single_entry) = unsafe {
        if (*data).Iopb.is_null() || KeGetCurrentIrql() != wdk_sys::PASSIVE_LEVEL as u8 {
            return no_callback;
        }
        let iopb = (*data).Iopb;
        if (*iopb).MinorFunction != IRP_MN_QUERY_DIRECTORY {
            return no_callback;
        }
        let query = (*iopb).Parameters.DirectoryControl.QueryDirectory;
        let flags = (*iopb).OperationFlags;
        (
            query.FileInformationClass as u32,
            query.FileName,
            (flags & SL_RESTART_SCAN) != 0,
            (flags & SL_RETURN_SINGLE_ENTRY) != 0,
        )
    };
    if dir_enum::layout_for_class(class).is_none() {
        return no_callback;
    }
    let mut sid_buf = [0u8; sid::SID_MAX_BYTES];
    let Some(sid_len) = (unsafe { current_process_sid(&mut sid_buf) }) else {
        return no_callback;
    };
    let Some(policy) = POLICIES.lookup_by_sid(&sid_buf[..sid_len]) else {
        return no_callback;
    };
    if (policy.flags & wire::WIRE_FLAG_FILES) == 0
        || (policy.flags & wire::WIRE_FLAG_DENY_WRITES) != 0
    {
        return no_callback;
    }
    let (instance, file_object) =
        unsafe { ((*flt_objects).Instance, (*flt_objects).FileObject) };
    if instance.is_null() || file_object.is_null() {
        return no_callback;
    }
    let Some(name_info) = (unsafe { query_name_info_unsafe(file_object, instance) }) else {
        return no_callback;
    };
    let result = unsafe {
        prepare_dir_merge(
            data,
            flt_objects,
            &policy,
            instance,
            file_object,
            class,
            pattern,
            restart,
            single_entry,
            name_info,
            completion_context,
        )
    };
    unsafe { flt::FltReleaseFileNameInformation(name_info) };
    result
}

unsafe extern "C" fn isobox_post_dir_control(
    data: flt::PFLT_CALLBACK_DATA,
    _flt_objects: flt::PCFLT_RELATED_OBJECTS,
    completion_context: PVOID,
    _flags: flt::FLT_POST_OPERATION_FLAGS,
) -> flt::FLT_POSTOP_CALLBACK_STATUS {
    let finished = flt::_FLT_POSTOP_CALLBACK_STATUS::FLT_POSTOP_FINISHED_PROCESSING;
    if data.is_null() || completion_context.is_null() {
        return finished;
    }
    unsafe {
        if KeGetCurrentIrql() > APC_LEVEL_IRQL {
            return finished;
        }
        let iopb = (*data).Iopb;
        if iopb.is_null() {
            return finished;
        }
        let raw_context = completion_context as usize;
        let single_entry = (raw_context & 1) != 0;
        let state_ptr = (raw_context & !1usize) as *mut DirQueryState;
        let state = &mut *state_ptr;
        let status = (*data).IoStatus.__bindgen_anon_1.Status;
        let (capacity, buffer_ptr) = {
            let query = (*iopb).Parameters.DirectoryControl.QueryDirectory;
            (query.Length as usize, query.DirectoryBuffer as *mut u8)
        };
        if buffer_ptr.is_null() || capacity == 0 {
            return finished;
        }
        let used = if status == STATUS_NO_MORE_FILES {
            0
        } else if status >= 0 || status == STATUS_BUFFER_OVERFLOW {
            let info = (*data).IoStatus.Information as usize;
            if info > capacity {
                return finished;
            }
            info
        } else {
            return finished;
        };
        let buffer = core::slice::from_raw_parts_mut(buffer_ptr, capacity);
        let merged = if single_entry {
            dir_enum::merge_single_entry(
                state.class,
                buffer,
                used,
                &state.tombstones,
                &mut state.pending,
                &mut state.backlog,
            )
        } else {
            dir_enum::merge_directory_buffer(
                state.class,
                buffer,
                used,
                &state.tombstones,
                &mut state.pending,
            )
        };
        if let Some(result) = merged {
            if status == STATUS_NO_MORE_FILES && result.has_entries {
                (*data).IoStatus.__bindgen_anon_1.Status = STATUS_SUCCESS;
            }
            if status == STATUS_NO_MORE_FILES || status >= 0 || status == STATUS_BUFFER_OVERFLOW
            {
                (*data).IoStatus.Information = result.used as u64;
            }
        }
    }
    finished
}

unsafe fn current_handle_file_is_empty(
    instance: flt::PFLT_INSTANCE,
    file_object: flt::PFILE_OBJECT,
) -> bool {
    let mut info = [0u8; 24];
    let mut returned = 0u32;
    let status = unsafe {
        flt::FltQueryInformationFile(
            instance,
            file_object,
            info.as_mut_ptr() as *mut c_void,
            info.len() as u32,
            5, // FileStandardInformation
            &mut returned,
        )
    };
    if status < 0 {
        return false;
    }
    let eof = u64::from_le_bytes([
        info[8], info[9], info[10], info[11], info[12], info[13], info[14], info[15],
    ]);
    let is_dir = info[21] != 0;
    !is_dir && eof == 0
}

unsafe fn restore_source_on_cleanup(
    box_instance: flt::PFLT_INSTANCE,
    file_object: flt::PFILE_OBJECT,
    src_virtual_nt: &[u16],
    src_tombstone_nt: &[u16],
    pending: DeleteOpenState,
) {
    if pending.created_virtual {
        let should_delete = if pending.virtual_is_dir {
            true
        } else {
            unsafe { current_handle_file_is_empty(box_instance, file_object) }
        };
        if should_delete {
            let mut disposition = [1u8; 1];
            let status = unsafe {
                flt::FltSetInformationFile(
                    box_instance,
                    file_object,
                    disposition.as_mut_ptr() as *mut c_void,
                    disposition.len() as u32,
                    FILE_DISPOSITION_INFORMATION_CLASS as flt::FILE_INFORMATION_CLASS,
                )
            };
            if status < 0 {
                let _ = unsafe {
                    delete_path_if_exists(box_instance, src_virtual_nt, pending.virtual_is_dir)
                };
            }
        }
    }
    if pending.created_tombstone {
        unsafe { remove_tombstone(box_instance, src_tombstone_nt, pending.tombstone_is_dir) };
    }
}

unsafe fn cleanup_pending_delete_open(flt_objects: flt::PCFLT_RELATED_OBJECTS) {
    if flt_objects.is_null() {
        return;
    }
    let (instance, file_object) = unsafe { ((*flt_objects).Instance, (*flt_objects).FileObject) };
    if file_object.is_null() {
        return;
    }
    let _ = PENDING_DISPOSITIONS.take(file_object as usize);
    if instance.is_null()
        || DELETE_OPENS.is_empty()
        || unsafe { KeGetCurrentIrql() } != wdk_sys::PASSIVE_LEVEL as u8
    {
        return;
    }
    let mut sid_buf = [0u8; sid::SID_MAX_BYTES];
    let Some(sid_len) = (unsafe { current_process_sid(&mut sid_buf) }) else {
        return;
    };
    let Some(policy) = POLICIES.lookup_by_sid(&sid_buf[..sid_len]) else {
        return;
    };
    if (policy.flags & wire::WIRE_FLAG_FILES) == 0
        || (policy.flags & wire::WIRE_FLAG_DENY_WRITES) != 0
    {
        return;
    }
    let Some(resolved) = (unsafe { resolve_file_object_path(&policy, instance, file_object) }) else {
        return;
    };
    let key = delete_open_key(&resolved.nt_path);
    let Some((tombstone, state)) = DELETE_OPENS.take(&key) else {
        return;
    };
    if state.committed {
        return;
    }
    let Some(box_instance) = (unsafe { instance_for_policy_box(&policy) }) else {
        return;
    };
    let exists = matches!(
        unsafe { probe_kind(box_instance, &resolved.nt_path) },
        Ok(Some(_))
    );
    if exists {
        unsafe {
            restore_source_on_cleanup(
                box_instance,
                file_object,
                &resolved.nt_path,
                &tombstone,
                state,
            );
        }
    }
    unsafe { flt::FltObjectDereference(box_instance as *mut c_void) };
}

unsafe extern "C" fn isobox_pre_cleanup(
    _data: flt::PFLT_CALLBACK_DATA,
    flt_objects: flt::PCFLT_RELATED_OBJECTS,
    _completion_context: *mut PVOID,
) -> flt::FLT_PREOP_CALLBACK_STATUS {
    let no_callback = flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;
    if !flt_objects.is_null() {
        let file_object = unsafe { (*flt_objects).FileObject };
        if !file_object.is_null() {
            let old = DIR_STATES.remove(file_object as usize);
            if let Some(ptr) = old {
                unsafe { drop_dir_state(ptr) };
            }
        }
        unsafe { cleanup_pending_delete_open(flt_objects) };
    }
    no_callback
}

unsafe extern "C" fn isobox_unload(_flags: flt::FLT_FILTER_UNLOAD_FLAGS) -> flt::NTSTATUS {
    unsafe {
        wfp::unregister();
        registry::unregister();
        unregister_filter();
        delete_control_device();
        let states = DIR_STATES.clear();
        for state in states {
            drop_dir_state(state);
        }
        DELETE_OPENS.clear();
        PENDING_DISPOSITIONS.clear();
        let policies = POLICIES.clear();
        drop(policies);
        let rule_sets = RULES.clear();
        drop(rule_sets);
        let registry_rule_sets = REG_RULES.clear();
        drop(registry_rule_sets);
        let registry_value_rule_sets = REG_VALUE_RULES.clear();
        drop(registry_value_rule_sets);
        let audits = AUDITS.clear();
        drop(audits);
        delete_status_device();
    }
    STATUS_SUCCESS
}

unsafe fn unregister_filter() {
    let filter = FILTER.swap(null_mut(), Ordering::AcqRel);
    if !filter.is_null() {
        unsafe { flt::FltUnregisterFilter(filter) };
    }
}

unsafe fn delete_control_device() {
    let device = CONTROL_DEVICE.swap(null_mut(), Ordering::AcqRel);
    if device.is_null() {
        return;
    }
    let mut symlink_name = wdk_unicode(&SYMLINK_NAME);
    unsafe {
        let _ = IoDeleteSymbolicLink(&mut symlink_name);
        IoDeleteDevice(device as *mut wdk_sys::_DEVICE_OBJECT);
    }
}

unsafe fn delete_status_device() {
    let device = STATUS_DEVICE.swap(null_mut(), Ordering::AcqRel);
    if device.is_null() {
        return;
    }
    let mut symlink_name = wdk_unicode(&STATUS_SYMLINK_NAME);
    unsafe {
        let _ = IoDeleteSymbolicLink(&mut symlink_name);
        IoDeleteDevice(device as *mut wdk_sys::_DEVICE_OBJECT);
    }
}

unsafe fn create_control_device(driver: *mut DRIVER_OBJECT) -> NTSTATUS {
    let mut device_name = flt_unicode(&DEVICE_NAME);
    let sddl = flt_unicode(&SDDL);
    let mut control: flt::PDEVICE_OBJECT = null_mut();
    let status = unsafe {
        flt::WdmlibIoCreateDeviceSecure(
            driver as *mut flt::_DRIVER_OBJECT,
            0,
            &mut device_name,
            wdk_sys::FILE_DEVICE_UNKNOWN,
            wdk_sys::FILE_DEVICE_SECURE_OPEN,
            0,
            &sddl,
            &ISOBOX_DEVICE_CLASS_GUID,
            &mut control,
        )
    };
    if status < 0 {
        return status;
    }
    if control.is_null() {
        return STATUS_UNSUCCESSFUL;
    }
    unsafe { (*control).Flags |= wdk_sys::DO_BUFFERED_IO };

    let mut symlink_name = wdk_unicode(&SYMLINK_NAME);
    let mut target_name = wdk_unicode(&DEVICE_NAME);
    let status = unsafe { IoCreateSymbolicLink(&mut symlink_name, &mut target_name) };
    if status < 0 {
        unsafe {
            IoDeleteDevice(control as *mut wdk_sys::_DEVICE_OBJECT);
        }
        return status;
    }
    CONTROL_DEVICE.store(control, Ordering::Release);
    STATUS_SUCCESS
}

unsafe fn create_status_device(driver: *mut DRIVER_OBJECT) -> NTSTATUS {
    let mut device_name = flt_unicode(&STATUS_DEVICE_NAME);
    let sddl = flt_unicode(&STATUS_SDDL);
    let mut device: flt::PDEVICE_OBJECT = null_mut();
    let status = unsafe {
        flt::WdmlibIoCreateDeviceSecure(
            driver as *mut flt::_DRIVER_OBJECT,
            0,
            &mut device_name,
            wdk_sys::FILE_DEVICE_UNKNOWN,
            wdk_sys::FILE_DEVICE_SECURE_OPEN,
            0,
            &sddl,
            &ISOBOX_DEVICE_CLASS_GUID,
            &mut device,
        )
    };
    if status < 0 {
        return status;
    }
    if device.is_null() {
        return STATUS_UNSUCCESSFUL;
    }
    unsafe { (*device).Flags |= wdk_sys::DO_BUFFERED_IO };

    let mut symlink_name = wdk_unicode(&STATUS_SYMLINK_NAME);
    let mut target_name = wdk_unicode(&STATUS_DEVICE_NAME);
    let status = unsafe { IoCreateSymbolicLink(&mut symlink_name, &mut target_name) };
    if status < 0 {
        unsafe {
            IoDeleteDevice(device as *mut wdk_sys::_DEVICE_OBJECT);
        }
        return status;
    }
    STATUS_DEVICE.store(device, Ordering::Release);
    STATUS_SUCCESS
}

unsafe extern "C" fn dispatch_pass_through(
    _device: *mut wdk_sys::_DEVICE_OBJECT,
    irp: PIRP,
) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        (*irp).IoStatus.__bindgen_anon_1.Status = STATUS_SUCCESS;
        (*irp).IoStatus.Information = 0;
        IoCompleteRequest(irp, IO_NO_INCREMENT as wdk_sys::CCHAR);
    }
    STATUS_SUCCESS
}

unsafe fn current_stack_location(irp: PIRP) -> wdk_sys::PIO_STACK_LOCATION {
    unsafe { (*irp).Tail.Overlay.__bindgen_anon_2.__bindgen_anon_1.CurrentStackLocation }
}

unsafe fn handle_query_driver_version(
    buffer: *mut u8,
    input_len: u32,
    output_len: u32,
) -> NTSTATUS {
    if buffer.is_null() || input_len < 4 || output_len < 8 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        core::ptr::write_unaligned(buffer as *mut u32, wire::WIRE_VERSION);
        core::ptr::write_unaligned(buffer.add(4) as *mut u32, icmp::ICMP_WIRE_VERSION);
    }
    STATUS_SUCCESS
}

unsafe fn handle_query_driver_status(
    buffer: *mut u8,
    input_len: u32,
    output_len: u32,
) -> NTSTATUS {
    if buffer.is_null() || input_len < 4 || output_len < 12 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        core::ptr::write_unaligned(buffer as *mut u32, wire::WIRE_VERSION);
        core::ptr::write_unaligned(buffer.add(4) as *mut u32, icmp::ICMP_WIRE_VERSION);
        core::ptr::write_unaligned(
            buffer.add(8) as *mut u32,
            DRIVER_CAPABILITY_STATUS_QUERY
                | DRIVER_CAPABILITY_AUDIT_QUERY
                | DRIVER_CAPABILITY_FILE_RULES
                | DRIVER_CAPABILITY_REGISTRY_RULES
                | DRIVER_CAPABILITY_PROCESS_RULES
                | DRIVER_CAPABILITY_REGISTRY_VALUE_RULES
                | DRIVER_CAPABILITY_ICMP_RULES
                | DRIVER_CAPABILITY_AUDIT_DETAILS,
        );
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn dispatch_device_control(
    device: *mut wdk_sys::_DEVICE_OBJECT,
    irp: PIRP,
) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut information = 0u64;
    let status_device = STATUS_DEVICE.load(Ordering::Acquire);
    let is_status_device =
        !status_device.is_null() && device == status_device as *mut wdk_sys::_DEVICE_OBJECT;
    let status = unsafe {
        let stack = current_stack_location(irp);
        let buffer = (*irp).AssociatedIrp.SystemBuffer as *const u8;
        if stack.is_null() {
            STATUS_INVALID_PARAMETER
        } else {
            let ioctl = (*stack).Parameters.DeviceIoControl.IoControlCode;
            let input_len = (*stack).Parameters.DeviceIoControl.InputBufferLength;
            let output_len = (*stack).Parameters.DeviceIoControl.OutputBufferLength;
            if is_status_device {
                if ioctl == IOCTL_QUERY_STATUS {
                    let status =
                        handle_query_driver_status(buffer as *mut u8, input_len, output_len);
                    if status == STATUS_SUCCESS {
                        information = 12;
                    }
                    status
                } else if ioctl == IOCTL_QUERY_AUDIT {
                    match handle_query_audit(buffer as *mut u8, input_len, output_len) {
                        Ok(len) => {
                            information = len as u64;
                            STATUS_SUCCESS
                        }
                        Err(status) => status,
                    }
                } else if ioctl == IOCTL_QUERY_AUDIT_DETAILS {
                    match handle_query_audit_details(buffer as *mut u8, input_len, output_len) {
                        Ok(len) => {
                            information = len as u64;
                            STATUS_SUCCESS
                        }
                        Err(status) => status,
                    }
                } else {
                    STATUS_ACCESS_DENIED
                }
            } else if ioctl == IOCTL_QUERY_DRIVER_VERSION {
                let status = handle_query_driver_version(buffer as *mut u8, input_len, output_len);
                if status == STATUS_SUCCESS {
                    information = 8;
                }
                status
            } else if buffer.is_null() || input_len == 0 {
                STATUS_INVALID_PARAMETER
            } else {
                let input = core::slice::from_raw_parts(buffer, input_len as usize);
                match ioctl {
                    IOCTL_SET_BOX_POLICY => handle_set_box_policy(input),
                    IOCTL_SET_BOX_RULES => handle_set_box_rules(input),
                    IOCTL_SET_BOX_REGISTRY_RULES => handle_set_box_registry_rules(input),
                    IOCTL_SET_BOX_PROCESS_RULES => wfp::set_process_rules_from_wire(input),
                    IOCTL_SET_BOX_REGISTRY_VALUE_RULES => handle_set_box_registry_value_rules(input),
                    IOCTL_SET_ICMP_RULES => wfp::set_icmp_rules_from_wire(input),
                    IOCTL_SET_BOX_AUDIT => handle_set_box_audit(input),
                    IOCTL_SET_ICMP_POLICY => handle_set_icmp_policy(input),
                    IOCTL_REMOVE_BOX => handle_remove_box(input),
                    _ => STATUS_INVALID_DEVICE_REQUEST,
                }
            }
        }
    };
    unsafe {
        (*irp).IoStatus.__bindgen_anon_1.Status = status;
        (*irp).IoStatus.Information = information;
        IoCompleteRequest(irp, IO_NO_INCREMENT as wdk_sys::CCHAR);
    }
    status
}

#[unsafe(export_name = "DriverEntry")]
pub unsafe extern "system" fn driver_entry(
    driver: *mut DRIVER_OBJECT,
    _registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    if driver.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        POLICIES.init();
        RULES.init();
        REG_RULES.init();
        REG_VALUE_RULES.init();
        AUDITS.init();
        DIR_STATES.init();
        DELETE_OPENS.init();
        PENDING_DISPOSITIONS.init();
        registry::init();
        let driver_ref = &mut *driver;
        driver_ref.MajorFunction[IRP_MJ_CREATE as usize] = Some(dispatch_pass_through);
        driver_ref.MajorFunction[IRP_MJ_CLOSE as usize] = Some(dispatch_pass_through);
        driver_ref.MajorFunction[IRP_MJ_CLEANUP as usize] = Some(dispatch_pass_through);
        driver_ref.MajorFunction[IRP_MJ_DEVICE_CONTROL as usize] = Some(dispatch_device_control);

        let mut filter: flt::PFLT_FILTER = null_mut();
        let status = flt::FltRegisterFilter(
            driver as *mut flt::_DRIVER_OBJECT,
            &REGISTRATION.0,
            &mut filter,
        );
        if status < 0 {
            return status;
        }
        FILTER.store(filter, Ordering::Release);

        let status = create_control_device(driver);
        if status < 0 {
            unregister_filter();
            return status;
        }
        let status = create_status_device(driver);
        if status < 0 {
            delete_control_device();
            unregister_filter();
            return status;
        }
        let status = flt::FltStartFiltering(filter);
        if status < 0 {
            delete_status_device();
            delete_control_device();
            unregister_filter();
            return status;
        }
        let status = registry::register(driver);
        if status < 0 {
            delete_status_device();
            unregister_filter();
            delete_control_device();
            return status;
        }
        let control = CONTROL_DEVICE.load(Ordering::Acquire) as *mut c_void;
        let status = wfp::register(control);
        if status < 0 {
            registry::unregister();
            delete_status_device();
            unregister_filter();
            delete_control_device();
            return status;
        }
    }
    STATUS_SUCCESS
}
