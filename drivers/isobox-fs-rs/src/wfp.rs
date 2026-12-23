//! WFP outbound transport callouts for ICMP echo filtering plus the
//! process-PID -> SID cache used to attribute packets to sandbox accounts.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{null, null_mut, write};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};

use isobox_driver_core::icmp::{self, Cidr, IcmpPolicy};
use isobox_driver_core::icmp_rules;
use isobox_driver_core::process_rules;
use isobox_driver_core::{audit, rules, sid};
use wdk_sys::ntddk::{
    ExAllocatePool2, ExFreePool, KeAcquireSpinLockRaiseToDpc, KeGetCurrentIrql, KeInitializeSpinLock,
    KeReleaseSpinLock, ObfDereferenceObject, PsGetCurrentProcessId, PsLookupProcessByProcessId,
    PsSetCreateProcessNotifyRoutineEx,
};
use wdk_sys::{
    HANDLE, KSPIN_LOCK, NTSTATUS, PEPROCESS, PPS_CREATE_NOTIFY_INFO, STATUS_ACCESS_DENIED,
    STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

use super::flt;

pub const CALLOUT_KEY_V4: flt::GUID = flt::GUID {
    Data1: 0x1b3e_7c1a,
    Data2: 0x2f4d,
    Data3: 0x4a8e,
    Data4: [0x9c, 0x6b, 0x3d, 0x5f, 0x7a, 0x9b, 0x1c, 0x2d],
};
pub const CALLOUT_KEY_V6: flt::GUID = flt::GUID {
    Data1: 0x1b3e_7c1a,
    Data2: 0x2f4d,
    Data3: 0x4a8e,
    Data4: [0x9c, 0x6b, 0x3d, 0x5f, 0x7a, 0x9b, 0x1c, 0x2e],
};
const FILTER_KEY_V4: flt::GUID = flt::GUID {
    Data1: 0x2c4f_8d2b,
    Data2: 0x3a5e,
    Data3: 0x4b9f,
    Data4: [0x8d, 0x7c, 0x4e, 0x6a, 0x8b, 0xac, 0x2d, 0x3e],
};
const FILTER_KEY_V6: flt::GUID = flt::GUID {
    Data1: 0x2c4f_8d2b,
    Data2: 0x3a5e,
    Data3: 0x4b9f,
    Data4: [0x8d, 0x7c, 0x4e, 0x6a, 0x8b, 0xac, 0x2d, 0x3f],
};
const LAYER_OUTBOUND_TRANSPORT_V4: flt::GUID = flt::GUID {
    Data1: 0x09e6_1aea,
    Data2: 0xd214,
    Data3: 0x46e2,
    Data4: [0x9b, 0x21, 0xb2, 0x6b, 0x0b, 0x2f, 0x28, 0xc8],
};
const LAYER_OUTBOUND_TRANSPORT_V6: flt::GUID = flt::GUID {
    Data1: 0xe173_5bde,
    Data2: 0x013f,
    Data3: 0x4655,
    Data4: [0xb3, 0x51, 0xa4, 0x9e, 0x15, 0x76, 0x2d, 0xf0],
};
const CONDITION_IP_PROTOCOL: flt::GUID = flt::GUID {
    Data1: 0x3971_ef2b,
    Data2: 0x623e,
    Data3: 0x4f9a,
    Data4: [0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7],
};

const FWP_ACTION_BLOCK: u32 = 0x1001;
const FWP_ACTION_PERMIT: u32 = 0x1002;
const FWP_ACTION_CALLOUT_TERMINATING: u32 = 0x5003;
const FWPS_RIGHT_ACTION_WRITE: u32 = 0x0000_0001;
const FWP_UINT8: u32 = 1;
const FWP_UINT16: u32 = 2;
const FWP_UINT32: u32 = 3;
const FWP_BYTE_ARRAY16_TYPE: u32 = 11;
const FWP_MATCH_EQUAL: u32 = 0;
const FWPM_SESSION_FLAG_DYNAMIC: u32 = 1;
const RPC_C_AUTHN_WINNT: u32 = 10;
const POOL_FLAG_NON_PAGED: u64 = 0x40;
const PROC_TAG: u32 = u32::from_le_bytes(*b"IbxP");
const SID_MAX_BYTES: usize = sid::SID_MAX_BYTES;
const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC000_0004u32 as i32;
const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const WARMUP_MAX_BYTES: usize = 16 * 1024 * 1024;

unsafe extern "system" {
    fn ZwQuerySystemInformation(
        SystemInformationClass: u32,
        SystemInformation: *mut c_void,
        SystemInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> NTSTATUS;
}

#[repr(C)]
struct SystemProcessInfoHead {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: [u8; 16],
    base_priority: i32,
    _pad: u32,
    unique_process_id: usize,
}

const _: [(); 80] = [(); core::mem::offset_of!(SystemProcessInfoHead, unique_process_id)];
const FIELD_IP_PROTOCOL: usize = 0;
const FIELD_IP_REMOTE_ADDRESS: usize = 3;
const FIELD_ICMP_TYPE: usize = 4;
const FIELD_ICMP_CODE: usize = 5;
const ICMP_PROTOCOL_V4: u8 = 1;
const ICMP_PROTOCOL_V6: u8 = 58;

const fn wide<const N: usize>(s: &str) -> [u16; N] {
    let bytes = s.as_bytes();
    let mut out = [0u16; N];
    let mut i = 0;
    while i < bytes.len() && i + 1 < N {
        out[i] = bytes[i] as u16;
        i += 1;
    }
    out
}

static CALLOUT_NAME_V4: [u16; 16] = wide("isobox-icmp-v4");
static CALLOUT_NAME_V6: [u16; 16] = wide("isobox-icmp-v6");
static FILTER_NAME_V4: [u16; 23] = wide("isobox-icmp-filter-v4");
static FILTER_NAME_V6: [u16; 23] = wide("isobox-icmp-filter-v6");

static CALLOUT_ID_V4: AtomicU32 = AtomicU32::new(0);
static CALLOUT_ID_V6: AtomicU32 = AtomicU32::new(0);
static WFP_ENGINE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static PROCESS_NOTIFY_REGISTERED: AtomicBool = AtomicBool::new(false);

struct BoxIcmpPolicy {
    box_id: [u8; 32],
    sid: [u8; SID_MAX_BYTES],
    sid_size: usize,
    mode: u32,
    cidrs: Vec<Cidr>,
}

struct IcmpPolicyTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    items: UnsafeCell<Vec<Arc<BoxIcmpPolicy>>>,
}

// SAFETY: `lock` and `items` are only accessed while holding the spinlock.
unsafe impl Sync for IcmpPolicyTable {}

impl IcmpPolicyTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            items: UnsafeCell::new(Vec::new()),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Vec<Arc<BoxIcmpPolicy>>) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.items.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    fn insert_or_replace(&self, policy: Arc<BoxIcmpPolicy>) -> Option<Arc<BoxIcmpPolicy>> {
        self.locked(|items| {
            let existing = items.iter().position(|p| p.box_id == policy.box_id);
            let old = existing.map(|i| items.remove(i));
            items.push(policy);
            old
        })
    }

    fn remove_box(&self, box_id: &[u8]) -> Option<Arc<BoxIcmpPolicy>> {
        self.locked(|items| {
            items
                .iter()
                .position(|p| p.box_id.as_slice() == box_id)
                .map(|i| items.remove(i))
        })
    }

    fn policy_decision_for_sid(&self, sid: &[u8], remote: &[u8]) -> Option<([u8; 32], bool)> {
        self.locked(|items| {
            items
                .iter()
                .find(|p| p.sid_size == sid.len() && &p.sid[..p.sid_size] == sid)
                .map(|p| {
                    (
                        p.box_id,
                        icmp::icmp_permit(
                            &IcmpPolicy {
                                mode: p.mode,
                                cidrs: &p.cidrs,
                            },
                            remote,
                        ),
                    )
                })
        })
    }

    fn clear(&self) -> Vec<Arc<BoxIcmpPolicy>> {
        self.locked(|items| core::mem::take(items))
    }
}

static ICMP_POLICIES: IcmpPolicyTable = IcmpPolicyTable::new();

struct CompiledIcmpRule {
    enabled: bool,
    index: u32,
    action: u32,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    cidr: Option<Cidr>,
}

struct BoxIcmpRules {
    box_id: [u8; 32],
    sid: [u8; SID_MAX_BYTES],
    sid_size: usize,
    rules: Vec<CompiledIcmpRule>,
}

struct IcmpRuleTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    items: UnsafeCell<Vec<Arc<BoxIcmpRules>>>,
}

// SAFETY: `lock` and `items` are only accessed while holding the spinlock.
unsafe impl Sync for IcmpRuleTable {}

impl IcmpRuleTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            items: UnsafeCell::new(Vec::new()),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Vec<Arc<BoxIcmpRules>>) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.items.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    fn insert_or_replace(&self, rules: Arc<BoxIcmpRules>) -> Option<Arc<BoxIcmpRules>> {
        self.locked(|items| {
            let existing = items.iter().position(|p| p.box_id == rules.box_id);
            let old = existing.map(|i| items.remove(i));
            items.push(rules);
            old
        })
    }

    fn remove_box(&self, box_id: &[u8]) -> Option<Arc<BoxIcmpRules>> {
        self.locked(|items| {
            items
                .iter()
                .position(|p| p.box_id.as_slice() == box_id)
                .map(|i| items.remove(i))
        })
    }

    fn lookup_for_sid(&self, sid: &[u8]) -> Option<Arc<BoxIcmpRules>> {
        self.locked(|items| {
            items
                .iter()
                .find(|p| p.sid_size == sid.len() && &p.sid[..p.sid_size] == sid)
                .cloned()
        })
    }

    fn clear(&self) -> Vec<Arc<BoxIcmpRules>> {
        self.locked(|items| core::mem::take(items))
    }
}

static ICMP_RULES: IcmpRuleTable = IcmpRuleTable::new();

pub unsafe fn set_icmp_rules_from_wire(buf: &[u8]) -> NTSTATUS {
    let Some(view) = icmp_rules::parse_box_icmp_rules(buf) else {
        return STATUS_INVALID_PARAMETER;
    };
    if view.box_id.len() != 32 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((sid_bytes, sid_size)) = sid::parse_sid_utf16(view.sid) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut box_id = [0u8; 32];
    box_id.copy_from_slice(view.box_id);
    let mut rules = Vec::with_capacity(view.rule_count as usize);
    let mut cursor = view.rules;
    for index in 0..view.rule_count {
        let Some(rule) = icmp_rules::next_icmp_rule(&mut cursor) else {
            return STATUS_INVALID_PARAMETER;
        };
        rules.push(CompiledIcmpRule {
            enabled: rule.enabled == 1,
            index,
            action: rule.action,
            icmp_type: rule.icmp_type,
            icmp_code: rule.icmp_code,
            cidr: rule.cidr,
        });
    }
    if !cursor.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let old = ICMP_RULES.insert_or_replace(Arc::new(BoxIcmpRules {
        box_id,
        sid: sid_bytes,
        sid_size,
        rules,
    }));
    drop(old);
    STATUS_SUCCESS
}

struct CompiledProcessRule {
    enabled: bool,
    index: u32,
    action: u32,
    image: Vec<u16>,
}

struct BoxProcessRules {
    box_id: [u8; 32],
    sid: [u8; SID_MAX_BYTES],
    sid_size: usize,
    rules: Vec<CompiledProcessRule>,
}

struct ProcessRuleTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    items: UnsafeCell<Vec<Arc<BoxProcessRules>>>,
}

// SAFETY: `lock` and `items` are only accessed while holding the spinlock.
unsafe impl Sync for ProcessRuleTable {}

impl ProcessRuleTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            items: UnsafeCell::new(Vec::new()),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Vec<Arc<BoxProcessRules>>) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(&mut *self.items.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    fn insert_or_replace(&self, rules: Arc<BoxProcessRules>) -> Option<Arc<BoxProcessRules>> {
        self.locked(|items| {
            let existing = items.iter().position(|p| p.box_id == rules.box_id);
            let old = existing.map(|i| items.remove(i));
            items.push(rules);
            old
        })
    }

    fn remove_box(&self, box_id: &[u8]) -> Option<Arc<BoxProcessRules>> {
        self.locked(|items| {
            items
                .iter()
                .position(|p| p.box_id.as_slice() == box_id)
                .map(|i| items.remove(i))
        })
    }

    fn lookup_for_sid(&self, sid: &[u8]) -> Option<Arc<BoxProcessRules>> {
        self.locked(|items| {
            items
                .iter()
                .find(|p| p.sid_size == sid.len() && &p.sid[..p.sid_size] == sid)
                .cloned()
        })
    }

    fn clear(&self) -> Vec<Arc<BoxProcessRules>> {
        self.locked(|items| core::mem::take(items))
    }
}

static PROCESS_RULES: ProcessRuleTable = ProcessRuleTable::new();

struct ProcessRuleDecision {
    permit: bool,
    rule_index: Option<u32>,
}

fn evaluate_process_rules(rules: &BoxProcessRules, image: &[u16]) -> ProcessRuleDecision {
    if rules.rules.is_empty() {
        return ProcessRuleDecision {
            permit: true,
            rule_index: None,
        };
    }
    if image.is_empty() {
        // Fail closed when a rule set exists but the image name is unavailable.
        return ProcessRuleDecision {
            permit: false,
            rule_index: None,
        };
    }
    for rule in &rules.rules {
        if let Some(action) = process_rules::process_rule_action(
            u32::from(rule.enabled),
            rule.action,
            &rule.image,
            image,
        ) {
            return ProcessRuleDecision {
                permit: action == process_rules::PROCESS_RULE_ACTION_ALLOW,
                rule_index: Some(rule.index),
            };
        }
    }
    ProcessRuleDecision {
        permit: true,
        rule_index: None,
    }
}

pub unsafe fn set_process_rules_from_wire(buf: &[u8]) -> NTSTATUS {
    let Some(view) = process_rules::parse_box_process_rules(buf) else {
        return STATUS_INVALID_PARAMETER;
    };
    if view.box_id.len() != 32 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((sid_bytes, sid_size)) = sid::parse_sid_utf16(view.sid) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut box_id = [0u8; 32];
    box_id.copy_from_slice(view.box_id);
    let mut rules = Vec::with_capacity(view.rule_count as usize);
    let mut cursor = view.rules;
    for index in 0..view.rule_count {
        let Some(rule) = process_rules::next_process_rule(&mut cursor) else {
            return STATUS_INVALID_PARAMETER;
        };
        let Some(image) = super::wire_units(rule.image) else {
            return STATUS_INVALID_PARAMETER;
        };
        rules.push(CompiledProcessRule {
            enabled: rule.enabled == 1,
            index,
            action: rule.action,
            image,
        });
    }
    if !cursor.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let old = PROCESS_RULES.insert_or_replace(Arc::new(BoxProcessRules {
        box_id,
        sid: sid_bytes,
        sid_size,
        rules,
    }));
    drop(old);
    STATUS_SUCCESS
}

unsafe fn created_image_info(
    process: PEPROCESS,
    create_info: PPS_CREATE_NOTIFY_INFO,
) -> (Vec<u16>, Vec<u16>) {
    if !create_info.is_null() {
        let name = unsafe { (*create_info).ImageFileName };
        if !name.is_null() {
            let us = unsafe { &*name };
            if !us.Buffer.is_null()
                && us.Length > 0
                && (us.Length as usize) % 2 == 0
                && us.Length <= 4096
            {
                let units = unsafe {
                    core::slice::from_raw_parts(us.Buffer as *const u16, us.Length as usize / 2)
                };
                let base = process_rules::image_name_from_path(units);
                if !base.is_empty() {
                    return (base.to_vec(), units.to_vec());
                }
            }
        }
    }
    let short = unsafe { super::process_short_image_name(process) };
    (short.clone(), short)
}

struct ProcEntry {
    pid: u64,
    sid_len: usize,
    sid: [u8; SID_MAX_BYTES],
    next: *mut ProcEntry,
}

struct ProcessTable {
    lock: UnsafeCell<KSPIN_LOCK>,
    head: UnsafeCell<*mut ProcEntry>,
}

// SAFETY: `lock`, `head` and the linked nodes are only accessed under the lock
// (nodes are allocated before locking and freed after unlocking).
unsafe impl Sync for ProcessTable {}

impl ProcessTable {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            head: UnsafeCell::new(null_mut()),
        }
    }

    unsafe fn init(&self) {
        unsafe { KeInitializeSpinLock(self.lock.get()) };
    }

    unsafe fn locked<R>(&self, f: impl FnOnce(*mut *mut ProcEntry) -> R) -> R {
        unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(self.lock.get());
            let result = f(self.head.get());
            KeReleaseSpinLock(self.lock.get(), irql);
            result
        }
    }

    unsafe fn insert(&self, pid: u64, sid: &[u8]) {
        if sid.is_empty() || sid.len() > SID_MAX_BYTES {
            return;
        }
        let mem = unsafe {
            ExAllocatePool2(
                POOL_FLAG_NON_PAGED,
                size_of::<ProcEntry>() as u64,
                PROC_TAG,
            )
        };
        if mem.is_null() {
            return;
        }
        let entry = mem as *mut ProcEntry;
        let mut sid_buf = [0u8; SID_MAX_BYTES];
        sid_buf[..sid.len()].copy_from_slice(sid);
        unsafe {
            write(
                entry,
                ProcEntry {
                    pid,
                    sid_len: sid.len(),
                    sid: sid_buf,
                    next: null_mut(),
                },
            );
        }
        let old = unsafe {
            self.locked(|head| {
                let mut cur = *head;
                let mut prev: *mut ProcEntry = null_mut();
                while !cur.is_null() {
                    if (*cur).pid == pid {
                        if prev.is_null() {
                            *head = (*cur).next;
                        } else {
                            (*prev).next = (*cur).next;
                        }
                        (*entry).next = *head;
                        *head = entry;
                        return cur;
                    }
                    prev = cur;
                    cur = (*cur).next;
                }
                (*entry).next = *head;
                *head = entry;
                null_mut()
            })
        };
        if !old.is_null() {
            unsafe { ExFreePool(old as *mut c_void) };
        }
    }

    unsafe fn remove(&self, pid: u64) {
        let detached = unsafe {
            self.locked(|head| {
                let mut cur = *head;
                let mut prev: *mut ProcEntry = null_mut();
                while !cur.is_null() {
                    if (*cur).pid == pid {
                        if prev.is_null() {
                            *head = (*cur).next;
                        } else {
                            (*prev).next = (*cur).next;
                        }
                        return cur;
                    }
                    prev = cur;
                    cur = (*cur).next;
                }
                null_mut()
            })
        };
        if !detached.is_null() {
            unsafe { ExFreePool(detached as *mut c_void) };
        }
    }

    unsafe fn lookup(&self, pid: u64, out: &mut [u8; SID_MAX_BYTES]) -> Option<usize> {
        unsafe {
            self.locked(|head| {
                let mut cur = *head;
                while !cur.is_null() {
                    if (*cur).pid == pid {
                        let len = (*cur).sid_len;
                        let sid_ptr = (*cur).sid.as_ptr();
                        out[..len].copy_from_slice(core::slice::from_raw_parts(sid_ptr, len));
                        return Some(len);
                    }
                    cur = (*cur).next;
                }
                None
            })
        }
    }

    unsafe fn clear(&self) {
        let head = unsafe { self.locked(|head| core::mem::replace(&mut *head, null_mut())) };
        let mut cur = head;
        while !cur.is_null() {
            let next = unsafe { (*cur).next };
            unsafe { ExFreePool(cur as *mut c_void) };
            cur = next;
        }
    }
}

static PROCESSES: ProcessTable = ProcessTable::new();

unsafe extern "C" fn process_notify(
    process: PEPROCESS,
    process_id: HANDLE,
    create_info: PPS_CREATE_NOTIFY_INFO,
) {
    let pid = process_id as usize as u64;
    if !create_info.is_null() {
        // Token queries require PASSIVE_LEVEL; process-creation notify runs there.
        if unsafe { KeGetCurrentIrql() } == 0 {
            let mut sid_buf = [0u8; SID_MAX_BYTES];
            if let Some(len) = unsafe { super::query_process_sid(process, &mut sid_buf) } {
                if let Some(box_rules) = PROCESS_RULES.lookup_for_sid(&sid_buf[..len]) {
                    let (image_name, image_path) = unsafe { created_image_info(process, create_info) };
                    let decision = evaluate_process_rules(&box_rules, &image_name);
                    if decision.rule_index.is_some() || !decision.permit {
                        let result = if decision.permit {
                            audit::AUDIT_RESULT_ALLOWED
                        } else {
                            audit::AUDIT_RESULT_BLOCKED
                        };
                        super::record_audit(
                            &box_rules.box_id,
                            pid as u32,
                            &image_name,
                            &image_path,
                            result,
                            rules::RULE_ACCESS_ANY,
                            decision.rule_index.unwrap_or(u32::MAX),
                        );
                    }
                    if !decision.permit {
                        unsafe { (*create_info).CreationStatus = STATUS_ACCESS_DENIED };
                        return;
                    }
                }
                unsafe { PROCESSES.insert(pid, &sid_buf[..len]) };
            }
        }
    } else {
        unsafe { PROCESSES.remove(pid) };
    }
}

unsafe fn warm_up_existing_processes() {
    if unsafe { KeGetCurrentIrql() } != wdk_sys::PASSIVE_LEVEL as u8 {
        return;
    }
    let mut buffer_size = 0x20000usize;
    while buffer_size <= WARMUP_MAX_BYTES {
        let mut buffer = vec![0u8; buffer_size];
        let mut needed = 0u32;
        let status = unsafe {
            ZwQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            let grown = (needed as usize).saturating_add(0x10000);
            buffer_size = grown.max(buffer_size.saturating_mul(2));
            continue;
        }
        if status < 0 {
            return;
        }
        let used = if needed > 0 && (needed as usize) <= buffer.len() {
            needed as usize
        } else {
            buffer.len()
        };
        let mut offset = 0usize;
        while offset + size_of::<SystemProcessInfoHead>() <= used {
            let head =
                unsafe { &*(buffer.as_ptr().add(offset) as *const SystemProcessInfoHead) };
            let pid = head.unique_process_id as u64;
            if pid > 4 {
                let mut process: PEPROCESS = null_mut();
                let status =
                    unsafe { PsLookupProcessByProcessId(pid as HANDLE, &mut process) };
                if status >= 0 && !process.is_null() {
                    let mut sid_buf = [0u8; SID_MAX_BYTES];
                    if let Some(len) =
                        unsafe { super::query_process_sid(process, &mut sid_buf) }
                    {
                        unsafe { PROCESSES.insert(pid, &sid_buf[..len]) };
                    }
                    unsafe { ObfDereferenceObject(process as *mut c_void) };
                }
            }
            let next = head.next_entry_offset as usize;
            if next == 0 {
                break;
            }
            let Some(next_offset) = offset.checked_add(next) else {
                break;
            };
            if next_offset <= offset {
                break;
            }
            offset = next_offset;
        }
        return;
    }
}

pub unsafe fn set_policy_from_wire(buf: &[u8]) -> NTSTATUS {
    let Some(view) = icmp::parse_icmp_policy(buf) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some((sid_bytes, sid_size)) = sid::parse_sid_utf16(view.sid) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut box_id = [0u8; 32];
    box_id.copy_from_slice(view.box_id);
    let mut cidrs = Vec::with_capacity(view.cidr_count as usize);
    let mut cursor = view.cidrs;
    for _ in 0..view.cidr_count {
        let Some(cidr) = icmp::next_icmp_cidr(&mut cursor) else {
            return STATUS_INVALID_PARAMETER;
        };
        cidrs.push(cidr);
    }
    if !cursor.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let old = ICMP_POLICIES.insert_or_replace(Arc::new(BoxIcmpPolicy {
        box_id,
        sid: sid_bytes,
        sid_size,
        mode: view.mode,
        cidrs,
    }));
    drop(old);
    STATUS_SUCCESS
}

pub fn remove_box_policy(box_id: &[u8]) {
    let old = ICMP_POLICIES.remove_box(box_id);
    drop(old);
    let old = ICMP_RULES.remove_box(box_id);
    drop(old);
    let old = PROCESS_RULES.remove_box(box_id);
    drop(old);
}

unsafe fn fixed_value<'a>(
    fixed: *const flt::FWPS_INCOMING_VALUES0,
    index: usize,
) -> Option<&'a flt::FWP_VALUE0> {
    if fixed.is_null() {
        return None;
    }
    let values = unsafe { &*fixed };
    if values.incomingValue.is_null() || index as u32 >= values.valueCount {
        return None;
    }
    Some(unsafe { &(*values.incomingValue.add(index)).value })
}

fn value_small(v: &flt::FWP_VALUE0) -> Option<u8> {
    match v.type_ as u32 {
        FWP_UINT8 => Some(unsafe { v.__bindgen_anon_1.uint8 }),
        FWP_UINT16 => Some(unsafe { v.__bindgen_anon_1.uint16 } as u8),
        FWP_UINT32 => Some(unsafe { v.__bindgen_anon_1.uint32 } as u8),
        _ => None,
    }
}

unsafe fn remote_addr(
    v: &flt::FWP_VALUE0,
    is_v6: bool,
) -> Option<([u8; 16], usize)> {
    let mut out = [0u8; 16];
    if is_v6 {
        if v.type_ as u32 != FWP_BYTE_ARRAY16_TYPE {
            return None;
        }
        let ptr = unsafe { v.__bindgen_anon_1.byteArray16 };
        if ptr.is_null() {
            return None;
        }
        out.copy_from_slice(unsafe { &(*ptr).byteArray16 });
        Some((out, 16))
    } else {
        if v.type_ as u32 != FWP_UINT32 {
            return None;
        }
        let raw = unsafe { v.__bindgen_anon_1.uint32 };
        out[..4].copy_from_slice(&raw.to_be_bytes());
        Some((out, 4))
    }
}

unsafe extern "C" fn classify_v4(
    fixed: *const flt::FWPS_INCOMING_VALUES0,
    _meta: *const flt::FWPS_INCOMING_METADATA_VALUES0,
    _layer_data: *mut c_void,
    _filter: *const flt::FWPS_FILTER0,
    _flow_context: u64,
    out: *mut flt::FWPS_CLASSIFY_OUT0,
) {
    unsafe { classify_common(fixed, out, false) };
}

unsafe extern "C" fn classify_v6(
    fixed: *const flt::FWPS_INCOMING_VALUES0,
    _meta: *const flt::FWPS_INCOMING_METADATA_VALUES0,
    _layer_data: *mut c_void,
    _filter: *const flt::FWPS_FILTER0,
    _flow_context: u64,
    out: *mut flt::FWPS_CLASSIFY_OUT0,
) {
    unsafe { classify_common(fixed, out, true) };
}

unsafe fn classify_common(
    fixed: *const flt::FWPS_INCOMING_VALUES0,
    out: *mut flt::FWPS_CLASSIFY_OUT0,
    is_v6: bool,
) {
    if out.is_null() {
        return;
    }
    let out = unsafe { &mut *out };
    out.actionType = FWP_ACTION_PERMIT;
    out.rights &= !FWPS_RIGHT_ACTION_WRITE;
    let Some(proto_val) = (unsafe { fixed_value(fixed, FIELD_IP_PROTOCOL) }) else {
        return;
    };
    let Some(proto) = value_small(proto_val) else {
        return;
    };
    let expected_proto = if is_v6 {
        ICMP_PROTOCOL_V6
    } else {
        ICMP_PROTOCOL_V4
    };
    if proto != expected_proto {
        return;
    }
    let Some(icmp_type_val) = (unsafe { fixed_value(fixed, FIELD_ICMP_TYPE) }) else {
        return;
    };
    let Some(icmp_type) = value_small(icmp_type_val) else {
        return;
    };
    let icmp_code = (unsafe { fixed_value(fixed, FIELD_ICMP_CODE) }).and_then(value_small);
    let Some(addr_val) = (unsafe { fixed_value(fixed, FIELD_IP_REMOTE_ADDRESS) }) else {
        return;
    };
    let Some((remote, remote_len)) = (unsafe { remote_addr(addr_val, is_v6) }) else {
        return;
    };
    let current_pid = unsafe { PsGetCurrentProcessId() } as usize as u64;
    let mut sid_buf = [0u8; SID_MAX_BYTES];
    let Some(sid_len) = (unsafe { PROCESSES.lookup(current_pid, &mut sid_buf) }) else {
        return;
    };
    if let Some(rule_set) = ICMP_RULES.lookup_for_sid(&sid_buf[..sid_len]) {
        if !rule_set.rules.is_empty() {
            for rule in &rule_set.rules {
                if icmp_rules::icmp_rule_matches(
                    u32::from(rule.enabled),
                    rule.icmp_type,
                    rule.icmp_code,
                    rule.cidr.as_ref(),
                    icmp_type,
                    icmp_code,
                    &remote[..remote_len],
                ) {
                    let blocked = rule.action == icmp_rules::ICMP_RULE_ACTION_BLOCK;
                    if blocked {
                        out.actionType = FWP_ACTION_BLOCK;
                        out.rights &= !FWPS_RIGHT_ACTION_WRITE;
                    }
                    if super::audit_configured(&rule_set.box_id) {
                        if let Some(path) = icmp_rules::audit_path(
                            is_v6,
                            icmp_type,
                            icmp_code,
                            &remote[..remote_len],
                        ) {
                            let process = unsafe { super::current_process_image_name() };
                            super::record_audit(
                                &rule_set.box_id,
                                current_pid as u32,
                                &process,
                                &path,
                                if blocked {
                                    audit::AUDIT_RESULT_BLOCKED
                                } else {
                                    audit::AUDIT_RESULT_ALLOWED
                                },
                                rules::RULE_ACCESS_ANY,
                                rule.index,
                            );
                        }
                    }
                    return;
                }
            }
        }
    }
    let subject = if is_v6 {
        icmp::is_policy_icmp_v6(icmp_type)
    } else {
        icmp::is_policy_icmp_v4(icmp_type)
    };
    if !subject {
        return;
    }
    if let Some((box_id, permit)) =
        ICMP_POLICIES.policy_decision_for_sid(&sid_buf[..sid_len], &remote[..remote_len])
    {
        if !permit {
            out.actionType = FWP_ACTION_BLOCK;
            out.rights &= !FWPS_RIGHT_ACTION_WRITE;
            if super::audit_configured(&box_id) {
                if let Some(path) =
                    icmp_rules::audit_path(is_v6, icmp_type, icmp_code, &remote[..remote_len])
                {
                    let process = unsafe { super::current_process_image_name() };
                    super::record_audit(
                        &box_id,
                        current_pid as u32,
                        &process,
                        &path,
                        audit::AUDIT_RESULT_BLOCKED,
                        rules::RULE_ACCESS_ANY,
                        u32::MAX,
                    );
                }
            }
        }
    }
}

unsafe extern "C" fn notify_fn(
    _notify_type: i32,
    _filter_key: *const flt::GUID,
    _filter: *mut flt::FWPS_FILTER0,
) -> NTSTATUS {
    STATUS_SUCCESS
}

unsafe fn add_wfp_callout_and_filter(
    engine: HANDLE,
    callout_key: &flt::GUID,
    filter_key: &flt::GUID,
    layer: &flt::GUID,
    proto: u8,
    callout_name: *mut u16,
    filter_name: *mut u16,
) -> NTSTATUS {
    let callout = flt::FWPM_CALLOUT0 {
        calloutKey: *callout_key,
        displayData: flt::FWPM_DISPLAY_DATA0 {
            name: callout_name,
            description: null_mut(),
        },
        flags: 0,
        providerKey: null_mut(),
        providerData: flt::FWP_BYTE_BLOB {
            size: 0,
            data: null_mut(),
        },
        applicableLayer: *layer,
        calloutId: 0,
    };
    let status = unsafe { flt::FwpmCalloutAdd0(engine, &callout, null_mut(), null_mut()) };
    if status < 0 {
        return status;
    }
    let mut condition_value = flt::FWP_CONDITION_VALUE0::default();
    condition_value.type_ = FWP_UINT8 as _;
    condition_value.__bindgen_anon_1.uint8 = proto;
    let mut condition = flt::FWPM_FILTER_CONDITION0 {
        fieldKey: CONDITION_IP_PROTOCOL,
        matchType: FWP_MATCH_EQUAL as _,
        conditionValue: condition_value,
    };
    let mut action = flt::FWPM_ACTION0::default();
    action.type_ = FWP_ACTION_CALLOUT_TERMINATING;
    action.__bindgen_anon_1.calloutKey = *callout_key;
    let mut weight = flt::FWP_VALUE0::default();
    weight.type_ = FWP_UINT8 as _;
    weight.__bindgen_anon_1.uint8 = 1;
    let mut filter = flt::FWPM_FILTER0::default();
    filter.filterKey = *filter_key;
    filter.displayData = flt::FWPM_DISPLAY_DATA0 {
        name: filter_name,
        description: null_mut(),
    };
    filter.layerKey = *layer;
    filter.weight = weight;
    filter.numFilterConditions = 1;
    filter.filterCondition = &mut condition;
    filter.action = action;
    unsafe { flt::FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) }
}

unsafe fn unregister_callouts() {
    let key6 = CALLOUT_KEY_V6;
    let _ = unsafe { flt::FwpsCalloutUnregisterByKey0(&key6) };
    let key4 = CALLOUT_KEY_V4;
    let _ = unsafe { flt::FwpsCalloutUnregisterByKey0(&key4) };
    CALLOUT_ID_V4.store(0, Ordering::Release);
    CALLOUT_ID_V6.store(0, Ordering::Release);
}

unsafe fn register_callouts(device: *mut c_void) -> NTSTATUS {
    let callout_v4 = flt::FWPS_CALLOUT0 {
        calloutKey: CALLOUT_KEY_V4,
        flags: 0,
        classifyFn: Some(classify_v4),
        notifyFn: Some(notify_fn),
        flowDeleteFn: None,
    };
    let mut id = 0u32;
    let status = unsafe { flt::FwpsCalloutRegister0(device, &callout_v4, &mut id) };
    if status < 0 {
        return status;
    }
    CALLOUT_ID_V4.store(id, Ordering::Release);
    let callout_v6 = flt::FWPS_CALLOUT0 {
        calloutKey: CALLOUT_KEY_V6,
        flags: 0,
        classifyFn: Some(classify_v6),
        notifyFn: Some(notify_fn),
        flowDeleteFn: None,
    };
    let mut id6 = 0u32;
    let status = unsafe { flt::FwpsCalloutRegister0(device, &callout_v6, &mut id6) };
    if status < 0 {
        unsafe { unregister_callouts() };
        return status;
    }
    CALLOUT_ID_V6.store(id6, Ordering::Release);
    STATUS_SUCCESS
}

unsafe fn install_wfp_filters() -> NTSTATUS {
    let mut session = flt::FWPM_SESSION0::default();
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    let mut engine: HANDLE = null_mut();
    let status = unsafe {
        flt::FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null_mut(), &session, &mut engine)
    };
    if status < 0 {
        return status;
    }
    let status = unsafe {
        add_wfp_callout_and_filter(
            engine,
            &CALLOUT_KEY_V4,
            &FILTER_KEY_V4,
            &LAYER_OUTBOUND_TRANSPORT_V4,
            ICMP_PROTOCOL_V4,
            CALLOUT_NAME_V4.as_ptr() as *mut u16,
            FILTER_NAME_V4.as_ptr() as *mut u16,
        )
    };
    if status < 0 {
        let _ = unsafe { flt::FwpmEngineClose0(engine) };
        return status;
    }
    let status = unsafe {
        add_wfp_callout_and_filter(
            engine,
            &CALLOUT_KEY_V6,
            &FILTER_KEY_V6,
            &LAYER_OUTBOUND_TRANSPORT_V6,
            ICMP_PROTOCOL_V6,
            CALLOUT_NAME_V6.as_ptr() as *mut u16,
            FILTER_NAME_V6.as_ptr() as *mut u16,
        )
    };
    if status < 0 {
        let key = FILTER_KEY_V4;
        let _ = unsafe { flt::FwpmFilterDeleteByKey0(engine, &key) };
        let key = CALLOUT_KEY_V4;
        let _ = unsafe { flt::FwpmCalloutDeleteByKey0(engine, &key) };
        let _ = unsafe { flt::FwpmEngineClose0(engine) };
        return status;
    }
    WFP_ENGINE.store(engine as *mut c_void, Ordering::Release);
    STATUS_SUCCESS
}

unsafe fn uninstall_wfp_filters() {
    let engine = WFP_ENGINE.swap(null_mut(), Ordering::AcqRel) as HANDLE;
    if engine.is_null() {
        return;
    }
    let filter6 = FILTER_KEY_V6;
    let _ = unsafe { flt::FwpmFilterDeleteByKey0(engine, &filter6) };
    let filter4 = FILTER_KEY_V4;
    let _ = unsafe { flt::FwpmFilterDeleteByKey0(engine, &filter4) };
    let callout6 = CALLOUT_KEY_V6;
    let _ = unsafe { flt::FwpmCalloutDeleteByKey0(engine, &callout6) };
    let callout4 = CALLOUT_KEY_V4;
    let _ = unsafe { flt::FwpmCalloutDeleteByKey0(engine, &callout4) };
    let _ = unsafe { flt::FwpmEngineClose0(engine) };
}

unsafe fn unregister_process_notify() {
    if PROCESS_NOTIFY_REGISTERED.swap(false, Ordering::AcqRel) {
        let _ = unsafe { PsSetCreateProcessNotifyRoutineEx(Some(process_notify), 1) };
    }
}

pub unsafe fn register(device: *mut c_void) -> NTSTATUS {
    unsafe {
        ICMP_POLICIES.init();
        ICMP_RULES.init();
        PROCESS_RULES.init();
        PROCESSES.init();
    }
    let status = unsafe { PsSetCreateProcessNotifyRoutineEx(Some(process_notify), 0) };
    if status < 0 {
        return status;
    }
    PROCESS_NOTIFY_REGISTERED.store(true, Ordering::Release);
    unsafe { warm_up_existing_processes() };
    let status = unsafe { register_callouts(device) };
    if status < 0 {
        unsafe { unregister_process_notify() };
        return status;
    }
    let status = unsafe { install_wfp_filters() };
    if status < 0 {
        unsafe {
            unregister_callouts();
            unregister_process_notify();
        }
        return status;
    }
    STATUS_SUCCESS
}

pub unsafe fn unregister() {
    unsafe {
        uninstall_wfp_filters();
        unregister_callouts();
        unregister_process_notify();
        PROCESSES.clear();
        let policies = ICMP_POLICIES.clear();
        drop(policies);
        let icmp_rules = ICMP_RULES.clear();
        drop(icmp_rules);
        let process_rules = PROCESS_RULES.clear();
        drop(process_rules);
    }
}
