#![no_std]

extern crate alloc;
#[cfg(not(test))]
extern crate wdk_panic;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{addr_of, null_mut};
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use isobox_driver_core::{precreate, sid, virt, wire};
use wdk_alloc::WdkAllocator;
use wdk_sys::ntddk::{
    ExFreePool, IoCreateSymbolicLink, IoDeleteDevice, IoDeleteSymbolicLink, IoGetCurrentProcess,
    KeAcquireSpinLockRaiseToDpc, KeGetCurrentIrql, KeInitializeSpinLock, KeReleaseSpinLock,
    PsDereferencePrimaryToken, PsReferencePrimaryToken, SeQueryInformationToken,
};
use wdk_sys::{
    DRIVER_OBJECT, IO_NO_INCREMENT, IRP_MJ_CLEANUP, IRP_MJ_CLOSE, IRP_MJ_CREATE,
    IRP_MJ_DEVICE_CONTROL, KSPIN_LOCK, NTSTATUS, PCUNICODE_STRING, PIRP, PVOID,
    STATUS_ACCESS_DENIED, STATUS_FILE_IS_A_DIRECTORY, STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_PARAMETER, STATUS_NAME_TOO_LONG, STATUS_NOT_A_DIRECTORY,
    STATUS_NO_SUCH_FILE, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_REPARSE, STATUS_SUCCESS, STATUS_UNSUCCESSFUL, TOKEN_USER,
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

#[global_allocator]
static GLOBAL_ALLOCATOR: WdkAllocator = WdkAllocator;

const IOCTL_SET_BOX_POLICY: u32 = 0x0022_A004;
const IOCTL_REMOVE_BOX: u32 = 0x0022_A008;
const FLT_FILE_NAME_NORMALIZED: u32 = 0x0000_0001;
const FLT_FILE_NAME_OPENED: u32 = 0x0000_0002;
const FLT_FILE_NAME_QUERY_DEFAULT: u32 = 0x0000_0100;
const IRP_MJ_OPERATION_END: u8 = 0x80;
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
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

// Compile-time contract with crates/isobox/src/driver.rs.
const _: () = assert!(IOCTL_SET_BOX_POLICY == ctl_code(0x22, 0x801, 0, 2));
const _: () = assert!(IOCTL_REMOVE_BOX == ctl_code(0x22, 0x802, 0, 2));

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

const ISOBOX_DEVICE_CLASS_GUID: flt::GUID = flt::GUID {
    Data1: 0x7c3e_2f10,
    Data2: 0x5b4a,
    Data3: 0x4c8d,
    Data4: [0x9e, 0x21, 0x3a, 0xb4, 0x5c, 0x6d, 0x7e, 0x8f],
};

unsafe extern "C" {
    fn IoCompleteRequest(irp: PIRP, priority_boost: wdk_sys::CCHAR);
}

static FILTER: AtomicPtr<flt::_FLT_FILTER> = AtomicPtr::new(null_mut());
static CONTROL_DEVICE: AtomicPtr<flt::_DEVICE_OBJECT> = AtomicPtr::new(null_mut());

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
    box_dir: Vec<u16>,
    box_dir_dos: Vec<u16>,
    profile_dir: Vec<u16>,
    profile_dir_dos: Vec<u16>,
    virtual_root: Vec<u16>,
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

struct SyncWrapper<T>(T);
// SAFETY: only immutable WDK registration tables are stored in this wrapper.
unsafe impl<T> Sync for SyncWrapper<T> {}

static CALLBACKS: SyncWrapper<[flt::FLT_OPERATION_REGISTRATION; 2]> = SyncWrapper([
    flt::FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_CREATE as u8,
        Flags: 0,
        PreOperation: Some(isobox_pre_create),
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
    GenerateFileNameCallback: None,
    NormalizeNameComponentCallback: None,
    NormalizeContextCleanupCallback: None,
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

fn wire_units(bytes: &[u8]) -> Option<Vec<u16>> {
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
        box_dir,
        box_dir_dos: box_dir_units,
        profile_dir,
        profile_dir_dos: profile_units,
        virtual_root,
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

unsafe fn handle_remove_box(buf: &[u8]) -> NTSTATUS {
    let Some(box_id) = wire::parse_remove_box(buf) else {
        return STATUS_INVALID_PARAMETER;
    };
    let old = POLICIES.remove_by_box_id(box_id);
    drop(old);
    STATUS_SUCCESS
}

unsafe fn current_process_sid(out: &mut [u8; sid::SID_MAX_BYTES]) -> Option<usize> {
    let process = IoGetCurrentProcess();
    if process.is_null() {
        return None;
    }
    let token = PsReferencePrimaryToken(process);
    if token.is_null() {
        return None;
    }
    let mut info: PVOID = null_mut();
    // TokenUser = 1.
    let status = SeQueryInformationToken(token, 1, &mut info);
    PsDereferencePrimaryToken(token);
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

unsafe fn flt_create(
    instance: flt::PFLT_INSTANCE,
    path: &[u16],
    desired_access: u32,
    create_disposition: u32,
    create_options: u32,
    file_attributes: u32,
) -> Result<flt::HANDLE, NTSTATUS> {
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
    let status = unsafe {
        flt::FltCreateFileEx2(
            filter,
            instance,
            &mut handle,
            null_mut(),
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
    Ok(handle)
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
    if (unsafe { (*iopb).OperationFlags } & SL_OPEN_TARGET_DIRECTORY) != 0 {
        return unsafe { deny_pre_create(data) };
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
    let volume = resolved.volume;
    let host_path: &[u16] = &resolved.nt_path;
    let route = virt::route_path(&cfg, &resolved.dos_path, access);
    let instance = if flt_objects.is_null() {
        null_mut()
    } else {
        unsafe { (*flt_objects).Instance }
    };

    match route {
        virt::Route::Host | virt::Route::Box => no_callback,
        virt::Route::VirtualWrite => {
            let Some(mut vpath) =
                (unsafe { build_virt_path(policy, volume.drive, &volume.nt_name, host_path, false) })
            else {
                return unsafe { deny_pre_create(data) };
            };
            if unsafe { ensure_parent_dirs(&policy.box_dir, &vpath) } < 0 {
                return unsafe { deny_pre_create(data) };
            }
            unsafe { redirect_create(data, &mut vpath) }
                .unwrap_or_else(|| unsafe { deny_pre_create(data) })
        }
        virt::Route::VirtualDelete => {
            let create_options = options & 0x00FF_FFFF;
            if create_options & FILE_DIRECTORY_FILE != 0 || instance.is_null() {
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
            if virtual_kind == Some(true) || host_kind == Some(true) {
                return unsafe { deny_pre_create(data) };
            }
            let virtual_exists = virtual_kind.is_some();
            let host_exists = host_kind.is_some();
            if !virtual_exists && !host_exists {
                return unsafe { complete_status(data, STATUS_OBJECT_NAME_NOT_FOUND) };
            }
            if host_exists {
                let Some(tpath) = (unsafe {
                    build_virt_path(policy, volume.drive, &volume.nt_name, host_path, true)
                }) else {
                    return unsafe { deny_pre_create(data) };
                };
                if unsafe { ensure_parent_dirs(&policy.box_dir, &tpath) } < 0 {
                    return unsafe { deny_pre_create(data) };
                }
                if unsafe { ensure_file(null_mut(), &tpath) } < 0 {
                    return unsafe { deny_pre_create(data) };
                }
            }
            if unsafe { ensure_parent_dirs(&policy.box_dir, &vpath) } < 0 {
                return unsafe { deny_pre_create(data) };
            }
            if unsafe { ensure_file(null_mut(), &vpath) } < 0 {
                return unsafe { deny_pre_create(data) };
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
            match unsafe { probe_kind(null_mut(), &vpath) } {
                Ok(Some(is_dir)) => {
                    if is_dir {
                        if instance.is_null() {
                            return unsafe { deny_pre_create(data) };
                        }
                        match unsafe { probe_kind(instance, host_path) } {
                            Ok(Some(true)) => no_callback,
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
                    let Some(tpath) = (unsafe {
                        build_virt_path(policy, volume.drive, &volume.nt_name, host_path, true)
                    }) else {
                        return unsafe { deny_pre_create(data) };
                    };
                    match unsafe { probe_kind(null_mut(), &tpath) } {
                        Ok(Some(_)) => {
                            unsafe { complete_status(data, STATUS_OBJECT_NAME_NOT_FOUND) }
                        }
                        Ok(None) => no_callback,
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

unsafe extern "C" fn isobox_unload(_flags: flt::FLT_FILTER_UNLOAD_FLAGS) -> flt::NTSTATUS {
    unsafe {
        unregister_filter();
        delete_control_device();
        let policies = POLICIES.clear();
        drop(policies);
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

unsafe extern "C" fn dispatch_device_control(
    _device: *mut wdk_sys::_DEVICE_OBJECT,
    irp: PIRP,
) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let status = unsafe {
        let stack = current_stack_location(irp);
        let buffer = (*irp).AssociatedIrp.SystemBuffer as *const u8;
        if stack.is_null() {
            STATUS_INVALID_PARAMETER
        } else {
            let ioctl = (*stack).Parameters.DeviceIoControl.IoControlCode;
            let input_len = (*stack).Parameters.DeviceIoControl.InputBufferLength;
            if buffer.is_null() || input_len == 0 {
                STATUS_INVALID_PARAMETER
            } else {
                let input = core::slice::from_raw_parts(buffer, input_len as usize);
                match ioctl {
                    IOCTL_SET_BOX_POLICY => handle_set_box_policy(input),
                    IOCTL_REMOVE_BOX => handle_remove_box(input),
                    _ => STATUS_INVALID_DEVICE_REQUEST,
                }
            }
        }
    };
    unsafe {
        (*irp).IoStatus.__bindgen_anon_1.Status = status;
        (*irp).IoStatus.Information = 0;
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
        let status = flt::FltStartFiltering(filter);
        if status < 0 {
            delete_control_device();
            unregister_filter();
            return status;
        }
    }
    STATUS_SUCCESS
}
