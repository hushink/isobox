//! C ABI wrapper for non-Rust hosts. All strings are UTF-8; returned strings
//! are heap-allocated and must be released with [`isobox_string_free`].
//!
//! Safety contract: every non-NULL pointer must be valid for its documented use;
//! handles must be freed through their matching free/close function and never
//! used afterwards; strings returned by this module must be freed with
//! [`isobox_string_free`]. The matching declarations live in `include/isobox.h`.
#![allow(clippy::missing_safety_doc)]

use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::api::{Isobox, SessionHandle, StartSpec};
use crate::event::Event;
use crate::id::BoxId;
use crate::policy::Policy;

pub const ISOBOX_OK: i32 = 0;
pub const ISOBOX_ERROR: i32 = 1;
pub const ISOBOX_TIMEOUT: i32 = 2;

pub struct IsoboxHandle {
    inner: Isobox,
}

pub struct IsoboxSession {
    pid: u32,
    inner: Mutex<Option<SessionHandle>>,
}

pub struct IsoboxSubscription {
    rx: Mutex<Receiver<Event>>,
}

fn alloc_string(value: &str) -> *mut c_char {
    CString::new(value)
        .unwrap_or_else(|_| {
            CString::new(value.replace('\0', "\\0")).expect("replacement string has no NUL")
        })
        .into_raw()
}

unsafe fn set_error(error: *mut *mut c_char, message: Option<String>) {
    if error.is_null() {
        return;
    }
    unsafe {
        *error = message
            .as_deref()
            .map(alloc_string)
            .unwrap_or(ptr::null_mut());
    }
}

fn ffi_status<F>(error: *mut *mut c_char, f: F) -> i32
where
    F: FnOnce() -> Result<(), String>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => {
            unsafe { set_error(error, None) };
            ISOBOX_OK
        }
        Ok(Err(e)) => {
            unsafe { set_error(error, Some(e)) };
            ISOBOX_ERROR
        }
        Err(_) => {
            unsafe { set_error(error, Some("panic in isobox C ABI".to_owned())) };
            ISOBOX_ERROR
        }
    }
}

fn ffi_ptr<T, F>(error: *mut *mut c_char, f: F) -> *mut T
where
    F: FnOnce() -> Result<*mut T, String>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(value)) => {
            unsafe { set_error(error, None) };
            value
        }
        Ok(Err(e)) => {
            unsafe { set_error(error, Some(e)) };
            ptr::null_mut()
        }
        Err(_) => {
            unsafe { set_error(error, Some("panic in isobox C ABI".to_owned())) };
            ptr::null_mut()
        }
    }
}

unsafe fn c_str<'a>(value: *const c_char, name: &str) -> Result<&'a str, String> {
    if value.is_null() {
        return Err(format!("{name} must not be null"));
    }
    unsafe { CStr::from_ptr(value) }
        .to_str()
        .map_err(|_| format!("{name} must be valid UTF-8"))
}

unsafe fn c_str_optional<'a>(value: *const c_char, name: &str) -> Result<Option<&'a str>, String> {
    if value.is_null() {
        return Ok(None);
    }
    unsafe { c_str(value, name) }.map(Some)
}

unsafe fn write_out_string(out: *mut *mut c_char, value: Option<&str>) {
    if out.is_null() {
        return;
    }
    unsafe {
        *out = value.map(alloc_string).unwrap_or(ptr::null_mut());
    }
}

unsafe fn handle_ref<'a>(handle: *const IsoboxHandle) -> Result<&'a Isobox, String> {
    if handle.is_null() {
        return Err("Isobox handle is null".to_owned());
    }
    Ok(unsafe { &(*handle).inner })
}

unsafe fn session_ref<'a>(session: *const IsoboxSession) -> Result<&'a IsoboxSession, String> {
    if session.is_null() {
        return Err("Isobox session handle is null".to_owned());
    }
    Ok(unsafe { &*session })
}

unsafe fn parse_box_id(box_id: *const c_char) -> Result<BoxId, String> {
    let raw = unsafe { c_str(box_id, "box_id") }?;
    BoxId::parse(raw).map_err(|e| e.to_string())
}

unsafe fn parse_policy_optional(policy_toml: *const c_char) -> Result<Policy, String> {
    match unsafe { c_str_optional(policy_toml, "policy_toml") }? {
        None => Ok(Policy::default()),
        Some(raw) => toml::from_str(raw).map_err(|e| format!("invalid policy: {e}")),
    }
}

unsafe fn parse_policy_required(policy_toml: *const c_char) -> Result<Policy, String> {
    let raw = unsafe { c_str(policy_toml, "policy_toml") }?;
    toml::from_str(raw).map_err(|e| format!("invalid policy: {e}"))
}

fn json_ptr<T: Serialize>(value: &T) -> Result<*mut c_char, String> {
    serde_json::to_string(value)
        .map(|text| alloc_string(&text))
        .map_err(|e| e.to_string())
}

unsafe fn parse_json_required<T: DeserializeOwned>(
    value: *const c_char,
    name: &str,
) -> Result<T, String> {
    let raw = unsafe { c_str(value, name) }?;
    serde_json::from_str(raw).map_err(|e| format!("invalid {name} json: {e}"))
}

unsafe fn parse_json_optional<T: DeserializeOwned + Default>(
    value: *const c_char,
    name: &str,
) -> Result<T, String> {
    match unsafe { c_str_optional(value, name) }? {
        None => Ok(T::default()),
        Some(raw) => serde_json::from_str(raw).map_err(|e| format!("invalid {name} json: {e}")),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_open(
    root_utf8: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut IsoboxHandle {
    ffi_ptr(error_message, || {
        let root = unsafe { c_str(root_utf8, "root_utf8") }?;
        let inner = Isobox::new(root).map_err(|e| e.to_string())?;
        Ok(Box::into_raw(Box::new(IsoboxHandle { inner })))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_open_default(error_message: *mut *mut c_char) -> *mut IsoboxHandle {
    ffi_ptr(error_message, || {
        let inner = Isobox::open_default().map_err(|e| e.to_string())?;
        Ok(Box::into_raw(Box::new(IsoboxHandle { inner })))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_close(handle: *mut IsoboxHandle) {
    if !handle.is_null() {
        unsafe { drop(Box::from_raw(handle)) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_capabilities_json(
    handle: *const IsoboxHandle,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        json_ptr(&api.capabilities())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_box_summaries_json(
    handle: *const IsoboxHandle,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let items = api.list_box_summaries().map_err(|e| e.to_string())?;
        json_ptr(&items)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_box_metadata_json(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let meta = api.box_metadata(&id).map_err(|e| e.to_string())?;
        json_ptr(&meta)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_set_box_metadata_json(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    metadata_json: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let meta: crate::persistence::BoxMetadata =
            unsafe { parse_json_required(metadata_json, "metadata") }?;
        api.set_box_metadata(&id, &meta).map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_box_storage_report_json(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let report = api.box_storage_report(&id).map_err(|e| e.to_string())?;
        json_ptr(&report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_storage_report_json(
    handle: *const IsoboxHandle,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let report = api.storage_report().map_err(|e| e.to_string())?;
        json_ptr(&report)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_virtual_layer_json(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    query_json_or_null: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let query: crate::virtual_layer::VirtualLayerQuery =
            unsafe { parse_json_optional(query_json_or_null, "query") }?;
        let page = api.virtual_layer(&id, &query).map_err(|e| e.to_string())?;
        json_ptr(&page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_list_snapshot_info_json(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let info = api.list_snapshot_info(&id).map_err(|e| e.to_string())?;
        json_ptr(&info)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_list_sessions_json(
    handle: *const IsoboxHandle,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        json_ptr(&api.list_sessions())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_list_processes_json(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let items = api.list_processes(&id).map_err(|e| e.to_string())?;
        json_ptr(&items)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_list_connections_json(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let items = api.list_connections(&id).map_err(|e| e.to_string())?;
        json_ptr(&items)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_query_audit_log_json(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    query_json_or_null: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let query: crate::audit_log::AuditLogQuery =
            unsafe { parse_json_optional(query_json_or_null, "query") }?;
        let page = api
            .query_audit_log(&id, &query)
            .map_err(|e| e.to_string())?;
        json_ptr(&page)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_sync_audit_json(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let outcome = api.sync_audit(&id).map_err(|e| e.to_string())?;
        json_ptr(&outcome)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_export_audit_log(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    query_json_or_null: *const c_char,
    dest_utf8: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let query: crate::audit_log::AuditLogQuery =
            unsafe { parse_json_optional(query_json_or_null, "query") }?;
        let dest = unsafe { c_str(dest_utf8, "dest_utf8") }?;
        api.export_audit_log(&id, &query, Path::new(dest))
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_simulate_rules_json(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    request_json: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let request: crate::rule_sim::SimulationRequest =
            unsafe { parse_json_required(request_json, "request") }?;
        let decision = api
            .simulate_rules(&id, &request)
            .map_err(|e| e.to_string())?;
        json_ptr(&decision)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_export_rule_pack(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    dest_utf8: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let dest = unsafe { c_str(dest_utf8, "dest_utf8") }?;
        api.export_rule_pack(&id, Path::new(dest))
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_import_rule_pack(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    source_utf8: *const c_char,
    mode_utf8: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let source = unsafe { c_str(source_utf8, "source_utf8") }?;
        let mode = match unsafe { c_str(mode_utf8, "mode_utf8") }? {
            "replace" => crate::rule_pack::RulePackImportMode::Replace,
            "merge" => crate::rule_pack::RulePackImportMode::Merge,
            other => return Err(format!("unknown rule pack mode {other:?}")),
        };
        api.import_rule_pack(&id, Path::new(source), mode)
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_export_box_archive(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    dest_utf8: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let dest = unsafe { c_str(dest_utf8, "dest_utf8") }?;
        api.export_box_archive(&id, Path::new(dest))
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_import_box_archive(
    handle: *mut IsoboxHandle,
    archive_utf8: *const c_char,
    display_name_or_null: *const c_char,
    out_box_id: *mut *mut c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    unsafe { write_out_string(out_box_id, None) };
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let archive = unsafe { c_str(archive_utf8, "archive_utf8") }?;
        let display_name = unsafe { c_str_optional(display_name_or_null, "display_name_or_null") }?;
        let rec = api
            .import_box_archive(Path::new(archive), display_name)
            .map_err(|e| e.to_string())?;
        unsafe { write_out_string(out_box_id, Some(rec.id.as_str())) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_create_snapshot_online(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    name: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let name = unsafe { c_str(name, "name") }?;
        api.create_snapshot_online(&id, name)
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_export_snapshot_archive(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    name: *const c_char,
    dest_utf8: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let name = unsafe { c_str(name, "name") }?;
        let dest = unsafe { c_str(dest_utf8, "dest_utf8") }?;
        api.export_snapshot_archive(&id, name, Path::new(dest))
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_import_snapshot_archive(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    archive_utf8: *const c_char,
    name: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let archive = unsafe { c_str(archive_utf8, "archive_utf8") }?;
        let name = unsafe { c_str(name, "name") }?;
        api.import_snapshot_archive(&id, Path::new(archive), name)
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_list_templates_json(
    handle: *const IsoboxHandle,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let items = api.list_templates().map_err(|e| e.to_string())?;
        json_ptr(&items)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_get_template_json(
    handle: *const IsoboxHandle,
    template_id: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { c_str(template_id, "template_id") }?;
        let template = api.get_template(id).map_err(|e| e.to_string())?;
        json_ptr(&template)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_save_template_json(
    handle: *mut IsoboxHandle,
    template_json: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let template: crate::template::BoxTemplate =
            unsafe { parse_json_required(template_json, "template") }?;
        api.save_template(&template).map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_delete_template(
    handle: *mut IsoboxHandle,
    template_id: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { c_str(template_id, "template_id") }?;
        api.delete_template(id).map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_apply_template_to_box(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    template_id: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let template_id = unsafe { c_str(template_id, "template_id") }?;
        api.apply_template_to_box(&id, template_id)
            .map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_reset_box_to_template(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        api.reset_box_to_template(&id).map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_create_box_from_template(
    handle: *mut IsoboxHandle,
    display_name: *const c_char,
    template_id: *const c_char,
    out_box_id: *mut *mut c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    unsafe { write_out_string(out_box_id, None) };
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let display_name = unsafe { c_str(display_name, "display_name") }?;
        let template_id = unsafe { c_str(template_id, "template_id") }?;
        let rec = api
            .create_box_from_template(display_name, template_id)
            .map_err(|e| e.to_string())?;
        unsafe { write_out_string(out_box_id, Some(rec.id.as_str())) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_string_free(value: *mut c_char) {
    if !value.is_null() {
        unsafe { drop(CString::from_raw(value)) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_list_boxes_json(
    handle: *const IsoboxHandle,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let boxes = api.list_boxes().map_err(|e| e.to_string())?;
        json_ptr(&boxes)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_get_box_json(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let rec = api.get_box(&id).map_err(|e| e.to_string())?;
        json_ptr(&rec)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_create_box(
    handle: *mut IsoboxHandle,
    display_name: *const c_char,
    policy_toml: *const c_char,
    out_box_id: *mut *mut c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    unsafe { write_out_string(out_box_id, None) };
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let display_name = unsafe { c_str(display_name, "display_name") }?;
        let policy = unsafe { parse_policy_optional(policy_toml) }?;
        let rec = api
            .create_box(display_name, &policy)
            .map_err(|e| e.to_string())?;
        unsafe { write_out_string(out_box_id, Some(rec.id.as_str())) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_delete_box(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        api.delete_box(&id).map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_save_policy(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    policy_toml: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let policy = unsafe { parse_policy_required(policy_toml) }?;
        api.save_policy(&id, &policy).map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_list_snapshots_json(
    handle: *const IsoboxHandle,
    box_id: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut c_char {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let snapshots = api.list_snapshots(&id).map_err(|e| e.to_string())?;
        json_ptr(&snapshots)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_create_snapshot(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    name: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let name = unsafe { c_str(name, "name") }?;
        api.create_snapshot(&id, name).map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_delete_snapshot(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    name: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let name = unsafe { c_str(name, "name") }?;
        api.delete_snapshot(&id, name).map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_restore_snapshot(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    name: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let name = unsafe { c_str(name, "name") }?;
        api.restore_snapshot(&id, name).map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_reset_data(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        api.reset_data(&id).map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_export(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    rel_path_utf8: *const c_char,
    host_dest_utf8: *const c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let rel = unsafe { c_str(rel_path_utf8, "rel_path_utf8") }?;
        let dest = unsafe { c_str(host_dest_utf8, "host_dest_utf8") }?;
        api.export(&id, Path::new(rel), Path::new(dest))
            .map_err(|e| e.to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_start_session(
    handle: *mut IsoboxHandle,
    box_id: *const c_char,
    exe_path_utf8: *const c_char,
    args_or_null: *const c_char,
    cwd_utf8_or_null: *const c_char,
    error_message: *mut *mut c_char,
) -> *mut IsoboxSession {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let id = unsafe { parse_box_id(box_id) }?;
        let exe = unsafe { c_str(exe_path_utf8, "exe_path_utf8") }?;
        let args = unsafe { c_str_optional(args_or_null, "args_or_null") }?.unwrap_or("");
        let cwd = unsafe { c_str_optional(cwd_utf8_or_null, "cwd_utf8_or_null") }?;
        let mut spec = StartSpec::new(PathBuf::from(exe)).args(args);
        if let Some(cwd) = cwd {
            spec = spec.cwd(PathBuf::from(cwd));
        }
        let session = api.start_session(&id, &spec).map_err(|e| e.to_string())?;
        let pid = session.pid();
        Ok(Box::into_raw(Box::new(IsoboxSession {
            pid,
            inner: Mutex::new(Some(session)),
        })))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_session_pid(session: *const IsoboxSession) -> u32 {
    if session.is_null() {
        0
    } else {
        unsafe { (*session).pid }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_session_stop(
    session: *mut IsoboxSession,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let session = unsafe { session_ref(session) }?;
        let guard = session
            .inner
            .lock()
            .map_err(|_| "session state lock poisoned".to_owned())?;
        if let Some(handle) = guard.as_ref() {
            handle.stop().map_err(|e| e.to_string())?;
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_session_wait(
    session: *mut IsoboxSession,
    error_message: *mut *mut c_char,
) -> i32 {
    ffi_status(error_message, || {
        let session = unsafe { session_ref(session) }?;
        let handle = {
            let mut guard = session
                .inner
                .lock()
                .map_err(|_| "session state lock poisoned".to_owned())?;
            guard.take()
        };
        if let Some(handle) = handle {
            handle.wait();
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_session_free(session: *mut IsoboxSession) {
    if !session.is_null() {
        unsafe { drop(Box::from_raw(session)) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_subscribe(
    handle: *mut IsoboxHandle,
    error_message: *mut *mut c_char,
) -> *mut IsoboxSubscription {
    ffi_ptr(error_message, || {
        let api = unsafe { handle_ref(handle) }?;
        let rx = api.subscribe();
        Ok(Box::into_raw(Box::new(IsoboxSubscription {
            rx: Mutex::new(rx),
        })))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_subscription_next_json(
    subscription: *mut IsoboxSubscription,
    timeout_ms: i32,
    out_json: *mut *mut c_char,
    error_message: *mut *mut c_char,
) -> i32 {
    unsafe { write_out_string(out_json, None) };
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Option<String>, String> {
        if subscription.is_null() {
            return Err("IsoboxSubscription is null".to_owned());
        }
        let subscription = unsafe { &*subscription };
        let guard = subscription
            .rx
            .lock()
            .map_err(|_| "subscription lock poisoned".to_owned())?;
        let event = if timeout_ms < 0 {
            guard
                .recv()
                .map_err(|_| "subscription disconnected".to_owned())?
        } else {
            match guard.recv_timeout(Duration::from_millis(timeout_ms as u64)) {
                Ok(event) => event,
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("subscription disconnected".to_owned());
                }
            }
        };
        serde_json::to_string(&event)
            .map(Some)
            .map_err(|e| e.to_string())
    }));
    match result {
        Ok(Ok(Some(text))) => {
            unsafe {
                write_out_string(out_json, Some(&text));
                set_error(error_message, None);
            }
            ISOBOX_OK
        }
        Ok(Ok(None)) => {
            unsafe { set_error(error_message, None) };
            ISOBOX_TIMEOUT
        }
        Ok(Err(e)) => {
            unsafe { set_error(error_message, Some(e)) };
            ISOBOX_ERROR
        }
        Err(_) => {
            unsafe { set_error(error_message, Some("panic in isobox C ABI".to_owned())) };
            ISOBOX_ERROR
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn isobox_subscription_free(subscription: *mut IsoboxSubscription) {
    if !subscription.is_null() {
        unsafe { drop(Box::from_raw(subscription)) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::{HelperClient, HelperCommand, HelperError};
    use crate::policy::{NetworkMode, NetworkPolicy};
    use crate::store::Store;
    use std::sync::{Arc, Mutex as StdMutex};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("isobox-c-abi-unit-{}", BoxId::generate()));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Clone, Default)]
    struct FakeHelper {
        commands: Arc<StdMutex<Vec<HelperCommand>>>,
    }

    impl HelperClient for FakeHelper {
        fn execute(&self, command: HelperCommand) -> Result<(), HelperError> {
            self.commands.lock().unwrap().push(command);
            Ok(())
        }
    }

    unsafe fn take_owned(value: *mut c_char) -> String {
        assert!(!value.is_null());
        let text = unsafe { CStr::from_ptr(value) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { isobox_string_free(value) };
        text
    }

    fn fake_handle(root: &Path) -> (*mut IsoboxHandle, FakeHelper) {
        let fake = FakeHelper::default();
        let inner = Isobox::with_helper(root, Arc::new(fake.clone()));
        (Box::into_raw(Box::new(IsoboxHandle { inner })), fake)
    }

    #[test]
    fn create_save_delete_and_events_through_c_abi() {
        let dir = TempDir::new();
        let (handle, fake) = fake_handle(&dir.0);
        let mut err = ptr::null_mut();
        let sub = unsafe { isobox_subscribe(handle, &mut err) };
        assert!(!sub.is_null());
        assert!(err.is_null());

        let name = CString::new("Box").unwrap();
        let mut out_id = ptr::null_mut();
        let status =
            unsafe { isobox_create_box(handle, name.as_ptr(), ptr::null(), &mut out_id, &mut err) };
        assert_eq!(status, ISOBOX_OK, "{}", unsafe { take_owned(err) });
        assert!(err.is_null());
        let id_text = unsafe { take_owned(out_id) };
        let id = BoxId::parse(&id_text).unwrap();

        let mut out_event = ptr::null_mut();
        let mut err = ptr::null_mut();
        let status = unsafe { isobox_subscription_next_json(sub, 1000, &mut out_event, &mut err) };
        assert_eq!(status, ISOBOX_OK);
        let event: serde_json::Value =
            serde_json::from_str(&unsafe { take_owned(out_event) }).unwrap();
        assert_eq!(event["kind"]["type"], "box-created");
        assert_eq!(event["kind"]["box_id"], id_text);

        let id_c = CString::new(id_text.as_str()).unwrap();
        let listed = unsafe { isobox_list_boxes_json(handle, &mut err) };
        let listed: serde_json::Value =
            serde_json::from_str(&unsafe { take_owned(listed) }).unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["id"], id_text);
        let got = unsafe { isobox_get_box_json(handle, id_c.as_ptr(), &mut err) };
        let got: serde_json::Value = serde_json::from_str(&unsafe { take_owned(got) }).unwrap();
        assert_eq!(got["display_name"], "Box");

        let policy = Policy {
            network: NetworkPolicy {
                mode: NetworkMode::DenyAll,
                ..NetworkPolicy::default()
            },
            ..Policy::default()
        };
        let policy_toml = CString::new(toml::to_string(&policy).unwrap()).unwrap();
        let status =
            unsafe { isobox_save_policy(handle, id_c.as_ptr(), policy_toml.as_ptr(), &mut err) };
        assert_eq!(status, ISOBOX_OK, "{}", unsafe { take_owned(err) });
        assert_eq!(Store::new(&dir.0).get(&id).unwrap().policy, policy);
        let mut out_event = ptr::null_mut();
        let status = unsafe { isobox_subscription_next_json(sub, 1000, &mut out_event, &mut err) };
        assert_eq!(status, ISOBOX_OK);
        let event: serde_json::Value =
            serde_json::from_str(&unsafe { take_owned(out_event) }).unwrap();
        assert_eq!(event["kind"]["type"], "policy-changed");

        let status = unsafe { isobox_delete_box(handle, id_c.as_ptr(), &mut err) };
        assert_eq!(status, ISOBOX_OK, "{}", unsafe { take_owned(err) });
        assert!(Store::new(&dir.0).get(&id).is_err());
        let mut out_event = ptr::null_mut();
        let status = unsafe { isobox_subscription_next_json(sub, 1000, &mut out_event, &mut err) };
        assert_eq!(status, ISOBOX_OK);
        let event: serde_json::Value =
            serde_json::from_str(&unsafe { take_owned(out_event) }).unwrap();
        assert_eq!(event["kind"]["type"], "box-deleted");
        assert!(
            fake.commands
                .lock()
                .unwrap()
                .iter()
                .any(|c| matches!(c, HelperCommand::DeleteBox { .. }))
        );

        unsafe { isobox_close(handle) };
        // Dropping the handle disconnects the subscription channel.
        let mut out_event = ptr::null_mut();
        let status = unsafe { isobox_subscription_next_json(sub, 0, &mut out_event, &mut err) };
        assert_eq!(status, ISOBOX_ERROR);
        assert!(out_event.is_null());
        assert!(unsafe { take_owned(err) }.contains("disconnected"));
        unsafe { isobox_subscription_free(sub) };
    }

    #[test]
    fn start_session_failure_is_reported_through_c_abi() {
        let dir = TempDir::new();
        let (handle, _fake) = fake_handle(&dir.0);
        let name = CString::new("Session").unwrap();
        let mut out_id = ptr::null_mut();
        let mut err = ptr::null_mut();
        let status =
            unsafe { isobox_create_box(handle, name.as_ptr(), ptr::null(), &mut out_id, &mut err) };
        assert_eq!(status, ISOBOX_OK, "{}", unsafe { take_owned(err) });
        let id_text = unsafe { take_owned(out_id) };
        let id_c = CString::new(id_text).unwrap();
        let exe = CString::new(r"C:\Windows\System32\cmd.exe").unwrap();
        let args = CString::new("/C exit 0").unwrap();
        let mut err = ptr::null_mut();
        let session = unsafe {
            isobox_start_session(
                handle,
                id_c.as_ptr(),
                exe.as_ptr(),
                args.as_ptr(),
                ptr::null(),
                &mut err,
            )
        };
        assert!(session.is_null(), "fake box has no real Windows account");
        assert!(!err.is_null());
        assert!(!unsafe { take_owned(err) }.is_empty());

        let mut err = ptr::null_mut();
        assert_eq!(
            unsafe { isobox_session_stop(ptr::null_mut(), &mut err) },
            ISOBOX_ERROR
        );
        assert!(!unsafe { take_owned(err) }.is_empty());
        let mut err = ptr::null_mut();
        assert_eq!(
            unsafe { isobox_session_wait(ptr::null_mut(), &mut err) },
            ISOBOX_ERROR
        );
        assert!(!unsafe { take_owned(err) }.is_empty());
        assert_eq!(unsafe { isobox_session_pid(ptr::null()) }, 0);
        unsafe { isobox_close(handle) };
    }
}
