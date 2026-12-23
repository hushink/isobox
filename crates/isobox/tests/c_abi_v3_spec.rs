use isobox::audit::AuditResult;
use isobox::audit_log::{AuditLogRecord, AuditLogStore, FileAuditLogStore};
use isobox::c_abi::*;
use isobox::rules::RuleAccess;
use isobox::{BoxId, Policy, Store};
use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::ptr;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-c-abi-v3-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

unsafe fn take_string(value: *mut std::ffi::c_char) -> String {
    assert!(!value.is_null(), "expected allocated string");
    let text = unsafe { CStr::from_ptr(value) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { isobox_string_free(value) };
    text
}

unsafe fn take_error(err: *mut std::ffi::c_char) -> String {
    unsafe { take_string(err) }
}

fn open_root(root: &std::path::Path) -> *mut IsoboxHandle {
    let root = CString::new(root.to_str().unwrap()).unwrap();
    let mut err = ptr::null_mut();
    let handle = unsafe { isobox_open(root.as_ptr(), &mut err) };
    assert!(!handle.is_null(), "isobox_open failed: {}", unsafe {
        take_error(err)
    });
    assert!(err.is_null());
    handle
}

#[test]
fn v3_queries_and_templates_through_c_abi() {
    let tmp = TempRoot::new();
    let store = Store::new(&tmp.0);
    let rec = store.create("Box", &Policy::default()).unwrap();
    let profile = store.layout().profile_dir(&rec.id);
    std::fs::write(profile.join("a.txt"), b"abc").unwrap();
    let virt = store.layout().virtual_dir(&rec.id);
    std::fs::create_dir_all(virt.join("C").join("Temp")).unwrap();
    std::fs::write(virt.join("C").join("Temp").join("v.txt"), b"virt").unwrap();

    let handle = open_root(&tmp.0);
    let id = CString::new(rec.id.as_str()).unwrap();
    let mut err = ptr::null_mut();

    let caps = unsafe { isobox_capabilities_json(handle, &mut err) };
    assert!(err.is_null());
    let caps: serde_json::Value = serde_json::from_str(&unsafe { take_string(caps) }).unwrap();
    assert!(
        caps["features"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "rule-simulation")
    );
    assert_eq!(caps["helper_protocol"], 1);

    let summaries = unsafe { isobox_box_summaries_json(handle, &mut err) };
    let summaries: serde_json::Value =
        serde_json::from_str(&unsafe { take_string(summaries) }).unwrap();
    assert_eq!(summaries[0]["box_id"], rec.id.as_str());
    assert_eq!(summaries[0]["state"], "stopped");

    let meta_json =
        CString::new(r#"{"archived":false,"template_id":"t1","template_version":"1"}"#).unwrap();
    assert_eq!(
        unsafe { isobox_set_box_metadata_json(handle, id.as_ptr(), meta_json.as_ptr(), &mut err) },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    let meta = unsafe { isobox_box_metadata_json(handle, id.as_ptr(), &mut err) };
    let meta: serde_json::Value = serde_json::from_str(&unsafe { take_string(meta) }).unwrap();
    assert_eq!(meta["template_id"], "t1");

    let report = unsafe { isobox_storage_report_json(handle, &mut err) };
    let report: serde_json::Value = serde_json::from_str(&unsafe { take_string(report) }).unwrap();
    assert_eq!(report["boxes"][0]["profile_bytes"], 3);
    assert_eq!(report["boxes"][0]["virtual_bytes"], 4);
    let box_report = unsafe { isobox_box_storage_report_json(handle, id.as_ptr(), &mut err) };
    let box_report: serde_json::Value =
        serde_json::from_str(&unsafe { take_string(box_report) }).unwrap();
    assert_eq!(box_report["total_bytes"], 7);

    let query = CString::new("{}").unwrap();
    let layer = unsafe { isobox_virtual_layer_json(handle, id.as_ptr(), query.as_ptr(), &mut err) };
    let layer: serde_json::Value = serde_json::from_str(&unsafe { take_string(layer) }).unwrap();
    assert_eq!(layer["total"], 1);
    assert_eq!(layer["entries"][0]["host_path"], r"C:\Temp\v.txt");

    let request = CString::new(r#"{"kind":"process","image":"x.exe"}"#).unwrap();
    let decision =
        unsafe { isobox_simulate_rules_json(handle, id.as_ptr(), request.as_ptr(), &mut err) };
    let decision: serde_json::Value =
        serde_json::from_str(&unsafe { take_string(decision) }).unwrap();
    assert_eq!(decision["action"], "unmatched");

    let template = serde_json::json!({
        "id": "t1",
        "version": "1",
        "policy": Policy::default(),
        "rules": {
            "version": 1,
            "rules": {"rules": []},
            "network_rules": {"mode": "extend", "rules": []}
        },
        "estimated_footprint_bytes": 1024,
        "extensions": {}
    });
    let template_c = CString::new(template.to_string()).unwrap();
    assert_eq!(
        unsafe { isobox_save_template_json(handle, template_c.as_ptr(), &mut err) },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    let templates = unsafe { isobox_list_templates_json(handle, &mut err) };
    let templates: serde_json::Value =
        serde_json::from_str(&unsafe { take_string(templates) }).unwrap();
    assert_eq!(templates.as_array().unwrap().len(), 1);
    let t1 = CString::new("t1").unwrap();
    let got = unsafe { isobox_get_template_json(handle, t1.as_ptr(), &mut err) };
    let got: serde_json::Value = serde_json::from_str(&unsafe { take_string(got) }).unwrap();
    assert_eq!(got["version"], "1");
    assert_eq!(
        unsafe { isobox_delete_template(handle, t1.as_ptr(), &mut err) },
        ISOBOX_OK
    );

    let online = CString::new("online").unwrap();
    assert_ne!(
        unsafe { isobox_create_snapshot_online(handle, id.as_ptr(), online.as_ptr(), &mut err) },
        ISOBOX_OK
    );
    assert!(!unsafe { take_error(err) }.is_empty());

    let sessions = unsafe { isobox_list_sessions_json(handle, &mut err) };
    assert_eq!(unsafe { take_string(sessions) }, "[]");
    let processes = unsafe { isobox_list_processes_json(handle, id.as_ptr(), &mut err) };
    assert!(processes.is_null());
    assert!(!unsafe { take_error(err) }.is_empty());

    unsafe { isobox_close(handle) };
}

#[test]
fn v3_archives_audit_rules_and_snapshot_info_through_c_abi() {
    let tmp = TempRoot::new();
    let store = Store::new(&tmp.0);
    let rec = store.create("Arch", &Policy::default()).unwrap();
    let profile = store.layout().profile_dir(&rec.id);
    std::fs::write(profile.join("a.txt"), b"abc").unwrap();
    let log_store = FileAuditLogStore::new(&tmp.0);
    log_store
        .append(
            &rec.id,
            &[AuditLogRecord {
                box_id: rec.id.clone(),
                seq: 1,
                timestamp_ms: 10,
                pid: 42,
                process: "cmd.exe".to_string(),
                path: r"C:\Temp\a.txt".to_string(),
                access: RuleAccess::Write,
                result: AuditResult::Blocked,
                rule_index: Some(0),
                rule_id: Some(7),
                redirect: None,
            }],
        )
        .unwrap();

    let handle = open_root(&tmp.0);
    let id = CString::new(rec.id.as_str()).unwrap();
    let mut err = ptr::null_mut();

    let audit = unsafe { isobox_query_audit_log_json(handle, id.as_ptr(), ptr::null(), &mut err) };
    let audit: serde_json::Value = serde_json::from_str(&unsafe { take_string(audit) }).unwrap();
    assert_eq!(audit["records"][0]["seq"], 1);
    assert_eq!(audit["records"][0]["result"], "blocked");
    let export_dest = tmp.0.join("audit.jsonl");
    let export_dest_c = CString::new(export_dest.to_str().unwrap()).unwrap();
    assert_eq!(
        unsafe {
            isobox_export_audit_log(
                handle,
                id.as_ptr(),
                ptr::null(),
                export_dest_c.as_ptr(),
                &mut err,
            )
        },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    assert!(
        std::fs::read_to_string(&export_dest)
            .unwrap()
            .contains("cmd.exe")
    );

    let pack_path = tmp.0.join("rules.json");
    let pack_path_c = CString::new(pack_path.to_str().unwrap()).unwrap();
    assert_eq!(
        unsafe { isobox_export_rule_pack(handle, id.as_ptr(), pack_path_c.as_ptr(), &mut err) },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    let mode = CString::new("replace").unwrap();
    assert_eq!(
        unsafe {
            isobox_import_rule_pack(
                handle,
                id.as_ptr(),
                pack_path_c.as_ptr(),
                mode.as_ptr(),
                &mut err,
            )
        },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );

    let box_archive = tmp.0.join("box.isobox");
    let box_archive_c = CString::new(box_archive.to_str().unwrap()).unwrap();
    assert_eq!(
        unsafe { isobox_export_box_archive(handle, id.as_ptr(), box_archive_c.as_ptr(), &mut err) },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    assert!(box_archive.is_file());

    let snapshot = CString::new("s1").unwrap();
    assert_eq!(
        unsafe { isobox_create_snapshot(handle, id.as_ptr(), snapshot.as_ptr(), &mut err) },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    let snap_archive = tmp.0.join("s1.isosnap");
    let snap_archive_c = CString::new(snap_archive.to_str().unwrap()).unwrap();
    assert_eq!(
        unsafe {
            isobox_export_snapshot_archive(
                handle,
                id.as_ptr(),
                snapshot.as_ptr(),
                snap_archive_c.as_ptr(),
                &mut err,
            )
        },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    let restored = CString::new("restored").unwrap();
    assert_eq!(
        unsafe {
            isobox_import_snapshot_archive(
                handle,
                id.as_ptr(),
                snap_archive_c.as_ptr(),
                restored.as_ptr(),
                &mut err,
            )
        },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    let info = unsafe { isobox_list_snapshot_info_json(handle, id.as_ptr(), &mut err) };
    let info: serde_json::Value = serde_json::from_str(&unsafe { take_string(info) }).unwrap();
    assert_eq!(info.as_array().unwrap().len(), 2);
    let names: Vec<&str> = info
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"s1"));
    assert!(names.contains(&"restored"));

    unsafe { isobox_close(handle) };
}
