use isobox::c_abi::*;
use isobox::{BoxId, Policy, Store};
use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::ptr;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-c-abi-{}", BoxId::generate()));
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
fn open_list_get_and_error_reporting() {
    let tmp = TempRoot::new();
    let handle = open_root(&tmp.0);
    let mut err = ptr::null_mut();

    let empty = unsafe { isobox_list_boxes_json(handle, &mut err) };
    assert!(err.is_null());
    assert_eq!(unsafe { take_string(empty) }, "[]");

    let store = Store::new(&tmp.0);
    let rec = store.create("Seed", &Policy::default()).unwrap();
    let listed = unsafe { isobox_list_boxes_json(handle, &mut err) };
    assert!(err.is_null());
    let listed: serde_json::Value = serde_json::from_str(&unsafe { take_string(listed) }).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["id"], rec.id.as_str());
    assert_eq!(listed[0]["display_name"], "Seed");

    let id = CString::new(rec.id.as_str()).unwrap();
    let got = unsafe { isobox_get_box_json(handle, id.as_ptr(), &mut err) };
    assert!(err.is_null());
    let got: serde_json::Value = serde_json::from_str(&unsafe { take_string(got) }).unwrap();
    assert_eq!(got["id"], rec.id.as_str());
    assert_eq!(got["policy"]["auto_read_only_exe_dir"], true);

    let missing = CString::new("ibx_000000000000").unwrap();
    let absent = unsafe { isobox_get_box_json(handle, missing.as_ptr(), &mut err) };
    assert!(absent.is_null());
    assert!(!err.is_null());
    let message = unsafe { take_error(err) };
    assert!(message.contains("not found"), "{message}");

    unsafe { isobox_close(handle) };
}

#[test]
fn invalid_arguments_and_missing_boxes_are_reported() {
    let tmp = TempRoot::new();
    let mut err = ptr::null_mut();
    let no_handle = unsafe { isobox_open(ptr::null(), &mut err) };
    assert!(no_handle.is_null());
    assert!(!err.is_null());
    assert!(!unsafe { take_error(err) }.is_empty());

    let handle = open_root(&tmp.0);
    let name = CString::new("Bad").unwrap();
    let bad_policy = CString::new("bogus = 1").unwrap();
    let mut out_id = ptr::null_mut();
    let mut err = ptr::null_mut();
    let status = unsafe {
        isobox_create_box(
            handle,
            name.as_ptr(),
            bad_policy.as_ptr(),
            &mut out_id,
            &mut err,
        )
    };
    assert_ne!(status, ISOBOX_OK);
    assert!(out_id.is_null());
    assert!(!err.is_null());
    assert!(unsafe { take_error(err) }.contains("invalid policy"));
    assert!(Store::new(&tmp.0).list().unwrap().is_empty());

    let bad_utf8 = CString::new(vec![0xff]).unwrap();
    let mut err = ptr::null_mut();
    let snapshots = unsafe { isobox_list_snapshots_json(handle, bad_utf8.as_ptr(), &mut err) };
    assert!(snapshots.is_null());
    assert!(!err.is_null());
    assert!(!unsafe { take_error(err) }.is_empty());

    let missing = CString::new("ibx_000000000000").unwrap();
    let mut err = ptr::null_mut();
    assert_ne!(
        unsafe { isobox_delete_box(handle, missing.as_ptr(), &mut err) },
        ISOBOX_OK
    );
    assert!(!unsafe { take_error(err) }.is_empty());

    let mut err = ptr::null_mut();
    assert_ne!(
        unsafe { isobox_reset_data(handle, missing.as_ptr(), &mut err) },
        ISOBOX_OK
    );
    assert!(!unsafe { take_error(err) }.is_empty());

    let default_policy = CString::new(toml::to_string(&Policy::default()).unwrap()).unwrap();
    let mut err = ptr::null_mut();
    assert_ne!(
        unsafe { isobox_save_policy(handle, missing.as_ptr(), default_policy.as_ptr(), &mut err) },
        ISOBOX_OK
    );
    assert!(!unsafe { take_error(err) }.is_empty());

    let exe = CString::new(r"C:\Windows\System32\cmd.exe").unwrap();
    let mut err = ptr::null_mut();
    let session = unsafe {
        isobox_start_session(
            handle,
            missing.as_ptr(),
            exe.as_ptr(),
            ptr::null(),
            ptr::null(),
            &mut err,
        )
    };
    assert!(session.is_null());
    assert!(!err.is_null());
    assert!(!unsafe { take_error(err) }.is_empty());

    let mut err = ptr::null_mut();
    let listed = unsafe { isobox_list_boxes_json(ptr::null(), &mut err) };
    assert!(listed.is_null());
    assert!(!err.is_null());
    assert!(!unsafe { take_error(err) }.is_empty());

    unsafe {
        isobox_close(handle);
        isobox_close(ptr::null_mut());
        isobox_string_free(ptr::null_mut());
        isobox_session_free(ptr::null_mut());
        isobox_subscription_free(ptr::null_mut());
    }
}

#[test]
fn snapshots_reset_and_export_roundtrip() {
    let tmp = TempRoot::new();
    let store = Store::new(&tmp.0);
    let rec = store.create("Snap", &Policy::default()).unwrap();
    let profile = store.layout().profile_dir(&rec.id);
    std::fs::write(profile.join("rel.txt"), "hello").unwrap();
    let handle = open_root(&tmp.0);
    let id = CString::new(rec.id.as_str()).unwrap();
    let mut err = ptr::null_mut();

    let listed = unsafe { isobox_list_snapshots_json(handle, id.as_ptr(), &mut err) };
    assert!(err.is_null());
    assert_eq!(unsafe { take_string(listed) }, "[]");

    let s1 = CString::new("s1").unwrap();
    let mut err = ptr::null_mut();
    assert_eq!(
        unsafe { isobox_create_snapshot(handle, id.as_ptr(), s1.as_ptr(), &mut err) },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    let listed = unsafe { isobox_list_snapshots_json(handle, id.as_ptr(), &mut err) };
    let listed: serde_json::Value = serde_json::from_str(&unsafe { take_string(listed) }).unwrap();
    assert_eq!(listed, serde_json::json!(["s1"]));

    std::fs::write(profile.join("rel.txt"), "changed").unwrap();
    let mut err = ptr::null_mut();
    assert_eq!(
        unsafe { isobox_restore_snapshot(handle, id.as_ptr(), s1.as_ptr(), &mut err) },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    assert_eq!(
        std::fs::read_to_string(profile.join("rel.txt")).unwrap(),
        "hello"
    );

    let dest = tmp.0.join("exported.txt");
    let rel = CString::new("rel.txt").unwrap();
    let dest_c = CString::new(dest.to_str().unwrap()).unwrap();
    let mut err = ptr::null_mut();
    assert_eq!(
        unsafe { isobox_export(handle, id.as_ptr(), rel.as_ptr(), dest_c.as_ptr(), &mut err) },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "hello");

    let mut err = ptr::null_mut();
    assert_eq!(
        unsafe { isobox_delete_snapshot(handle, id.as_ptr(), s1.as_ptr(), &mut err) },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    let listed = unsafe { isobox_list_snapshots_json(handle, id.as_ptr(), &mut err) };
    assert_eq!(unsafe { take_string(listed) }, "[]");

    let s2 = CString::new("s2").unwrap();
    let mut err = ptr::null_mut();
    assert_eq!(
        unsafe { isobox_create_snapshot(handle, id.as_ptr(), s2.as_ptr(), &mut err) },
        ISOBOX_OK
    );
    let mut err = ptr::null_mut();
    assert_eq!(
        unsafe { isobox_reset_data(handle, id.as_ptr(), &mut err) },
        ISOBOX_OK,
        "{}",
        unsafe { take_error(err) }
    );
    assert!(!profile.join("rel.txt").exists());

    unsafe { isobox_close(handle) };
}

#[test]
fn subscription_reports_timeout_without_error() {
    let tmp = TempRoot::new();
    let handle = open_root(&tmp.0);
    let mut err = ptr::null_mut();
    let sub = unsafe { isobox_subscribe(handle, &mut err) };
    assert!(!sub.is_null());
    assert!(err.is_null());

    let mut out = ptr::null_mut();
    let mut err = ptr::null_mut();
    let status = unsafe { isobox_subscription_next_json(sub, 0, &mut out, &mut err) };
    assert_eq!(status, ISOBOX_TIMEOUT);
    assert!(out.is_null());
    assert!(err.is_null());

    unsafe {
        isobox_subscription_free(sub);
        isobox_close(handle);
    }
}
