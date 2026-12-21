#![cfg(feature = "os-tests")]
//! End-to-end tests that create real Windows accounts, ACLs and processes.
//! Run from an administrator terminal:
//!   cargo test -p isobox --features os-tests --test os_tests -- --test-threads=1

use isobox::elevated_helper::{ElevatedHelper, LaunchMode, is_process_elevated};
use isobox::{EventKind, Isobox, Mapping, MappingAccess, Policy, StartSpec};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn helper() -> Arc<ElevatedHelper> {
    Arc::new(ElevatedHelper::new(
        PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")),
        LaunchMode::Direct,
    ))
}

fn require_admin() {
    if !is_process_elevated().unwrap_or(false) {
        panic!("os-tests require an elevated (administrator) terminal; refusing to skip silently");
    }
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-os-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn provision_run_snapshot_and_delete_end_to_end() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let events = api.subscribe();

    let rec = api.create_box("os-test", &Policy::default()).unwrap();

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe")
        .args(r#"/C echo sandboxed> "%USERPROFILE%\out.txt" && exit 0"#);
    api.start_session(&rec.id, &spec).unwrap().wait();

    let out = api.store().layout().profile_dir(&rec.id).join("out.txt");
    assert!(out.is_file(), "expected {} to exist", out.display());
    let content = std::fs::read_to_string(&out).unwrap();
    assert!(content.contains("sandboxed"), "{content}");

    // Writing to a protected system location must fail for the standard user.
    let system_file = Path::new(r"C:\Windows\isobox-os-test-escape.txt");
    let spec2 = StartSpec::new(r"C:\Windows\System32\cmd.exe")
        .args(r#"/C echo escape> "C:\Windows\isobox-os-test-escape.txt""#);
    api.start_session(&rec.id, &spec2).unwrap().wait();
    assert!(!system_file.exists());

    let mut kinds = Vec::new();
    while let Ok(ev) = events.try_recv() {
        kinds.push(ev.kind);
    }
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, EventKind::BoxCreated { .. }))
    );
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, EventKind::SessionStarted { .. }))
    );
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, EventKind::ProcessSpawned { .. }))
    );
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, EventKind::ProcessExited { .. }))
    );
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, EventKind::SessionEnded { .. }))
    );

    api.create_snapshot(&rec.id, "s1").unwrap();
    std::fs::write(&out, "changed").unwrap();
    api.restore_snapshot(&rec.id, "s1").unwrap();
    assert!(std::fs::read_to_string(&out).unwrap().contains("sandboxed"));

    api.delete_box(&rec.id).unwrap();
    assert!(!api.store().layout().box_dir(&rec.id).exists());
    assert!(api.store().get(&rec.id).is_err());
}

#[test]
fn file_mapping_is_enforced() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let shared = tmp.0.join("shared-ro");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("in.txt"), "input").unwrap();

    let policy = Policy {
        mappings: vec![Mapping {
            host_path: shared.clone(),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    let rec = api.create_box("os-test-map", &policy).unwrap();

    let read_spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(format!(
        r#"/C type "{}\in.txt" > "%USERPROFILE%\copied.txt""#,
        shared.display()
    ));
    api.start_session(&rec.id, &read_spec).unwrap().wait();
    let copied = api.store().layout().profile_dir(&rec.id).join("copied.txt");
    let content = std::fs::read_to_string(&copied).unwrap_or_default();
    assert!(content.contains("input"), "{content}");

    let write_spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(format!(
        r#"/C echo x> "{}""#,
        shared.join("new.txt").display()
    ));
    api.start_session(&rec.id, &write_spec).unwrap().wait();
    assert!(
        !shared.join("new.txt").exists(),
        "read-only mapping must reject writes"
    );

    api.delete_box(&rec.id).unwrap();
}
