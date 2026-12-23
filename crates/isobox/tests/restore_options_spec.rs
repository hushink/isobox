use std::path::{Path, PathBuf};
use std::sync::Arc;

use isobox::api::{Isobox, IsoboxError};
use isobox::box_lock::BoxLock;
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::snapshot::{RestoreOptions, SnapshotError};
use isobox::{BoxId, Policy, SnapshotKind};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-restore-opt-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

fn write(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

#[test]
fn restore_with_options_preserves_pre_restore_snapshot_and_returns_outcome() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = isobox::Layout::new(&tmp.0);
    let profile = layout.profile_dir(&rec.id);
    let virtual_dir = layout.virtual_dir(&rec.id);
    write(&profile.join("a.txt"), "v1");
    write(&virtual_dir.join("C").join("x.txt"), "old");
    api.create_snapshot(&rec.id, "base").unwrap();

    write(&profile.join("a.txt"), "v2");
    write(&profile.join("added.txt"), "new");
    write(&virtual_dir.join("C").join("extra.txt"), "extra");

    let outcome = api
        .restore_snapshot_with_plan(
            &rec.id,
            "base",
            &RestoreOptions {
                preserve_current_snapshot: true,
                terminate_active_session: false,
            },
        )
        .unwrap();
    assert_eq!(outcome.restored_snapshot, "base");
    assert_eq!(outcome.terminated_session_id, None);
    let pre_name = outcome.pre_restore_snapshot.expect("pre-restore snapshot");
    assert!(pre_name.starts_with("pre-restore-"));

    assert_eq!(
        std::fs::read_to_string(profile.join("a.txt")).unwrap(),
        "v1"
    );
    assert!(!profile.join("added.txt").exists());
    assert_eq!(
        std::fs::read_to_string(virtual_dir.join("C").join("x.txt")).unwrap(),
        "old"
    );
    assert!(!virtual_dir.join("C").join("extra.txt").exists());

    let snapshots = api.list_snapshots(&rec.id).unwrap();
    assert!(snapshots.contains(&"base".to_string()));
    assert!(snapshots.contains(&pre_name));
    let infos = api.list_snapshot_info(&rec.id).unwrap();
    let pre_info = infos.iter().find(|i| i.name == pre_name).unwrap();
    assert_eq!(pre_info.kind, SnapshotKind::PreRestore);
    let base_info = infos.iter().find(|i| i.name == "base").unwrap();
    assert_eq!(base_info.kind, SnapshotKind::Manual);

    let pre_profile = layout.snapshot_dir(&rec.id, &pre_name).unwrap();
    let pre_virtual = layout.snapshot_virtual_dir(&rec.id, &pre_name).unwrap();
    assert_eq!(
        std::fs::read_to_string(pre_profile.join("a.txt")).unwrap(),
        "v2"
    );
    assert_eq!(
        std::fs::read_to_string(pre_virtual.join("C").join("extra.txt")).unwrap(),
        "extra"
    );
}

#[test]
fn restore_with_options_checks_missing_snapshot_before_pre_restore_snapshot() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = isobox::Layout::new(&tmp.0);
    let profile = layout.profile_dir(&rec.id);
    write(&profile.join("a.txt"), "v1");
    api.create_snapshot(&rec.id, "base").unwrap();
    write(&profile.join("a.txt"), "v2");

    let err = api
        .restore_snapshot_with_plan(
            &rec.id,
            "missing",
            &RestoreOptions {
                preserve_current_snapshot: true,
                terminate_active_session: false,
            },
        )
        .unwrap_err();
    assert!(
        matches!(err, IsoboxError::Snapshot(SnapshotError::NotFound(_))),
        "{err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(profile.join("a.txt")).unwrap(),
        "v2"
    );
    assert_eq!(
        api.list_snapshots(&rec.id).unwrap(),
        vec!["base".to_string()]
    );
}

#[test]
fn restore_with_options_current_snapshot_is_optional() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = isobox::Layout::new(&tmp.0);
    let profile = layout.profile_dir(&rec.id);
    write(&profile.join("a.txt"), "v1");
    api.create_snapshot(&rec.id, "base").unwrap();
    write(&profile.join("a.txt"), "v2");
    let outcome = api
        .restore_snapshot_with_plan(&rec.id, "base", &RestoreOptions::default())
        .unwrap();
    assert_eq!(outcome.restored_snapshot, "base");
    assert_eq!(outcome.pre_restore_snapshot, None);
    assert_eq!(outcome.terminated_session_id, None);
    assert_eq!(
        api.list_snapshots(&rec.id).unwrap(),
        vec!["base".to_string()]
    );
}

#[test]
fn restore_with_options_refuses_unknown_lock_holder_even_when_terminate_requested() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    api.create_snapshot(&rec.id, "base").unwrap();
    let _lock = BoxLock::acquire(api.store().layout(), &rec.id).unwrap();
    let err = api
        .restore_snapshot_with_plan(
            &rec.id,
            "base",
            &RestoreOptions {
                preserve_current_snapshot: false,
                terminate_active_session: true,
            },
        )
        .unwrap_err();
    assert!(matches!(err, IsoboxError::SessionActive(_)), "{err:?}");
}
