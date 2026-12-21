use isobox::snapshot::{self, SnapshotError};
use isobox::{BoxId, Policy, Store};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-test-{}", BoxId::generate()));
        fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }

    fn store(&self) -> Store {
        Store::new(&self.0)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

#[test]
fn create_snapshot_captures_current_data() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    let profile = layout.profile_dir(&rec.id);
    write(&profile.join("a.txt"), "v1");
    write(&profile.join("sub").join("b.txt"), "b");

    snapshot::create(layout, &rec.id, "s1").unwrap();

    // Current data changes after the snapshot.
    write(&profile.join("a.txt"), "v2");
    fs::remove_file(profile.join("sub").join("b.txt")).unwrap();
    write(&profile.join("c.txt"), "c");

    let snap = layout.snapshot_dir(&rec.id, "s1").unwrap();
    assert_eq!(fs::read_to_string(snap.join("a.txt")).unwrap(), "v1");
    assert_eq!(
        fs::read_to_string(snap.join("sub").join("b.txt")).unwrap(),
        "b"
    );
    assert!(!snap.join("c.txt").exists());
    assert_eq!(fs::read_to_string(profile.join("a.txt")).unwrap(), "v2");
}

#[test]
fn create_snapshot_rejects_duplicate_invalid_name_and_missing_box() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();

    snapshot::create(layout, &rec.id, "s1").unwrap();
    assert!(matches!(
        snapshot::create(layout, &rec.id, "s1"),
        Err(SnapshotError::AlreadyExists(_))
    ));
    assert!(matches!(
        snapshot::create(layout, &rec.id, "../x"),
        Err(SnapshotError::InvalidName(_))
    ));
    let missing = BoxId::parse("ibx_0123456789ab").unwrap();
    assert!(matches!(
        snapshot::create(layout, &missing, "s1"),
        Err(SnapshotError::NotFound(_))
    ));
}

#[test]
fn list_snapshots_is_sorted_and_ignores_junk() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    snapshot::create(layout, &rec.id, "zeta").unwrap();
    snapshot::create(layout, &rec.id, "alpha").unwrap();
    fs::create_dir_all(layout.snapshots_dir(&rec.id).join("bad name")).unwrap();
    fs::write(layout.snapshots_dir(&rec.id).join("stray.txt"), "x").unwrap();

    assert_eq!(
        snapshot::list(layout, &rec.id).unwrap(),
        vec!["alpha".to_string(), "zeta".to_string()]
    );
    assert!(snapshot::list(layout, &BoxId::parse("ibx_0123456789ab").unwrap()).is_err());
}

#[test]
fn delete_snapshot_removes_it_and_missing_errors() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    snapshot::create(layout, &rec.id, "s1").unwrap();
    snapshot::delete(layout, &rec.id, "s1").unwrap();
    assert!(!layout.snapshot_dir(&rec.id, "s1").unwrap().exists());
    assert!(snapshot::list(layout, &rec.id).unwrap().is_empty());
    assert!(matches!(
        snapshot::delete(layout, &rec.id, "s1"),
        Err(SnapshotError::NotFound(_))
    ));
}

#[test]
fn restore_snapshot_replaces_data() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    let profile = layout.profile_dir(&rec.id);
    write(&profile.join("a.txt"), "v1");
    write(&profile.join("sub").join("b.txt"), "b");
    snapshot::create(layout, &rec.id, "s1").unwrap();

    write(&profile.join("a.txt"), "v2");
    write(&profile.join("extra.txt"), "extra");

    snapshot::restore(layout, &rec.id, "s1").unwrap();
    assert_eq!(fs::read_to_string(profile.join("a.txt")).unwrap(), "v1");
    assert_eq!(
        fs::read_to_string(profile.join("sub").join("b.txt")).unwrap(),
        "b"
    );
    assert!(!profile.join("extra.txt").exists());

    assert!(matches!(
        snapshot::restore(layout, &rec.id, "nope"),
        Err(SnapshotError::NotFound(_))
    ));
    assert!(matches!(
        snapshot::restore(layout, &rec.id, "../x"),
        Err(SnapshotError::InvalidName(_))
    ));
}

#[test]
fn reset_clears_data_but_keeps_profile_dir() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    let profile = layout.profile_dir(&rec.id);
    write(&profile.join("a.txt"), "v1");
    write(&profile.join("sub").join("b.txt"), "b");

    snapshot::reset(layout, &rec.id).unwrap();
    assert!(profile.is_dir());
    assert_eq!(fs::read_dir(&profile).unwrap().count(), 0);

    let missing = BoxId::parse("ibx_0123456789ab").unwrap();
    assert!(matches!(
        snapshot::reset(layout, &missing),
        Err(SnapshotError::NotFound(_))
    ));
}

#[test]
fn export_copies_file_and_directory_to_explicit_host_target() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    let profile = layout.profile_dir(&rec.id);
    write(&profile.join("notes.txt"), "hi");
    write(&profile.join("docs").join("d1.txt"), "d");

    let out = tmp.0.join("out");
    snapshot::export(
        layout,
        &rec.id,
        Path::new("notes.txt"),
        &out.join("notes.txt"),
    )
    .unwrap();
    assert_eq!(fs::read_to_string(out.join("notes.txt")).unwrap(), "hi");

    snapshot::export(layout, &rec.id, Path::new("docs"), &out.join("docs")).unwrap();
    assert_eq!(
        fs::read_to_string(out.join("docs").join("d1.txt")).unwrap(),
        "d"
    );

    assert!(matches!(
        snapshot::export(
            layout,
            &rec.id,
            Path::new("notes.txt"),
            &out.join("notes.txt")
        ),
        Err(SnapshotError::AlreadyExists(_))
    ));
}

#[test]
fn export_rejects_unsafe_paths_and_missing_source() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    let out = tmp.0.join("out");

    for bad in ["../escape.txt", r"C:\Windows\win.ini", "", ".", "a/../b"] {
        let err = snapshot::export(layout, &rec.id, Path::new(bad), &out.join("x")).unwrap_err();
        assert!(
            matches!(err, SnapshotError::InvalidExportPath(_)),
            "{bad:?}: {err:?}"
        );
    }
    assert!(matches!(
        snapshot::export(layout, &rec.id, Path::new("missing.txt"), &out.join("x")),
        Err(SnapshotError::NotFound(_))
    ));
    assert!(matches!(
        snapshot::export(
            layout,
            &rec.id,
            Path::new("missing.txt"),
            Path::new("relative-dest")
        ),
        Err(SnapshotError::InvalidExportPath(_))
    ));
}

#[test]
fn reset_clears_read_only_files() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    let profile = layout.profile_dir(&rec.id);
    let readonly_file = profile.join("Desktop.ini");
    write(&readonly_file, "x");
    let mut perms = fs::metadata(&readonly_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&readonly_file, perms).unwrap();

    snapshot::reset(layout, &rec.id).unwrap();
    assert_eq!(fs::read_dir(&profile).unwrap().count(), 0);
}

#[test]
fn snapshot_before_first_run_handles_missing_profile_dir() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    let profile = layout.profile_dir(&rec.id);
    // A box that has never run has no profile directory yet.
    fs::remove_dir(&profile).unwrap();

    snapshot::create(layout, &rec.id, "empty").unwrap();
    assert!(layout.snapshot_dir(&rec.id, "empty").unwrap().is_dir());
    write(&profile.join("x.txt"), "x");
    snapshot::reset(layout, &rec.id).unwrap();
    assert_eq!(fs::read_dir(&profile).unwrap().count(), 0);
}

#[test]
fn export_and_snapshot_refuse_reparse_points() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    let profile = layout.profile_dir(&rec.id);
    let secret_dir = tmp.0.join("outside-secret");
    write(&secret_dir.join("secret.txt"), "secret");

    let link = profile.join("link");
    let status = Command::new("cmd.exe")
        .raw_arg(format!(
            "/C mklink /J \"{}\" \"{}\"",
            link.display(),
            secret_dir.display()
        ))
        .status()
        .unwrap();
    assert!(status.success(), "failed to create junction");

    let out = tmp.0.join("out");
    assert!(matches!(
        snapshot::export(layout, &rec.id, Path::new("link"), &out.join("link")),
        Err(SnapshotError::ReparsePointNotAllowed(_))
    ));
    assert!(!out.join("link").exists());
    assert!(matches!(
        snapshot::create(layout, &rec.id, "s1"),
        Err(SnapshotError::ReparsePointNotAllowed(_))
    ));
    assert!(!layout.snapshot_dir(&rec.id, "s1").unwrap().exists());
}

#[test]
fn export_rejects_paths_through_intermediate_reparse_point() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    let profile = layout.profile_dir(&rec.id);
    fs::create_dir_all(&profile).unwrap();
    let secret_dir = tmp.0.join("outside-secret");
    write(&secret_dir.join("secret.txt"), "secret");

    let link = profile.join("link");
    let status = Command::new("cmd.exe")
        .raw_arg(format!(
            "/C mklink /J \"{}\" \"{}\"",
            link.display(),
            secret_dir.display()
        ))
        .status()
        .unwrap();
    assert!(status.success(), "failed to create junction");

    let out = tmp.0.join("out");
    let dest = out.join("leak.txt");
    assert!(matches!(
        snapshot::export(
            layout,
            &rec.id,
            &Path::new("link").join("secret.txt"),
            &dest
        ),
        Err(SnapshotError::ReparsePointNotAllowed(_))
    ));
    assert!(!dest.exists());
}

#[test]
fn restore_failure_preserves_existing_profile_data() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    let profile = layout.profile_dir(&rec.id);
    write(&profile.join("keep.txt"), "keep");

    snapshot::create(layout, &rec.id, "s1").unwrap();
    let snap = layout.snapshot_dir(&rec.id, "s1").unwrap();
    let outside = tmp.0.join("outside");
    write(&outside.join("secret.txt"), "secret");
    let status = Command::new("cmd.exe")
        .raw_arg(format!(
            "/C mklink /J \"{}\" \"{}\"",
            snap.join("badlink").display(),
            outside.display()
        ))
        .status()
        .unwrap();
    assert!(status.success(), "failed to create junction");

    let err = snapshot::restore(layout, &rec.id, "s1").unwrap_err();
    assert!(
        matches!(err, SnapshotError::ReparsePointNotAllowed(_)),
        "{err:?}"
    );
    assert_eq!(
        fs::read_to_string(profile.join("keep.txt")).unwrap(),
        "keep",
        "failed restore must leave existing profile data untouched"
    );
}
