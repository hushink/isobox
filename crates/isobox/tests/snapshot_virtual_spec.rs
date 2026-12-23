use isobox::api::Isobox;
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::{SnapshotInfo, SnapshotKind, SnapshotMetaError, SnapshotMetaStore};
use isobox::snapshot::{self, ExportArea, SnapshotError};
use isobox::{BoxId, Layout, Policy, Store};
use std::collections::HashMap;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-snap-virt-{}", BoxId::generate()));
        fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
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

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

#[derive(Clone, Default)]
struct MemorySnapshotStore {
    records: Arc<Mutex<HashMap<BoxId, HashMap<String, SnapshotInfo>>>>,
}

impl SnapshotMetaStore for MemorySnapshotStore {
    fn list(&self, box_id: &BoxId) -> Result<Vec<SnapshotInfo>, SnapshotMetaError> {
        let records = self.records.lock().unwrap();
        let mut items: Vec<SnapshotInfo> = records
            .get(box_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        items.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(items)
    }

    fn get(&self, box_id: &BoxId, name: &str) -> Result<Option<SnapshotInfo>, SnapshotMetaError> {
        Ok(self
            .records
            .lock()
            .unwrap()
            .get(box_id)
            .and_then(|m| m.get(name))
            .cloned())
    }

    fn put(&self, box_id: &BoxId, info: &SnapshotInfo) -> Result<(), SnapshotMetaError> {
        self.records
            .lock()
            .unwrap()
            .entry(box_id.clone())
            .or_default()
            .insert(info.name.clone(), info.clone());
        Ok(())
    }

    fn remove(&self, box_id: &BoxId, name: &str) -> Result<(), SnapshotMetaError> {
        if let Some(map) = self.records.lock().unwrap().get_mut(box_id) {
            map.remove(name);
        }
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), SnapshotMetaError> {
        self.records.lock().unwrap().remove(box_id);
        Ok(())
    }
}

#[test]
fn snapshot_restore_and_reset_cover_virtual_layer() {
    let tmp = TempRoot::new();
    let layout = Layout::new(&tmp.0);
    let store = Store::new(&tmp.0);
    let rec = store.create("A", &Policy::default()).unwrap();
    let id = rec.id.clone();
    let profile = layout.profile_dir(&id);
    let virtual_dir = layout.virtual_dir(&id);
    write(&profile.join("keep.txt"), "profile-v1");
    write(
        &virtual_dir.join("C").join("Users").join("app.txt"),
        "virtual-v1",
    );
    write(
        &virtual_dir.join(".tombstones").join("C").join("old.txt"),
        "tombstone-marker",
    );

    snapshot::create(&layout, &id, "s1").unwrap();
    let snap_virtual = layout.snapshot_virtual_dir(&id, "s1").unwrap();
    assert_eq!(
        fs::read_to_string(snap_virtual.join("C").join("Users").join("app.txt")).unwrap(),
        "virtual-v1"
    );

    write(
        &virtual_dir.join("C").join("Users").join("app.txt"),
        "virtual-v2",
    );
    write(
        &virtual_dir.join("C").join("Users").join("extra.txt"),
        "extra",
    );
    write(&profile.join("keep.txt"), "profile-v2");
    snapshot::restore(&layout, &id, "s1").unwrap();
    assert_eq!(
        fs::read_to_string(profile.join("keep.txt")).unwrap(),
        "profile-v1"
    );
    assert_eq!(
        fs::read_to_string(virtual_dir.join("C").join("Users").join("app.txt")).unwrap(),
        "virtual-v1"
    );
    assert!(
        !virtual_dir
            .join("C")
            .join("Users")
            .join("extra.txt")
            .exists()
    );
    assert!(
        virtual_dir
            .join(".tombstones")
            .join("C")
            .join("old.txt")
            .is_file()
    );

    snapshot::create(&layout, &id, "s2").unwrap();
    snapshot::delete(&layout, &id, "s2").unwrap();
    assert!(!layout.snapshot_dir(&id, "s2").unwrap().exists());
    assert!(!layout.snapshot_virtual_dir(&id, "s2").unwrap().exists());

    write(&virtual_dir.join("C").join("again.txt"), "again");
    write(&profile.join("again.txt"), "again");
    snapshot::reset(&layout, &id).unwrap();
    assert!(profile.is_dir());
    assert_eq!(fs::read_dir(&profile).unwrap().count(), 0);
    assert!(!virtual_dir.exists());
}

#[test]
fn restore_snapshot_without_virtual_layer_removes_current_virtual_layer() {
    let tmp = TempRoot::new();
    let layout = Layout::new(&tmp.0);
    let store = Store::new(&tmp.0);
    let rec = store.create("A", &Policy::default()).unwrap();
    let id = rec.id.clone();
    let profile = layout.profile_dir(&id);
    let virtual_dir = layout.virtual_dir(&id);
    write(&profile.join("keep.txt"), "profile-v1");
    snapshot::create(&layout, &id, "before-virtual").unwrap();

    write(&virtual_dir.join("C").join("new.txt"), "new");
    snapshot::restore(&layout, &id, "before-virtual").unwrap();
    assert_eq!(
        fs::read_to_string(profile.join("keep.txt")).unwrap(),
        "profile-v1"
    );
    assert!(!virtual_dir.exists());
}

#[test]
fn export_area_export_virtual_layer_without_changing_profile_export() {
    let tmp = TempRoot::new();
    let layout = Layout::new(&tmp.0);
    let store = Store::new(&tmp.0);
    let rec = store.create("A", &Policy::default()).unwrap();
    let id = rec.id.clone();
    let profile = layout.profile_dir(&id);
    let virtual_dir = layout.virtual_dir(&id);
    write(&profile.join("profile.txt"), "profile");
    write(&virtual_dir.join("C").join("data.txt"), "virtual");

    let out = tmp.0.join("out");
    snapshot::export_area(
        &layout,
        &id,
        ExportArea::Virtual,
        Path::new("C/data.txt"),
        &out.join("data.txt"),
    )
    .unwrap();
    assert_eq!(fs::read_to_string(out.join("data.txt")).unwrap(), "virtual");

    assert!(matches!(
        snapshot::export(
            &layout,
            &id,
            Path::new("C/data.txt"),
            &out.join("profile-missing.txt")
        ),
        Err(SnapshotError::NotFound(_))
    ));
    snapshot::export_area(
        &layout,
        &id,
        ExportArea::Profile,
        Path::new("profile.txt"),
        &out.join("profile.txt"),
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(out.join("profile.txt")).unwrap(),
        "profile"
    );
}

#[test]
fn restore_failure_preserves_existing_profile_and_virtual_data() {
    let tmp = TempRoot::new();
    let layout = Layout::new(&tmp.0);
    let store = Store::new(&tmp.0);
    let rec = store.create("A", &Policy::default()).unwrap();
    let id = rec.id.clone();
    let profile = layout.profile_dir(&id);
    let virtual_dir = layout.virtual_dir(&id);
    write(&profile.join("keep.txt"), "keep");
    write(&virtual_dir.join("C").join("keep.txt"), "virtual-keep");
    snapshot::create(&layout, &id, "s1").unwrap();

    write(&profile.join("keep.txt"), "changed");
    write(&virtual_dir.join("C").join("keep.txt"), "virtual-changed");

    let snap_virtual = layout.snapshot_virtual_dir(&id, "s1").unwrap();
    let outside = tmp.0.join("outside");
    write(&outside.join("secret.txt"), "secret");
    let status = Command::new("cmd.exe")
        .raw_arg(format!(
            "/C mklink /J \"{}\" \"{}\"",
            snap_virtual.join("badlink").display(),
            outside.display()
        ))
        .status()
        .unwrap();
    assert!(status.success(), "failed to create junction");

    let err = snapshot::restore(&layout, &id, "s1").unwrap_err();
    assert!(
        matches!(err, SnapshotError::ReparsePointNotAllowed(_)),
        "{err:?}"
    );
    assert_eq!(
        fs::read_to_string(profile.join("keep.txt")).unwrap(),
        "changed"
    );
    assert_eq!(
        fs::read_to_string(virtual_dir.join("C").join("keep.txt")).unwrap(),
        "virtual-changed"
    );
}

#[test]
fn snapshot_metadata_uses_injected_store_and_default_file_store_persists() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemorySnapshotStore::default());
    let api = Isobox::with_snapshot_store(&tmp.0, Arc::new(NoopHelper), memory.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = Layout::new(&tmp.0);
    write(&layout.profile_dir(&rec.id).join("a.txt"), "1234");
    write(&layout.virtual_dir(&rec.id).join("C").join("b.txt"), "56");

    api.create_snapshot(&rec.id, "s1").unwrap();
    let infos = api.list_snapshot_info(&rec.id).unwrap();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].name, "s1");
    assert_eq!(infos[0].kind, SnapshotKind::Manual);
    assert_eq!(infos[0].file_count, 2);
    assert_eq!(infos[0].size_bytes, 6);
    assert!(infos[0].created_at_ms > 0);
    let json = serde_json::to_value(&infos[0]).unwrap();
    assert_eq!(json["name"], "s1");
    assert_eq!(json["kind"], "manual");
    assert_eq!(json["file_count"], 2);
    assert!(memory.get(&rec.id, "s1").unwrap().is_some());

    api.delete_snapshot(&rec.id, "s1").unwrap();
    assert!(api.list_snapshot_info(&rec.id).unwrap().is_empty());
    assert!(memory.get(&rec.id, "s1").unwrap().is_none());

    api.create_snapshot(&rec.id, "s1").unwrap();
    api.delete_box(&rec.id).unwrap();
    assert!(memory.list(&rec.id).unwrap().is_empty());

    let default_api = Isobox::with_helper(tmp.0.join("default"), Arc::new(NoopHelper));
    let rec = default_api.store().create("B", &Policy::default()).unwrap();
    let default_layout = Layout::new(tmp.0.join("default"));
    write(&default_layout.profile_dir(&rec.id).join("a.txt"), "x");
    default_api.create_snapshot(&rec.id, "s1").unwrap();
    drop(default_api);

    let reopened = Isobox::with_helper(tmp.0.join("default"), Arc::new(NoopHelper));
    let infos = reopened.list_snapshot_info(&rec.id).unwrap();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].name, "s1");
    assert_eq!(infos[0].file_count, 1);
}
