use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use isobox::api::{Isobox, IsoboxError};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::{SnapshotInfo, SnapshotKind};
use isobox::snapshot_policy::SnapshotPolicy;
use isobox::storage::{BoxStorageInfo, ReclaimOptions};
use isobox::{BoxId, Policy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-storage-{}", BoxId::generate()));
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

#[test]
fn storage_report_counts_profile_virtual_snapshots_and_temp() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = api.store().layout();
    let profile = layout.profile_dir(&rec.id);
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(profile.join("a.bin"), vec![1u8; 10]).unwrap();
    std::fs::write(profile.join("b.bin"), vec![2u8; 5]).unwrap();
    let temp = profile.join("AppData").join("Local").join("Temp");
    std::fs::create_dir_all(&temp).unwrap();
    std::fs::write(temp.join("t.tmp"), vec![3u8; 7]).unwrap();
    let virtual_dir = layout.virtual_dir(&rec.id);
    std::fs::create_dir_all(&virtual_dir).unwrap();
    std::fs::write(virtual_dir.join("v.bin"), vec![4u8; 20]).unwrap();
    api.create_snapshot(&rec.id, "snap").unwrap();

    let expected = BoxStorageInfo {
        box_id: rec.id.clone(),
        profile_bytes: 22,
        virtual_bytes: 20,
        snapshot_bytes: 42,
        temp_bytes: 7,
        reclaimable_bytes: 27,
        total_bytes: 84,
    };
    assert_eq!(api.box_storage_report(&rec.id).unwrap(), expected);
    let report = api.storage_report().unwrap();
    assert_eq!(report.root, tmp.0);
    assert_eq!(report.boxes, vec![expected]);
    assert_eq!(report.total_bytes, 84);
    assert!(report.volume_free_bytes.unwrap() > 0);

    assert!(matches!(
        api.box_storage_report(&BoxId::generate()),
        Err(IsoboxError::Store(_))
    ));
}

#[test]
fn reclaim_space_clears_layers_and_applies_snapshot_retention() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = api.store().layout();
    let profile = layout.profile_dir(&rec.id);
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(profile.join("a.bin"), vec![1u8; 10]).unwrap();
    std::fs::write(profile.join("b.bin"), vec![2u8; 5]).unwrap();
    let virtual_dir = layout.virtual_dir(&rec.id);
    std::fs::create_dir_all(&virtual_dir).unwrap();
    std::fs::write(virtual_dir.join("v.bin"), vec![4u8; 20]).unwrap();
    api.create_snapshot(&rec.id, "manual").unwrap();
    api.create_snapshot(&rec.id, "auto-1").unwrap();
    api.create_snapshot(&rec.id, "auto-2").unwrap();

    let meta_path = layout.box_dir(&rec.id).join("snapshot-meta.json");
    let mut meta: BTreeMap<String, SnapshotInfo> =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    meta.get_mut("auto-1").unwrap().kind = SnapshotKind::Auto;
    meta.get_mut("auto-1").unwrap().created_at_ms = 100;
    meta.get_mut("auto-2").unwrap().kind = SnapshotKind::Auto;
    meta.get_mut("auto-2").unwrap().created_at_ms = 200;
    std::fs::write(&meta_path, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
    api.set_box_snapshot_policy(
        &rec.id,
        &SnapshotPolicy {
            max_auto_snapshots: Some(1),
            ..Default::default()
        },
    )
    .unwrap();

    let temp = profile.join("AppData").join("Local").join("Temp");
    std::fs::create_dir_all(&temp).unwrap();
    std::fs::write(temp.join("t.tmp"), vec![3u8; 7]).unwrap();

    let before = api.box_storage_report(&rec.id).unwrap();
    assert_eq!(before.profile_bytes, 22);
    assert_eq!(before.virtual_bytes, 20);
    assert_eq!(before.snapshot_bytes, 105);
    assert_eq!(before.temp_bytes, 7);
    assert_eq!(before.total_bytes, 147);

    let outcome = api
        .reclaim_space(
            &rec.id,
            &ReclaimOptions {
                clear_temp_files: true,
                clear_virtual_layer: true,
                apply_snapshot_retention: true,
            },
        )
        .unwrap();
    assert!(outcome.cleared_temp_files);
    assert!(outcome.cleared_virtual_layer);
    assert_eq!(outcome.deleted_snapshots, vec!["auto-1"]);
    assert_eq!(outcome.freed_bytes, 62);
    assert!(!virtual_dir.exists());
    assert!(!temp.join("t.tmp").exists());
    assert!(temp.is_dir());
    assert!(!layout.snapshot_dir(&rec.id, "auto-1").unwrap().exists());
    assert!(layout.snapshot_dir(&rec.id, "manual").unwrap().is_dir());
    assert!(layout.snapshot_dir(&rec.id, "auto-2").unwrap().is_dir());

    let after = api.box_storage_report(&rec.id).unwrap();
    assert_eq!(after.profile_bytes, 15);
    assert_eq!(after.virtual_bytes, 0);
    assert_eq!(after.snapshot_bytes, 70);
    assert_eq!(after.temp_bytes, 0);
    assert_eq!(after.total_bytes, 85);
}

#[test]
fn reclaim_space_requires_no_active_session() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = api.store().layout();
    let lock = isobox::box_lock::BoxLock::acquire(&layout, &rec.id).unwrap();
    let err = api
        .reclaim_space(
            &rec.id,
            &ReclaimOptions {
                clear_temp_files: true,
                clear_virtual_layer: false,
                apply_snapshot_retention: false,
            },
        )
        .unwrap_err();
    assert!(matches!(err, IsoboxError::SessionActive(_)), "{err:?}");
    drop(lock);
    let outcome = api
        .reclaim_space(
            &rec.id,
            &ReclaimOptions {
                clear_temp_files: true,
                clear_virtual_layer: false,
                apply_snapshot_retention: false,
            },
        )
        .unwrap();
    assert!(outcome.cleared_temp_files);
    assert!(!outcome.cleared_virtual_layer);
    assert!(outcome.deleted_snapshots.is_empty());
}
