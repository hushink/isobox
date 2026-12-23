use isobox::api::Isobox;
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::snapshot::{self, DiffChange, DiffLayer, DiffSummary, SnapshotError};
use isobox::{BoxId, Layout, Policy, Store};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-diff-{}", BoxId::generate()));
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

fn setup_changed_box() -> (TempRoot, Layout, BoxId) {
    let tmp = TempRoot::new();
    let layout = Layout::new(&tmp.0);
    let store = Store::new(&tmp.0);
    let rec = store.create("A", &Policy::default()).unwrap();
    let id = rec.id.clone();
    let profile = layout.profile_dir(&id);
    let virtual_dir = layout.virtual_dir(&id);
    write(&profile.join("keep.txt"), "same");
    write(&profile.join("mod.txt"), "old");
    write(&profile.join("gone.txt"), "gone");
    write(&virtual_dir.join("C").join("upd.txt"), "v-old");
    write(&virtual_dir.join("C").join("del.txt"), "v-del");
    snapshot::create(&layout, &id, "s1").unwrap();

    write(&profile.join("mod.txt"), "new");
    fs::remove_file(profile.join("gone.txt")).unwrap();
    write(&profile.join("new.txt"), "new");
    write(&virtual_dir.join("C").join("upd.txt"), "v-new-long");
    fs::remove_file(virtual_dir.join("C").join("del.txt")).unwrap();
    write(&virtual_dir.join("C").join("extra.txt"), "extra");
    snapshot::create(&layout, &id, "s2").unwrap();
    (tmp, layout, id)
}

#[test]
fn snapshot_to_current_and_snapshot_to_snapshot_detect_file_and_virtual_changes() {
    let (_tmp, layout, id) = setup_changed_box();
    let diff = snapshot::diff_snapshot_to_current(&layout, &id, "s1").unwrap();
    assert_eq!(diff.from_snapshot.as_deref(), Some("s1"));
    assert!(diff.to_snapshot.is_none());
    assert_eq!(diff.entries.len(), 6);

    let entries = &diff.entries;
    assert_eq!(entries[0].layer, DiffLayer::Profile);
    assert_eq!(entries[0].path, PathBuf::from("gone.txt"));
    assert_eq!(entries[0].change, DiffChange::Removed);
    assert_eq!(entries[0].old_size_bytes, Some(4));
    assert_eq!(entries[0].new_size_bytes, None);

    assert_eq!(entries[1].layer, DiffLayer::Profile);
    assert_eq!(entries[1].path, PathBuf::from("mod.txt"));
    assert_eq!(entries[1].change, DiffChange::Modified);
    assert_eq!(entries[1].old_size_bytes, Some(3));
    assert_eq!(entries[1].new_size_bytes, Some(3));

    assert_eq!(entries[2].layer, DiffLayer::Profile);
    assert_eq!(entries[2].path, PathBuf::from("new.txt"));
    assert_eq!(entries[2].change, DiffChange::Added);
    assert_eq!(entries[2].old_size_bytes, None);
    assert_eq!(entries[2].new_size_bytes, Some(3));

    let virtual_del = PathBuf::from("C").join("del.txt");
    let virtual_extra = PathBuf::from("C").join("extra.txt");
    let virtual_upd = PathBuf::from("C").join("upd.txt");
    assert_eq!(entries[3].layer, DiffLayer::Virtual);
    assert_eq!(entries[3].path, virtual_del);
    assert_eq!(entries[3].change, DiffChange::Removed);
    assert_eq!(entries[3].old_size_bytes, Some(5));
    assert_eq!(entries[4].layer, DiffLayer::Virtual);
    assert_eq!(entries[4].path, virtual_extra);
    assert_eq!(entries[4].change, DiffChange::Added);
    assert_eq!(entries[4].new_size_bytes, Some(5));
    assert_eq!(entries[5].layer, DiffLayer::Virtual);
    assert_eq!(entries[5].path, virtual_upd);
    assert_eq!(entries[5].change, DiffChange::Modified);
    assert_eq!(entries[5].old_size_bytes, Some(5));
    assert_eq!(entries[5].new_size_bytes, Some(10));

    assert_eq!(
        diff.summary,
        DiffSummary {
            added_files: 2,
            modified_files: 2,
            removed_files: 2,
            total_changes: 6,
            added_bytes: 8,
            modified_bytes: 13,
            removed_bytes: 9,
        }
    );

    let between = snapshot::diff_snapshots(&layout, &id, "s1", "s2").unwrap();
    assert_eq!(between.from_snapshot.as_deref(), Some("s1"));
    assert_eq!(between.to_snapshot.as_deref(), Some("s2"));
    assert_eq!(between.entries, diff.entries);
    assert_eq!(between.summary, diff.summary);

    let json = serde_json::to_value(&diff.entries[1]).unwrap();
    assert_eq!(json["layer"], "profile");
    assert_eq!(json["change"], "modified");
    assert_eq!(json["path"], "mod.txt");
    assert_eq!(json["old_size_bytes"], 3);
    assert_eq!(json["new_size_bytes"], 3);
}

#[test]
fn restore_plan_describes_files_to_restore_and_reclaim() {
    let (_tmp, layout, id) = setup_changed_box();
    let plan = snapshot::plan_restore(&layout, &id, "s1").unwrap();
    assert_eq!(plan.snapshot, "s1");
    assert_eq!(plan.entries.len(), 6);
    assert_eq!(
        plan.summary,
        DiffSummary {
            added_files: 2,
            modified_files: 2,
            removed_files: 2,
            total_changes: 6,
            added_bytes: 9,
            modified_bytes: 8,
            removed_bytes: 8,
        }
    );
    assert_eq!(plan.bytes_to_reclaim, 8);
    assert_eq!(plan.bytes_to_restore, 17);

    assert_eq!(plan.entries[0].path, PathBuf::from("gone.txt"));
    assert_eq!(plan.entries[0].change, DiffChange::Added);
    assert_eq!(plan.entries[2].path, PathBuf::from("new.txt"));
    assert_eq!(plan.entries[2].change, DiffChange::Removed);
    assert_eq!(plan.entries[3].path, PathBuf::from("C").join("del.txt"));
    assert_eq!(plan.entries[3].change, DiffChange::Added);
    assert_eq!(plan.entries[5].path, PathBuf::from("C").join("upd.txt"));
    assert_eq!(plan.entries[5].change, DiffChange::Modified);
}

#[test]
fn diff_and_preview_work_through_isobox_facade_and_missing_snapshot_errors() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = Layout::new(&tmp.0);
    write(&layout.profile_dir(&rec.id).join("a.txt"), "v1");
    api.create_snapshot(&rec.id, "base").unwrap();
    write(&layout.profile_dir(&rec.id).join("a.txt"), "v2");
    write(&layout.profile_dir(&rec.id).join("b.txt"), "b");

    let diff = api.diff_snapshot_to_current(&rec.id, "base").unwrap();
    assert_eq!(diff.summary.added_files, 1);
    assert_eq!(diff.summary.modified_files, 1);
    assert_eq!(diff.summary.removed_files, 0);

    let plan = api.preview_restore(&rec.id, "base").unwrap();
    assert_eq!(plan.snapshot, "base");
    assert_eq!(plan.summary.added_files, 0);
    assert_eq!(plan.summary.modified_files, 1);
    assert_eq!(plan.summary.removed_files, 1);
    assert_eq!(plan.bytes_to_reclaim, 1);

    api.create_snapshot(&rec.id, "next").unwrap();
    let between = api.diff_snapshots(&rec.id, "base", "next").unwrap();
    assert_eq!(between.summary.added_files, 1);
    assert_eq!(between.summary.modified_files, 1);

    assert!(matches!(
        api.diff_snapshot_to_current(&rec.id, "missing"),
        Err(isobox::IsoboxError::Snapshot(SnapshotError::NotFound(_)))
    ));
    assert!(matches!(
        snapshot::diff_snapshots(&layout, &rec.id, "base", "missing"),
        Err(SnapshotError::NotFound(_))
    ));
}
