use isobox::{BoxId, Layout};
use std::path::PathBuf;

fn layout() -> (Layout, BoxId) {
    (
        Layout::new(r"C:\isobox-root"),
        BoxId::parse("ibx_0123456789ab").unwrap(),
    )
}

#[test]
fn box_layout_paths() {
    let (layout, id) = layout();
    let box_dir = PathBuf::from(r"C:\isobox-root\boxes\ibx_0123456789ab");
    assert_eq!(layout.root(), std::path::Path::new(r"C:\isobox-root"));
    assert_eq!(layout.boxes_dir(), PathBuf::from(r"C:\isobox-root\boxes"));
    assert_eq!(layout.box_dir(&id), box_dir);
    assert_eq!(layout.policy_path(&id), box_dir.join("policy.toml"));
    assert_eq!(layout.meta_path(&id), box_dir.join("meta.json"));
    assert_eq!(layout.profile_dir(&id), box_dir.join("profile"));
    assert_eq!(layout.snapshots_dir(&id), box_dir.join("snapshots"));
    assert_eq!(
        layout.snapshot_dir(&id, "daily-1").unwrap(),
        box_dir.join("snapshots").join("daily-1")
    );
}

#[test]
fn snapshot_names_are_validated() {
    let (layout, id) = layout();
    assert!(layout.snapshot_dir(&id, "s1").is_ok());
    assert!(layout.snapshot_dir(&id, "daily-2026_01-01").is_ok());
    assert!(layout.snapshot_dir(&id, &"a".repeat(64)).is_ok());

    for bad in ["", "..", ".", "a/b", "a\\b", "a b", "a.b", &"a".repeat(65)] {
        assert!(
            layout.snapshot_dir(&id, bad).is_err(),
            "should reject {bad:?}"
        );
    }
}
