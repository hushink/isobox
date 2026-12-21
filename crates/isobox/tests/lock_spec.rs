use isobox::box_lock::{BoxLock, BoxLockError};
use isobox::{BoxId, Policy, Store};
use std::path::PathBuf;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }

    fn store(&self) -> Store {
        Store::new(&self.0)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn acquire_blocks_second_owner_until_released() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();

    let first = BoxLock::acquire(layout, &rec.id).unwrap();
    assert!(matches!(
        BoxLock::acquire(layout, &rec.id),
        Err(BoxLockError::AlreadyLocked(_))
    ));
    drop(first);
    let second = BoxLock::acquire(layout, &rec.id).unwrap();
    drop(second);
}

#[test]
fn acquire_unknown_box_errors() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let missing = BoxId::parse("ibx_0123456789ab").unwrap();
    assert!(matches!(
        BoxLock::acquire(store.layout(), &missing),
        Err(BoxLockError::BoxNotFound(_))
    ));
}

#[test]
fn different_boxes_can_be_locked_simultaneously() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let a = store.create("A", &Policy::default()).unwrap();
    let b = store.create("B", &Policy::default()).unwrap();
    let layout = store.layout();
    let _la = BoxLock::acquire(layout, &a.id).unwrap();
    let _lb = BoxLock::acquire(layout, &b.id).unwrap();
}

#[test]
fn lock_file_lives_in_box_dir() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let layout = store.layout();
    let _lock = BoxLock::acquire(layout, &rec.id).unwrap();
    assert_eq!(
        layout.lock_path(&rec.id),
        layout.box_dir(&rec.id).join("session.lock")
    );
    assert!(layout.lock_path(&rec.id).is_file());
}
