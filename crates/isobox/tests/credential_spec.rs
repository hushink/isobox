use isobox::{BoxId, Policy, Store, StoreError};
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
fn fresh_box_has_no_credential() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    assert_eq!(store.credential(&rec.id).unwrap(), None);
}

#[test]
fn credential_roundtrips_and_persists() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let blob = vec![0x00, 0x01, 0xab, 0xff];

    store.set_credential(&rec.id, &blob).unwrap();
    assert_eq!(store.credential(&rec.id).unwrap(), Some(blob.clone()));
    assert_eq!(Store::new(&tmp.0).credential(&rec.id).unwrap(), Some(blob));
    // Metadata still loads as a normal box record.
    assert_eq!(store.get(&rec.id).unwrap().display_name, "A");
}

#[test]
fn credential_methods_error_on_missing_box() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let missing = BoxId::parse("ibx_0123456789ab").unwrap();
    assert!(matches!(
        store.credential(&missing),
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        store.set_credential(&missing, &[1, 2, 3]),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn corrupt_stored_credential_is_rejected() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    store.set_credential(&rec.id, &[1, 2, 3]).unwrap();

    let meta_path = store.layout().meta_path(&rec.id);
    let mut meta: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
    meta["password_dpapi"] = serde_json::Value::String("zzzz".to_string());
    std::fs::write(&meta_path, serde_json::to_string(&meta).unwrap()).unwrap();

    assert!(matches!(
        store.credential(&rec.id),
        Err(StoreError::Credential(_))
    ));
}
