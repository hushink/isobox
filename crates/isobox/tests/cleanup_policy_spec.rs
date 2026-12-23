use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use isobox::api::Isobox;
use isobox::cleanup::{CleanupPolicy, CleanupPolicyStore, FileCleanupPolicyStore};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::MetadataStoreError;
use isobox::{BoxId, Policy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("isobox-cleanup-test-{}", BoxId::generate()));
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
fn cleanup_policy_defaults_and_roundtrips() {
    let default = CleanupPolicy::default();
    assert!(!default.clear_virtual_layer);
    assert!(!default.clear_temp_files);
    assert!(default.is_empty());

    let policy = CleanupPolicy {
        clear_virtual_layer: true,
        clear_temp_files: true,
    };
    assert!(!policy.is_empty());
    let value = serde_json::to_value(&policy).unwrap();
    assert_eq!(value["clear_virtual_layer"], true);
    assert_eq!(value["clear_temp_files"], true);
    let parsed: CleanupPolicy = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, policy);
}

struct MemoryCleanupStore {
    items: Mutex<Vec<(BoxId, CleanupPolicy)>>,
}

impl CleanupPolicyStore for MemoryCleanupStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<CleanupPolicy>, MetadataStoreError> {
        Ok(self
            .items
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == box_id)
            .map(|(_, policy)| policy.clone()))
    }

    fn put(&self, box_id: &BoxId, policy: &CleanupPolicy) -> Result<(), MetadataStoreError> {
        let mut items = self.items.lock().unwrap();
        items.retain(|(id, _)| id != box_id);
        if !policy.is_empty() {
            items.push((box_id.clone(), policy.clone()));
        }
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        self.items.lock().unwrap().retain(|(id, _)| id != box_id);
        Ok(())
    }
}

#[test]
fn cleanup_policy_store_is_injectable_and_cleaned_on_delete() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryCleanupStore {
        items: Mutex::new(Vec::new()),
    });
    let api = Isobox::with_cleanup_policy_store(&tmp.0, Arc::new(NoopHelper), memory.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let policy = CleanupPolicy {
        clear_virtual_layer: true,
        clear_temp_files: false,
    };
    api.set_box_cleanup_policy(&rec.id, &policy).unwrap();
    assert_eq!(api.box_cleanup_policy(&rec.id).unwrap(), policy);
    api.delete_box(&rec.id).unwrap();
    assert!(memory.get(&rec.id).unwrap().is_none());
    assert!(api.box_cleanup_policy(&rec.id).is_err());
}

#[test]
fn default_cleanup_policy_store_writes_box_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let policy = CleanupPolicy {
        clear_virtual_layer: false,
        clear_temp_files: true,
    };
    api.set_box_cleanup_policy(&rec.id, &policy).unwrap();
    let path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("cleanup_policy.json");
    assert!(path.is_file());
    let parsed: CleanupPolicy =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed, policy);
    let store = FileCleanupPolicyStore::new(tmp.0.clone());
    assert_eq!(store.get(&rec.id).unwrap(), Some(policy));
}
