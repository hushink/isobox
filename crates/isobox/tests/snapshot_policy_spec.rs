use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::{MetadataStoreError, SnapshotInfo, SnapshotKind};
use isobox::snapshot_policy::{
    FileSnapshotPolicyStore, SnapshotPolicy, SnapshotPolicyError, SnapshotPolicyStore,
};
use isobox::{BoxId, Policy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("isobox-snap-policy-{}", BoxId::generate()));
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

struct MemorySnapshotPolicyStore {
    items: Mutex<Vec<(BoxId, SnapshotPolicy)>>,
}

impl SnapshotPolicyStore for MemorySnapshotPolicyStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<SnapshotPolicy>, MetadataStoreError> {
        Ok(self
            .items
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == box_id)
            .map(|(_, policy)| policy.clone()))
    }

    fn put(&self, box_id: &BoxId, policy: &SnapshotPolicy) -> Result<(), MetadataStoreError> {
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

fn install_metadata(
    api: &Isobox,
    id: &BoxId,
    entries: &[(&str, u64, SnapshotKind, u64)],
) {
    let layout = api.store().layout();
    for (name, _, _, _) in entries {
        isobox::snapshot::create(&layout, id, name).unwrap();
    }
    let mut map = BTreeMap::new();
    for (name, created_at_ms, kind, size_bytes) in entries {
        map.insert(
            (*name).to_string(),
            SnapshotInfo {
                name: (*name).to_string(),
                created_at_ms: *created_at_ms,
                kind: *kind,
                size_bytes: *size_bytes,
                file_count: 1,
            },
        );
    }
    let path = layout.box_dir(id).join("snapshot-meta.json");
    std::fs::write(path, serde_json::to_vec_pretty(&map).unwrap()).unwrap();
}

#[test]
fn snapshot_policy_model_json_and_validation() {
    let default = SnapshotPolicy::default();
    assert!(default.is_empty());
    assert!(!default.snapshot_on_session_start);
    assert!(!default.snapshot_on_session_end);
    assert_eq!(default.auto_snapshot_interval_secs, None);
    assert_eq!(default.max_auto_snapshots, None);
    assert_eq!(default.max_auto_bytes, None);

    let policy = SnapshotPolicy {
        snapshot_on_session_start: true,
        snapshot_on_session_end: true,
        auto_snapshot_interval_secs: Some(1200),
        max_auto_snapshots: Some(5),
        max_auto_bytes: Some(1024 * 1024),
    };
    assert!(!policy.is_empty());
    let value = serde_json::to_value(&policy).unwrap();
    assert_eq!(value["snapshot_on_session_start"], true);
    assert_eq!(value["snapshot_on_session_end"], true);
    assert_eq!(value["auto_snapshot_interval_secs"], 1200);
    assert_eq!(value["max_auto_snapshots"], 5);
    assert_eq!(value["max_auto_bytes"], 1024 * 1024);
    let parsed: SnapshotPolicy = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, policy);
    assert!(serde_json::from_str::<SnapshotPolicy>(r#"{"unknown":1}"#).is_err());

    assert!(policy.validate().is_ok());
    let mut bad = policy.clone();
    bad.auto_snapshot_interval_secs = Some(0);
    assert!(matches!(bad.validate(), Err(SnapshotPolicyError::InvalidPolicy(_))));
    let mut bad = policy.clone();
    bad.max_auto_snapshots = Some(0);
    assert!(matches!(bad.validate(), Err(SnapshotPolicyError::InvalidPolicy(_))));
    let mut bad = policy;
    bad.max_auto_bytes = Some(0);
    assert!(matches!(bad.validate(), Err(SnapshotPolicyError::InvalidPolicy(_))));
}

#[test]
fn snapshot_policy_store_is_injectable_and_cleaned_on_delete() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemorySnapshotPolicyStore {
        items: Mutex::new(Vec::new()),
    });
    let api =
        Isobox::with_snapshot_policy_store(&tmp.0, Arc::new(NoopHelper), memory.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    assert_eq!(
        api.box_snapshot_policy(&rec.id).unwrap(),
        SnapshotPolicy::default()
    );
    let policy = SnapshotPolicy {
        snapshot_on_session_start: true,
        auto_snapshot_interval_secs: Some(600),
        ..Default::default()
    };
    api.set_box_snapshot_policy(&rec.id, &policy).unwrap();
    assert_eq!(api.box_snapshot_policy(&rec.id).unwrap(), policy);
    api.delete_box(&rec.id).unwrap();
    assert!(memory.get(&rec.id).unwrap().is_none());
    assert!(api.box_snapshot_policy(&rec.id).is_err());
}

#[test]
fn default_snapshot_policy_store_writes_box_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let policy = SnapshotPolicy {
        snapshot_on_session_end: true,
        max_auto_snapshots: Some(3),
        ..Default::default()
    };
    api.set_box_snapshot_policy(&rec.id, &policy).unwrap();
    let path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("snapshot_policy.json");
    assert!(path.is_file());
    let parsed: SnapshotPolicy =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed, policy);
    let store = FileSnapshotPolicyStore::new(tmp.0.clone());
    assert_eq!(store.get(&rec.id).unwrap(), Some(policy.clone()));
    api.set_box_snapshot_policy(&rec.id, &SnapshotPolicy::default())
        .unwrap();
    assert!(!path.exists());

    let mut bad = policy;
    bad.max_auto_snapshots = Some(0);
    assert!(matches!(
        api.set_box_snapshot_policy(&rec.id, &bad),
        Err(IsoboxError::SnapshotPolicy(_))
    ));
}

#[test]
fn invalid_stored_policy_rejects_session_start() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemorySnapshotPolicyStore {
        items: Mutex::new(Vec::new()),
    });
    let api =
        Isobox::with_snapshot_policy_store(&tmp.0, Arc::new(NoopHelper), memory.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    api.set_box_snapshot_policy(
        &rec.id,
        &SnapshotPolicy {
            auto_snapshot_interval_secs: Some(0),
            ..Default::default()
        },
    )
    .unwrap_err();
    memory
        .items
        .lock()
        .unwrap()
        .push((
            rec.id.clone(),
            SnapshotPolicy {
                snapshot_on_session_start: true,
                auto_snapshot_interval_secs: Some(0),
                ..Default::default()
            },
        ));
    let err = api
        .start_session(
            &rec.id,
            &StartSpec::new(r"C:\Windows\System32\notepad.exe"),
        )
        .unwrap_err();
    assert!(matches!(err, IsoboxError::SnapshotPolicy(_)), "{err:?}");
    assert!(api.list_snapshot_info(&rec.id).unwrap().is_empty());
}

#[test]
fn retention_prunes_only_auto_snapshots_by_count_and_bytes() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    install_metadata(
        &api,
        &rec.id,
        &[
            ("manual-old", 10, SnapshotKind::Manual, 900),
            ("auto-1", 100, SnapshotKind::Auto, 100),
            ("auto-2", 200, SnapshotKind::Auto, 200),
            ("auto-3", 300, SnapshotKind::Auto, 300),
            ("auto-4", 400, SnapshotKind::Auto, 400),
            ("pre-restore-old", 50, SnapshotKind::PreRestore, 50),
        ],
    );
    api.set_box_snapshot_policy(
        &rec.id,
        &SnapshotPolicy {
            max_auto_snapshots: Some(2),
            ..Default::default()
        },
    )
    .unwrap();
    let outcome = api.apply_snapshot_retention(&rec.id).unwrap();
    assert_eq!(outcome.deleted, vec!["auto-1", "auto-2"]);
    assert_eq!(outcome.freed_bytes, 300);

    let layout = api.store().layout();
    assert!(layout.snapshot_dir(&rec.id, "auto-1").unwrap().exists() == false);
    assert!(layout.snapshot_dir(&rec.id, "auto-2").unwrap().exists() == false);
    assert!(layout.snapshot_dir(&rec.id, "auto-3").unwrap().is_dir());
    assert!(layout.snapshot_dir(&rec.id, "auto-4").unwrap().is_dir());
    assert!(layout.snapshot_dir(&rec.id, "manual-old").unwrap().is_dir());
    assert!(layout
        .snapshot_dir(&rec.id, "pre-restore-old")
        .unwrap()
        .is_dir());
    let names: Vec<String> = api
        .list_snapshot_info(&rec.id)
        .unwrap()
        .into_iter()
        .map(|info| info.name)
        .collect();
    assert_eq!(
        names,
        vec!["manual-old", "pre-restore-old", "auto-3", "auto-4"]
    );

    api.set_box_snapshot_policy(
        &rec.id,
        &SnapshotPolicy {
            max_auto_snapshots: Some(10),
            max_auto_bytes: Some(300),
            ..Default::default()
        },
    )
    .unwrap();
    let outcome = api.apply_snapshot_retention(&rec.id).unwrap();
    assert_eq!(outcome.deleted, vec!["auto-3"]);
    assert_eq!(outcome.freed_bytes, 300);
    let remaining = api.list_snapshot_info(&rec.id).unwrap();
    assert!(remaining.iter().any(|info| info.name == "auto-4"));
    assert!(remaining.iter().any(|info| info.name == "manual-old"));
    assert!(remaining.iter().any(|info| info.name == "pre-restore-old"));
}

#[test]
fn run_snapshot_policy_creates_due_auto_snapshots_and_enforces_retention() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    assert!(api.run_snapshot_policy(&rec.id).unwrap().is_none());

    api.set_box_snapshot_policy(
        &rec.id,
        &SnapshotPolicy {
            auto_snapshot_interval_secs: Some(3600),
            max_auto_snapshots: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    let first = api.run_snapshot_policy(&rec.id).unwrap().unwrap();
    assert_eq!(first.kind, SnapshotKind::Auto);
    assert!(first.name.starts_with("auto-"));
    assert!(api.run_snapshot_policy(&rec.id).unwrap().is_none());
    assert_eq!(api.list_snapshot_info(&rec.id).unwrap().len(), 1);

    // Simulate an elapsed interval by aging the persisted auto snapshot.
    let meta_path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("snapshot-meta.json");
    let mut map: BTreeMap<String, SnapshotInfo> =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    for info in map.values_mut() {
        info.created_at_ms = 1;
    }
    std::fs::write(&meta_path, serde_json::to_vec_pretty(&map).unwrap()).unwrap();

    let second = api.run_snapshot_policy(&rec.id).unwrap().unwrap();
    assert_eq!(second.kind, SnapshotKind::Auto);
    assert_ne!(second.name, first.name);
    let infos = api.list_snapshot_info(&rec.id).unwrap();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].name, second.name);
    assert!(!api
        .store()
        .layout()
        .snapshot_dir(&rec.id, &first.name)
        .unwrap()
        .exists());
}
