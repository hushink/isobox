use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::box_lock::BoxLock;
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::{
    BoxMetaStore, BoxMetadata, FileSnapshotMetaStore, IsoboxStores, MetadataStoreError,
};
use isobox::runtime::{BoxState, BoxSummary};
use isobox::{BoxId, Policy};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

struct TempRoot(std::path::PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-box-meta-{}", BoxId::generate()));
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

#[derive(Clone, Default)]
struct MemoryBoxMetaStore {
    records: Arc<Mutex<HashMap<BoxId, BoxMetadata>>>,
}

impl BoxMetaStore for MemoryBoxMetaStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<BoxMetadata>, MetadataStoreError> {
        Ok(self.records.lock().unwrap().get(box_id).cloned())
    }

    fn put(&self, box_id: &BoxId, metadata: &BoxMetadata) -> Result<(), MetadataStoreError> {
        self.records
            .lock()
            .unwrap()
            .insert(box_id.clone(), metadata.clone());
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        self.records.lock().unwrap().remove(box_id);
        Ok(())
    }
}

fn stores_for(tmp: &TempRoot, memory: &Arc<MemoryBoxMetaStore>) -> IsoboxStores {
    IsoboxStores {
        snapshot_meta: Arc::new(FileSnapshotMetaStore::new(&tmp.0)),
        box_meta: memory.clone(),
    }
}

#[test]
fn box_metadata_template_and_archive_lifecycle() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryBoxMetaStore::default());
    let api = Isobox::with_stores(&tmp.0, Arc::new(NoopHelper), stores_for(&tmp, &memory));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let events = api.subscribe();

    let summaries = api.list_box_summaries().unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].box_id, rec.id);
    assert_eq!(summaries[0].state, BoxState::Stopped);
    assert!(!summaries[0].metadata.archived);
    assert!(summaries[0].metadata.template_id.is_none());
    assert!(summaries[0].active_session.is_none());
    assert!(api.box_metadata(&rec.id).unwrap().template_id.is_none());

    let template = BoxMetadata {
        archived: false,
        archived_at_ms: None,
        template_id: Some("browser-protection".to_string()),
        template_version: Some("4.2".to_string()),
    };
    api.set_box_metadata(&rec.id, &template).unwrap();
    let stored = api.box_metadata(&rec.id).unwrap();
    assert_eq!(stored.template_id.as_deref(), Some("browser-protection"));
    assert_eq!(stored.template_version.as_deref(), Some("4.2"));
    assert!(memory.get(&rec.id).unwrap().is_some());
    assert!(events.try_iter().any(|event| matches!(
        event.kind,
        isobox::EventKind::BoxMetadataChanged { box_id } if box_id == rec.id
    )));

    api.archive_box(&rec.id).unwrap();
    let archived = api.box_metadata(&rec.id).unwrap();
    assert!(archived.archived);
    assert!(archived.archived_at_ms.unwrap_or(0) > 0);
    assert_eq!(archived.template_id.as_deref(), Some("browser-protection"));
    assert_eq!(
        api.list_box_summaries().unwrap()[0].state,
        BoxState::Archived
    );
    assert!(events.try_iter().any(|event| matches!(
        event.kind,
        isobox::EventKind::BoxMetadataChanged { box_id } if box_id == rec.id
    )));
    let err = api
        .start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"))
        .unwrap_err();
    assert!(matches!(err, IsoboxError::BoxArchived(_)), "{err:?}");

    api.unarchive_box(&rec.id).unwrap();
    let unarchived = api.box_metadata(&rec.id).unwrap();
    assert!(!unarchived.archived);
    assert!(unarchived.archived_at_ms.is_none());
    assert_eq!(
        unarchived.template_id.as_deref(),
        Some("browser-protection")
    );
    assert_eq!(
        api.list_box_summaries().unwrap()[0].state,
        BoxState::Stopped
    );

    let lock = BoxLock::acquire(api.store().layout(), &rec.id).unwrap();
    assert!(matches!(
        api.archive_box(&rec.id),
        Err(IsoboxError::SessionActive(_))
    ));
    drop(lock);

    let json = serde_json::to_value(BoxSummary {
        box_id: rec.id.clone(),
        display_name: "A".to_string(),
        created_at_ms: 1,
        state: BoxState::Stopped,
        metadata: template.clone(),
        active_session: None,
    })
    .unwrap();
    assert_eq!(json["state"], "stopped");
    assert_eq!(json["metadata"]["template_id"], "browser-protection");
    assert_eq!(json["metadata"]["archived"], false);

    api.delete_box(&rec.id).unwrap();
    assert!(memory.get(&rec.id).unwrap().is_none());
}

#[test]
fn box_metadata_default_file_store_persists_across_instances() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    api.set_box_metadata(
        &rec.id,
        &BoxMetadata {
            archived: false,
            archived_at_ms: None,
            template_id: Some("strong-isolation".to_string()),
            template_version: Some("1".to_string()),
        },
    )
    .unwrap();
    api.archive_box(&rec.id).unwrap();
    drop(api);

    let reopened = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let metadata = reopened.box_metadata(&rec.id).unwrap();
    assert!(metadata.archived);
    assert_eq!(metadata.template_id.as_deref(), Some("strong-isolation"));
    let summaries = reopened.list_box_summaries().unwrap();
    assert_eq!(summaries[0].state, BoxState::Archived);
    assert!(
        reopened
            .store()
            .layout()
            .box_dir(&rec.id)
            .join("box-meta.json")
            .is_file()
    );
}

#[test]
fn missing_box_metadata_operations_report_not_found() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let missing = BoxId::parse("ibx_0123456789ab").unwrap();
    assert!(api.box_metadata(&missing).is_err());
    assert!(
        api.set_box_metadata(
            &missing,
            &BoxMetadata {
                archived: false,
                archived_at_ms: None,
                template_id: None,
                template_version: None,
            }
        )
        .is_err()
    );
    assert!(api.archive_box(&missing).is_err());
}
