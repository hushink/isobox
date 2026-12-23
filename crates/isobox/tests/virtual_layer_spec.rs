use std::path::PathBuf;
use std::sync::Arc;

use isobox::api::{Isobox, IsoboxError};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::snapshot::DiffChange;
use isobox::virtual_layer::{VirtualLayerQuery, VirtualLayerRecord};
use isobox::{BoxId, Policy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-virtlayer-{}", BoxId::generate()));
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

fn virtual_path_for_host(
    layout: &isobox::Layout,
    id: &BoxId,
    host: &str,
    tombstone: bool,
) -> PathBuf {
    let mut parts = host.split('\\');
    let drive = parts.next().unwrap().trim_end_matches(':');
    let mut path = layout.virtual_dir(id);
    if tombstone {
        path.push(".tombstones");
    }
    path.push(drive);
    for part in parts {
        path.push(part);
    }
    path
}

#[test]
fn virtual_layer_lists_added_modified_and_tombstoned_files() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = api.store().layout();

    // A real host file under the temp root gives us a Modified entry.
    let host_existing = tmp.0.join("host-existing.txt");
    std::fs::write(&host_existing, b"old").unwrap();
    let host_existing_s = host_existing.to_string_lossy().to_string();
    let host_existing_upper = host_existing_s.clone();
    let modified_virtual =
        virtual_path_for_host(layout, &rec.id, host_existing_upper.as_str(), false);
    std::fs::create_dir_all(modified_virtual.parent().unwrap()).unwrap();
    std::fs::write(&modified_virtual, b"newdata").unwrap();

    let missing_host = format!(r"C:\__isobox_missing_{}\added.txt", BoxId::generate());
    let added_virtual = virtual_path_for_host(layout, &rec.id, missing_host.as_str(), false);
    std::fs::create_dir_all(added_virtual.parent().unwrap()).unwrap();
    std::fs::write(&added_virtual, b"hello").unwrap();

    let deleted_host = format!(r"C:\__isobox_missing_{}\deleted.txt", BoxId::generate());
    let tombstone_virtual = virtual_path_for_host(layout, &rec.id, deleted_host.as_str(), true);
    std::fs::create_dir_all(tombstone_virtual.parent().unwrap()).unwrap();
    std::fs::write(&tombstone_virtual, b"").unwrap();

    let page = api
        .virtual_layer(&rec.id, &VirtualLayerQuery::default())
        .unwrap();
    assert_eq!(page.total, 3);
    assert!(!page.has_more);
    assert_eq!(page.entries.len(), 3);

    let modified = page
        .entries
        .iter()
        .find(|e| e.host_path == host_existing_s)
        .expect("modified entry");
    assert_eq!(
        modified,
        &VirtualLayerRecord {
            host_path: host_existing_s.clone(),
            virtual_path: modified_virtual.clone(),
            change: DiffChange::Modified,
            is_tombstone: false,
            size_bytes: 7,
        }
    );
    let added = page
        .entries
        .iter()
        .find(|e| e.host_path == missing_host)
        .expect("added entry");
    assert_eq!(added.change, DiffChange::Added);
    assert!(!added.is_tombstone);
    assert_eq!(added.size_bytes, 5);
    assert_eq!(added.virtual_path, added_virtual);
    let removed = page
        .entries
        .iter()
        .find(|e| e.host_path == deleted_host)
        .expect("removed entry");
    assert_eq!(removed.change, DiffChange::Removed);
    assert!(removed.is_tombstone);
    assert_eq!(removed.size_bytes, 0);
    assert_eq!(removed.virtual_path, tombstone_virtual);

    let added_only = api
        .virtual_layer(
            &rec.id,
            &VirtualLayerQuery {
                change: Some(DiffChange::Added),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(added_only.total, 1);
    assert_eq!(added_only.entries[0].host_path, missing_host);

    let tomb_only = api
        .virtual_layer(
            &rec.id,
            &VirtualLayerQuery {
                is_tombstone: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(tomb_only.total, 1);
    assert!(tomb_only.entries[0].is_tombstone);

    let by_path = api
        .virtual_layer(
            &rec.id,
            &VirtualLayerQuery {
                path_contains: Some("HOST-EXISTING".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(by_path.total, 1);
    assert_eq!(by_path.entries[0].host_path, host_existing_s);

    let page1 = api
        .virtual_layer(
            &rec.id,
            &VirtualLayerQuery {
                limit: 1,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(page1.total, 3);
    assert_eq!(page1.entries.len(), 1);
    assert!(page1.has_more);
    assert_eq!(page1.offset, 0);
    let page2 = api
        .virtual_layer(
            &rec.id,
            &VirtualLayerQuery {
                offset: 1,
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(page2.entries.len(), 2);
    assert!(!page2.has_more);
    assert_eq!(page2.offset, 1);

    assert!(matches!(
        api.virtual_layer(
            &rec.id,
            &VirtualLayerQuery {
                limit: 5001,
                ..Default::default()
            }
        ),
        Err(IsoboxError::VirtualLayer(_))
    ));
}

#[test]
fn virtual_layer_empty_or_missing_box() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let page = api
        .virtual_layer(&rec.id, &VirtualLayerQuery::default())
        .unwrap();
    assert_eq!(page.total, 0);
    assert!(page.entries.is_empty());
    assert!(!page.has_more);

    let missing = BoxId::generate();
    assert!(matches!(
        api.virtual_layer(&missing, &VirtualLayerQuery::default()),
        Err(IsoboxError::Store(_))
    ));
}
