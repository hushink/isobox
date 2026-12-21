use isobox::{
    BoxId, Mapping, MappingAccess, NetworkMode, NetworkPolicy, Policy, RegistryMapping, Store,
    StoreError, UiRestrictions,
};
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
fn create_persists_box_layout() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let policy = Policy {
        auto_read_only_exe_dir: false,
        ..Policy::default()
    };
    let rec = store.create("浏览器沙盒", &policy).unwrap();
    assert_eq!(rec.display_name, "浏览器沙盒");
    assert_eq!(rec.policy, policy);
    assert!(rec.created_at_ms > 0);

    let layout = store.layout();
    assert!(layout.box_dir(&rec.id).is_dir());
    assert!(layout.profile_dir(&rec.id).is_dir());
    assert!(layout.snapshots_dir(&rec.id).is_dir());
    assert!(layout.meta_path(&rec.id).is_file());
    let policy_text = std::fs::read_to_string(layout.policy_path(&rec.id)).unwrap();
    assert_eq!(toml::from_str::<Policy>(&policy_text).unwrap(), policy);
}

#[test]
fn create_rejects_invalid_policy_and_leaves_no_box() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let bad = Policy {
        mappings: vec![Mapping {
            host_path: PathBuf::from(r"relative"),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    let err = store.create("x", &bad).unwrap_err();
    assert!(matches!(err, StoreError::InvalidPolicy(_)), "{err:?}");
    assert!(store.list().unwrap().is_empty());
    let boxes = store.layout().boxes_dir();
    assert!(!boxes.exists() || std::fs::read_dir(&boxes).unwrap().next().is_none());
}

#[test]
fn display_name_is_validated() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let too_long = "a".repeat(65);
    for bad in ["", "   ", "\t", "a\nb", too_long.as_str()] {
        let err = store.create(bad, &Policy::default()).unwrap_err();
        assert!(
            matches!(err, StoreError::InvalidName(_)),
            "{bad:?}: {err:?}"
        );
    }
    assert!(store.create(&"a".repeat(64), &Policy::default()).is_ok());
    assert!(
        store
            .create(" 名字 with space ", &Policy::default())
            .is_ok()
    );
}

#[test]
fn list_on_fresh_store_is_empty() {
    let tmp = TempRoot::new();
    assert!(tmp.store().list().unwrap().is_empty());
}

#[test]
fn get_and_list_roundtrip() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let a = store.create("A", &Policy::default()).unwrap();
    let b = store.create("B", &Policy::default()).unwrap();

    assert_eq!(store.get(&a.id).unwrap(), a);
    assert_eq!(store.get(&b.id).unwrap(), b);

    let mut expected = vec![a, b];
    expected.sort_by(|x, y| x.id.cmp(&y.id));
    assert_eq!(store.list().unwrap(), expected);
}

#[test]
fn list_ignores_non_box_entries() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let boxes = store.layout().boxes_dir();
    std::fs::create_dir_all(boxes.join("junk")).unwrap();
    std::fs::write(boxes.join("readme.txt"), "x").unwrap();
    assert!(store.list().unwrap().is_empty());
}

#[test]
fn save_policy_updates_persisted_policy() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let new_policy = Policy {
        network: NetworkPolicy {
            mode: NetworkMode::DenyAll,
            cidrs: vec![],
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ui_restrictions: UiRestrictions {
            block_clipboard_read: false,
            ..UiRestrictions::default()
        },
        ..Policy::default()
    };
    store.save_policy(&rec.id, &new_policy).unwrap();
    assert_eq!(store.get(&rec.id).unwrap().policy, new_policy);
    assert_eq!(store.list().unwrap()[0].policy, new_policy);
}

#[test]
fn save_policy_rejects_invalid_policy_and_keeps_old() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let bad = Policy {
        mappings: vec![Mapping {
            host_path: PathBuf::from(r"C:\"),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    assert!(matches!(
        store.save_policy(&rec.id, &bad),
        Err(StoreError::InvalidPolicy(_))
    ));
    assert_eq!(store.get(&rec.id).unwrap().policy, Policy::default());
}

#[test]
fn save_policy_for_missing_box_is_not_found() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let id = BoxId::parse("ibx_0123456789ab").unwrap();
    assert!(matches!(
        store.save_policy(&id, &Policy::default()),
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(store.get(&id), Err(StoreError::NotFound(_))));
}

#[test]
fn remove_deletes_box_and_is_not_found_afterwards() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    store.remove(&rec.id).unwrap();
    assert!(!store.layout().box_dir(&rec.id).exists());
    assert!(store.list().unwrap().is_empty());
    assert!(matches!(store.get(&rec.id), Err(StoreError::NotFound(_))));
    assert!(matches!(
        store.remove(&rec.id),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn mapping_grants_roundtrip_and_persist() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    assert!(store.mapping_grants(&rec.id).unwrap().is_empty());

    let grants = vec![
        Mapping {
            host_path: PathBuf::from(r"C:\Data\In"),
            access: MappingAccess::ReadOnly,
        },
        Mapping {
            host_path: PathBuf::from(r"D:\Out"),
            access: MappingAccess::ReadWrite,
        },
    ];
    store.save_mapping_grants(&rec.id, &grants).unwrap();
    assert_eq!(store.mapping_grants(&rec.id).unwrap(), grants);
    assert_eq!(Store::new(&tmp.0).mapping_grants(&rec.id).unwrap(), grants);

    let missing = BoxId::parse("ibx_0123456789ab").unwrap();
    assert!(matches!(
        store.save_mapping_grants(&missing, &grants),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn writes_replace_files_without_leaving_temp_files() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    let new_policy = Policy {
        auto_read_only_exe_dir: false,
        ..Policy::default()
    };
    store.save_policy(&rec.id, &new_policy).unwrap();
    let grants = vec![Mapping {
        host_path: PathBuf::from(r"C:\Data\In"),
        access: MappingAccess::ReadOnly,
    }];
    store.save_mapping_grants(&rec.id, &grants).unwrap();

    assert_eq!(store.get(&rec.id).unwrap().policy, new_policy);
    assert_eq!(store.mapping_grants(&rec.id).unwrap(), grants);
    let box_dir = store.layout().box_dir(&rec.id);
    for entry in std::fs::read_dir(&box_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".tmp-"), "temp file left behind: {name}");
    }
}

#[test]
fn registry_grants_roundtrip_and_persist() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    assert!(store.registry_grants(&rec.id).unwrap().is_empty());

    let grants = vec![
        RegistryMapping {
            key: r"HKLM\SOFTWARE\IsBoxTest\One".to_string(),
            access: MappingAccess::ReadOnly,
        },
        RegistryMapping {
            key: r"HKLM\SOFTWARE\IsBoxTest\Two".to_string(),
            access: MappingAccess::ReadWrite,
        },
    ];
    store.save_registry_grants(&rec.id, &grants).unwrap();
    assert_eq!(store.registry_grants(&rec.id).unwrap(), grants);
    assert_eq!(Store::new(&tmp.0).registry_grants(&rec.id).unwrap(), grants);
    for entry in std::fs::read_dir(store.layout().box_dir(&rec.id)).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".tmp-"), "temp file left behind: {name}");
    }

    let missing = BoxId::parse("ibx_0123456789ab").unwrap();
    assert!(matches!(
        store.save_registry_grants(&missing, &grants),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn virtualization_active_defaults_false_and_persists() {
    let tmp = TempRoot::new();
    let store = tmp.store();
    let rec = store.create("A", &Policy::default()).unwrap();
    assert!(!store.virtualization_active(&rec.id).unwrap());

    store.set_virtualization_active(&rec.id, true).unwrap();
    assert!(store.virtualization_active(&rec.id).unwrap());
    assert!(Store::new(&tmp.0).virtualization_active(&rec.id).unwrap());
    store.set_virtualization_active(&rec.id, false).unwrap();
    assert!(!store.virtualization_active(&rec.id).unwrap());

    let missing = BoxId::parse("ibx_0123456789ab").unwrap();
    assert!(matches!(
        store.set_virtualization_active(&missing, true),
        Err(StoreError::NotFound(_))
    ));
    for entry in std::fs::read_dir(store.layout().box_dir(&rec.id)).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".tmp-"), "temp file left behind: {name}");
    }
}
