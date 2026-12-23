use std::path::PathBuf;
use std::sync::Arc;

use isobox::api::{Isobox, IsoboxError};
use isobox::box_archive::BOX_ARCHIVE_VERSION;
use isobox::cleanup::CleanupPolicy;
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::net_rules::{NetworkRuleSet, NetworkRuleMode};
use isobox::persistence::BoxMetadata;
use isobox::process_rules::{ProcessRule, ProcessRuleAction, ProcessRuleSet};
use isobox::registry_rules::{RegistryRule, RegistryRuleSet};
use isobox::rules::{FileRule, RuleAccess, RuleAction, RuleSet};
use isobox::snapshot_policy::SnapshotPolicy;
use isobox::{BoxId, NetworkMode, NetworkPolicy, Policy, VirtualizationPolicy, WriteStrategy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-boxarc-{}", BoxId::generate()));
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

fn sample_policy() -> Policy {
    Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        network: NetworkPolicy {
            mode: NetworkMode::DenyAll,
            cidrs: Vec::new(),
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    }
}

fn sample_rules() -> RuleSet {
    RuleSet {
        rules: vec![FileRule {
            enabled: true,
            action: RuleAction::Block,
            access: RuleAccess::Write,
            path: r"C:\Windows\System32\drivers\etc\hosts".to_string(),
            process: Some("cmd.exe".to_string()),
        }],
    }
}

#[test]
fn export_and_import_box_archive_roundtrip() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api
        .create_box("Original Box", &sample_policy())
        .unwrap();
    let layout = api.store().layout();
    let profile = layout.profile_dir(&rec.id);
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(profile.join("doc.txt"), b"hello-box").unwrap();
    let virtual_file = layout
        .virtual_dir(&rec.id)
        .join("C")
        .join("Users")
        .join("host")
        .join("v.bin");
    std::fs::create_dir_all(virtual_file.parent().unwrap()).unwrap();
    std::fs::write(&virtual_file, b"virtual").unwrap();

    api.set_box_rules(&rec.id, &sample_rules()).unwrap();
    let registry_rules = RegistryRuleSet {
        rules: vec![RegistryRule {
            enabled: true,
            action: RuleAction::Isolate,
            access: RuleAccess::Write,
            path: r"HKLM\Software\Demo".to_string(),
            process: None,
        }],
    };
    api.set_box_registry_rules(&rec.id, &registry_rules)
        .unwrap();
    let process_rules = ProcessRuleSet {
        rules: vec![ProcessRule {
            enabled: true,
            action: ProcessRuleAction::Block,
            image: "bad.exe".to_string(),
        }],
    };
    api.set_box_process_rules(&rec.id, &process_rules)
        .unwrap();
    let network_rules = NetworkRuleSet {
        mode: NetworkRuleMode::AllowList,
        rules: Vec::new(),
    };
    api.set_box_network_rules(&rec.id, &network_rules)
        .unwrap();
    let cleanup = CleanupPolicy {
        clear_virtual_layer: true,
        clear_temp_files: false,
    };
    api.set_box_cleanup_policy(&rec.id, &cleanup).unwrap();
    let snapshot_policy = SnapshotPolicy {
        max_auto_snapshots: Some(2),
        ..Default::default()
    };
    api.set_box_snapshot_policy(&rec.id, &snapshot_policy)
        .unwrap();
    let metadata = BoxMetadata {
        archived: false,
        archived_at_ms: None,
        template_id: Some("template-7".to_string()),
        template_version: Some("3".to_string()),
    };
    api.set_box_metadata(&rec.id, &metadata).unwrap();
    let original_credential = api.store().credential(&rec.id).unwrap().unwrap();

    let archive_path = tmp.0.join("box.isobox");
    let info = api
        .export_box_archive(&rec.id, &archive_path)
        .unwrap();
    assert_eq!(info.path, archive_path);
    assert_eq!(info.display_name, "Original Box");
    assert_eq!(info.version, BOX_ARCHIVE_VERSION);
    assert_eq!(info.file_count, 2);
    assert_eq!(info.total_bytes, 9 + 7);
    assert!(archive_path.is_file());

    api.delete_box(&rec.id).unwrap();
    assert!(api.list_boxes().unwrap().is_empty());

    let imported = api.import_box_archive(&archive_path, None).unwrap();
    assert_ne!(imported.id, rec.id);
    assert_eq!(imported.display_name, "Original Box");
    assert_eq!(imported.policy, sample_policy());
    assert_eq!(api.box_metadata(&imported.id).unwrap(), metadata);
    assert_eq!(api.box_rules(&imported.id).unwrap(), sample_rules());
    assert_eq!(
        api.box_registry_rules(&imported.id).unwrap(),
        registry_rules
    );
    assert_eq!(
        api.box_process_rules(&imported.id).unwrap(),
        process_rules
    );
    assert_eq!(
        api.box_network_rules(&imported.id).unwrap(),
        network_rules
    );
    assert_eq!(api.box_cleanup_policy(&imported.id).unwrap(), cleanup);
    assert_eq!(
        api.box_snapshot_policy(&imported.id).unwrap(),
        snapshot_policy
    );
    let imported_profile = layout.profile_dir(&imported.id);
    assert_eq!(
        std::fs::read(imported_profile.join("doc.txt")).unwrap(),
        b"hello-box"
    );
    assert_eq!(
        std::fs::read(
            layout
                .virtual_dir(&imported.id)
                .join("C")
                .join("Users")
                .join("host")
                .join("v.bin")
        )
        .unwrap(),
        b"virtual"
    );
    let imported_credential = api.store().credential(&imported.id).unwrap().unwrap();
    assert_ne!(imported_credential, original_credential);

    let renamed = api
        .import_box_archive(&archive_path, Some("Imported Copy"))
        .unwrap();
    assert_eq!(renamed.display_name, "Imported Copy");
    assert_ne!(renamed.id, imported.id);
    assert_eq!(api.box_metadata(&renamed.id).unwrap(), metadata);

    let missing = api
        .export_box_archive(&BoxId::generate(), &tmp.0.join("missing.isobox"))
        .unwrap_err();
    assert!(matches!(missing, IsoboxError::Store(_)), "{missing:?}");
    assert!(matches!(
        api.export_box_archive(&imported.id, &archive_path),
        Err(IsoboxError::BoxArchive(_))
    ));
}

#[test]
fn import_rejects_malformed_or_unsafe_box_archives_without_creating_box() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = api.store().layout();
    let profile = layout.profile_dir(&rec.id);
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(profile.join("a.txt"), b"abc").unwrap();
    let archive_path = tmp.0.join("ok.isobox");
    api.export_box_archive(&rec.id, &archive_path).unwrap();
    let original = std::fs::read(&archive_path).unwrap();
    let manifest_len = u32::from_le_bytes(original[12..16].try_into().unwrap()) as usize;
    let manifest_start = 16;
    let data_start = manifest_start + manifest_len;
    let manifest: serde_json::Value =
        serde_json::from_slice(&original[manifest_start..data_start]).unwrap();

    let rewrite = |path: &std::path::Path, manifest: &serde_json::Value| {
        let mut out = Vec::new();
        out.extend_from_slice(&original[..8]);
        out.extend_from_slice(&BOX_ARCHIVE_VERSION.to_le_bytes());
        let m = serde_json::to_vec(manifest).unwrap();
        out.extend_from_slice(&(m.len() as u32).to_le_bytes());
        out.extend_from_slice(&m);
        out.extend_from_slice(&original[data_start..]);
        std::fs::write(path, out).unwrap();
    };

    let mut unsafe_manifest = manifest.clone();
    unsafe_manifest["entries"][0]["path"] = serde_json::json!("../escape.txt");
    let bad_path = tmp.0.join("unsafe.isobox");
    rewrite(&bad_path, &unsafe_manifest);
    let err = api.import_box_archive(&bad_path, None).unwrap_err();
    assert!(matches!(err, IsoboxError::BoxArchive(_)), "{err:?}");
    assert_eq!(api.list_boxes().unwrap().len(), 1);
    assert!(!tmp.0.join("escape.txt").exists());

    let mut duplicate_manifest = manifest.clone();
    let entry = duplicate_manifest["entries"][0].clone();
    duplicate_manifest["entries"]
        .as_array_mut()
        .unwrap()
        .push(entry);
    let duplicate = tmp.0.join("duplicate.isobox");
    rewrite(&duplicate, &duplicate_manifest);
    assert!(matches!(
        api.import_box_archive(&duplicate, None),
        Err(IsoboxError::BoxArchive(_))
    ));
    assert_eq!(api.list_boxes().unwrap().len(), 1);

    let mut bad_version = original.clone();
    bad_version[8..12].copy_from_slice(&99u32.to_le_bytes());
    let bad_version_path = tmp.0.join("version.isobox");
    std::fs::write(&bad_version_path, &bad_version).unwrap();
    assert!(matches!(
        api.import_box_archive(&bad_version_path, None),
        Err(IsoboxError::BoxArchive(_))
    ));

    let mut trailing = original.clone();
    trailing.push(0);
    let trailing_path = tmp.0.join("trailing.isobox");
    std::fs::write(&trailing_path, &trailing).unwrap();
    assert!(matches!(
        api.import_box_archive(&trailing_path, None),
        Err(IsoboxError::BoxArchive(_))
    ));

    let bad_magic_path = tmp.0.join("magic.isobox");
    let mut bad_magic = original.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    std::fs::write(&bad_magic_path, &bad_magic).unwrap();
    assert!(matches!(
        api.import_box_archive(&bad_magic_path, None),
        Err(IsoboxError::BoxArchive(_))
    ));
    assert_eq!(api.list_boxes().unwrap().len(), 1);

    let mut invalid_policy = manifest;
    invalid_policy["policy"]["network"]["mode"] = serde_json::json!("allow-list");
    invalid_policy["policy"]["network"]["cidrs"] = serde_json::json!([]);
    invalid_policy["policy"]["network"]["domains"] = serde_json::json!([]);
    let invalid_policy_path = tmp.0.join("invalid-policy.isobox");
    rewrite(&invalid_policy_path, &invalid_policy);
    assert!(matches!(
        api.import_box_archive(&invalid_policy_path, None),
        Err(IsoboxError::Store(_))
    ));
    assert_eq!(api.list_boxes().unwrap().len(), 1);
}
