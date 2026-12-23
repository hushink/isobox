use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::driver::{
    DRIVER_REGISTRY_RULE_PROTOCOL_VERSION, DriverBoxPolicy, DriverClient, DriverError,
    IOCTL_ISOBOX_SET_BOX_REGISTRY_RULES, encode_box_registry_rules,
};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::MetadataStoreError;
use isobox::registry_rules::{RegistryRule, RegistryRuleSet};
use isobox::rules::{RuleAccess, RuleAction, RuleSet, RuleStore};
use isobox::{BoxId, Policy, VirtualizationPolicy, WriteStrategy};

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-regrules-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn box_id() -> BoxId {
    BoxId::parse("ibx_0123456789ab").unwrap()
}

fn rule(action: RuleAction, access: RuleAccess, path: &str) -> RegistryRule {
    RegistryRule {
        enabled: true,
        action,
        access,
        path: path.to_string(),
        process: None,
    }
}

fn sample_rules() -> RegistryRuleSet {
    RegistryRuleSet {
        rules: vec![
            RegistryRule {
                process: Some("msedge.exe".to_string()),
                ..rule(
                    RuleAction::Isolate,
                    RuleAccess::Any,
                    r"HKCU\Software\Example\**",
                )
            },
            rule(
                RuleAction::Block,
                RuleAccess::Write,
                r"HKEY_LOCAL_MACHINE\Software\Protected",
            ),
        ],
    }
}

#[test]
fn registry_rules_validate_normalize_aliases_and_json() {
    let rules = sample_rules();
    let expanded = rules.expanded().unwrap();
    assert_eq!(expanded.rules[0].path, r"HKCU\Software\Example\**");
    assert_eq!(expanded.rules[1].path, r"HKLM\Software\Protected");
    assert_eq!(expanded.rules[0].action, RuleAction::Isolate);

    let aliases = RegistryRuleSet {
        rules: vec![
            rule(
                RuleAction::Allow,
                RuleAccess::Read,
                r"hkey_local_machine/Software/App",
            ),
            rule(RuleAction::Block, RuleAccess::Delete, r"HKCR\*\shell"),
            rule(RuleAction::Allow, RuleAccess::Any, r"HKU"),
        ],
    };
    let expanded = aliases.expanded().unwrap();
    assert_eq!(expanded.rules[0].path, r"HKLM\Software\App");
    assert_eq!(expanded.rules[1].path, r"HKLM\Software\Classes\*\shell");
    assert_eq!(expanded.rules[2].path, "HKU");

    let value = serde_json::to_value(&rules).unwrap();
    assert_eq!(value["rules"][0]["action"], "isolate");
    assert_eq!(value["rules"][0]["access"], "any");
    assert_eq!(value["rules"][0]["process"], "msedge.exe");
    assert_eq!(
        value["rules"][1]["path"],
        r"HKEY_LOCAL_MACHINE\Software\Protected"
    );
    let parsed: RegistryRuleSet = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, rules);

    for bad_path in [
        "",
        r"C:\Temp\x",
        r"HKLM\Software\..\Bad",
        r"HKLM\Software\\Bad",
        "HKLM\\Software\\Bad\n",
        r"HKXX\Software",
    ] {
        let bad = RegistryRuleSet {
            rules: vec![rule(RuleAction::Block, RuleAccess::Any, bad_path)],
        };
        assert!(
            bad.expanded().is_err(),
            "expected rejection for {bad_path:?}"
        );
    }
    let bad_process = RegistryRuleSet {
        rules: vec![RegistryRule {
            process: Some(r"bad\name.exe".to_string()),
            ..rule(RuleAction::Block, RuleAccess::Any, r"HKLM\Software")
        }],
    };
    assert!(bad_process.expanded().is_err());
    let too_many = RegistryRuleSet {
        rules: vec![rule(RuleAction::Block, RuleAccess::Any, r"HKLM\X"); 1025],
    };
    assert!(too_many.expanded().is_err());
}

#[derive(Default)]
struct MemoryStore {
    files: Mutex<Vec<(BoxId, RuleSet)>>,
    registry: Mutex<Vec<(BoxId, RegistryRuleSet)>>,
}

impl RuleStore for MemoryStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<RuleSet>, MetadataStoreError> {
        Ok(self
            .files
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == box_id)
            .map(|(_, rules)| rules.clone()))
    }

    fn put(&self, box_id: &BoxId, rules: &RuleSet) -> Result<(), MetadataStoreError> {
        self.files
            .lock()
            .unwrap()
            .push((box_id.clone(), rules.clone()));
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        self.files.lock().unwrap().retain(|(id, _)| id != box_id);
        self.registry.lock().unwrap().retain(|(id, _)| id != box_id);
        Ok(())
    }

    fn get_registry(&self, box_id: &BoxId) -> Result<Option<RegistryRuleSet>, MetadataStoreError> {
        Ok(self
            .registry
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == box_id)
            .map(|(_, rules)| rules.clone()))
    }

    fn put_registry(
        &self,
        box_id: &BoxId,
        rules: &RegistryRuleSet,
    ) -> Result<(), MetadataStoreError> {
        self.registry
            .lock()
            .unwrap()
            .push((box_id.clone(), rules.clone()));
        Ok(())
    }
}

struct FileOnlyStore;

impl RuleStore for FileOnlyStore {
    fn get(&self, _box_id: &BoxId) -> Result<Option<RuleSet>, MetadataStoreError> {
        Ok(None)
    }

    fn put(&self, _box_id: &BoxId, _rules: &RuleSet) -> Result<(), MetadataStoreError> {
        Ok(())
    }

    fn remove_box(&self, _box_id: &BoxId) -> Result<(), MetadataStoreError> {
        Ok(())
    }
}

fn virtualize_policy() -> Policy {
    Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    }
}

#[test]
fn registry_rule_store_is_injectable_and_default_store_writes_file() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryStore::default());
    let api = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), memory.clone());
    let rec = api.store().create("A", &virtualize_policy()).unwrap();
    api.set_box_registry_rules(&rec.id, &sample_rules())
        .unwrap();
    let stored = api.box_registry_rules(&rec.id).unwrap();
    assert_eq!(stored.rules.len(), 2);
    api.delete_box(&rec.id).unwrap();
    assert!(api.box_registry_rules(&rec.id).is_err());
    assert!(memory.get_registry(&rec.id).unwrap().is_none() || memory.get(&rec.id).is_err());

    let default_api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec2 = default_api
        .store()
        .create("B", &virtualize_policy())
        .unwrap();
    default_api
        .set_box_registry_rules(&rec2.id, &sample_rules())
        .unwrap();
    let path = default_api
        .store()
        .layout()
        .box_dir(&rec2.id)
        .join("registry_rules.json");
    assert!(path.is_file());
    let parsed: RegistryRuleSet =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed.rules.len(), 2);

    let legacy = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), Arc::new(FileOnlyStore));
    let rec3 = legacy.store().create("C", &virtualize_policy()).unwrap();
    let err = legacy
        .set_box_registry_rules(&rec3.id, &sample_rules())
        .unwrap_err();
    assert!(matches!(err, IsoboxError::Persistence(_)), "{err:?}");
}

#[test]
fn registry_rules_require_virtualize_file_policy_before_session_start() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryStore::default());
    let api = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), memory);
    let rec = api.store().create("A", &Policy::default()).unwrap();
    api.set_box_registry_rules(&rec.id, &sample_rules())
        .unwrap();
    let err = api
        .start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"))
        .unwrap_err();
    assert!(matches!(err, IsoboxError::RegistryRules(_)), "{err:?}");
}

#[test]
fn start_session_materializes_registry_rules_for_helper() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryStore::default());
    let api = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), memory);
    let rec = api.store().create("A", &virtualize_policy()).unwrap();
    api.set_box_registry_rules(&rec.id, &sample_rules())
        .unwrap();
    let _ = api.start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"));
    let path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("registry_rules.json");
    assert!(path.is_file(), "registry rules cache must exist for helper");
    let parsed: RegistryRuleSet =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed.rules.len(), 2);
}

#[test]
fn registry_rules_wire_contract() {
    assert_eq!(IOCTL_ISOBOX_SET_BOX_REGISTRY_RULES, 0x0022_A024);
    assert_eq!(DRIVER_REGISTRY_RULE_PROTOCOL_VERSION, 1);
    let rules = RegistryRuleSet {
        rules: vec![RegistryRule {
            process: Some("msedge.exe".to_string()),
            ..rule(
                RuleAction::Isolate,
                RuleAccess::Write,
                r"HKLM\Software\Example\**",
            )
        }],
    };
    let bytes = encode_box_registry_rules(&box_id(), &rules).unwrap();
    let mut pos = 0;
    let version = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
    pos += 4;
    assert_eq!(version, 1);
    let id_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let id: String = String::from_utf16(
        &bytes[pos..pos + id_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(id, "ibx_0123456789ab");
    pos += id_len;
    assert_eq!(
        u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()),
        1
    );
    pos += 4;
    assert_eq!(
        u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()),
        1
    );
    pos += 4;
    assert_eq!(
        u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()),
        1
    );
    pos += 4;
    assert_eq!(
        u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()),
        2
    );
    pos += 4;
    let proc_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let proc: String = String::from_utf16(
        &bytes[pos..pos + proc_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(proc, "msedge.exe");
    pos += proc_len;
    let path_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let path: String = String::from_utf16(
        &bytes[pos..pos + path_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(path, r"HKLM\Software\Example\**");
    pos += path_len;
    assert_eq!(pos, bytes.len());

    struct FakeDriver;
    impl DriverClient for FakeDriver {
        fn set_box_policy(&self, _policy: &DriverBoxPolicy) -> Result<(), DriverError> {
            unreachable!()
        }
        fn remove_box(&self, _box_id: &BoxId) -> Result<(), DriverError> {
            unreachable!()
        }
        fn set_box_registry_rules(
            &self,
            got_box_id: &BoxId,
            got: &RegistryRuleSet,
        ) -> Result<(), DriverError> {
            assert_eq!(got_box_id, &box_id());
            assert_eq!(got.rules.len(), 1);
            Ok(())
        }
    }
    isobox::driver::apply_box_registry_rules(&FakeDriver, &box_id(), &rules).unwrap();
}
