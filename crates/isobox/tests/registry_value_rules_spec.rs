use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::driver::{
    DRIVER_REGISTRY_VALUE_RULE_PROTOCOL_VERSION, DriverBoxPolicy, DriverClient, DriverError,
    IOCTL_ISOBOX_SET_BOX_REGISTRY_VALUE_RULES, apply_box_registry_value_rules,
    encode_box_registry_value_rules,
};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::MetadataStoreError;
use isobox::registry_value_rules::{
    RegistryValueRule, RegistryValueRuleError, RegistryValueRuleSet, MAX_REGISTRY_VALUE_RULES,
};
use isobox::rules::{RuleAccess, RuleAction, RuleSet, RuleStore};
use isobox::{BoxId, Policy, VirtualizationPolicy, WriteStrategy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("isobox-regval-test-{}", BoxId::generate()));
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

fn rule(
    action: RuleAction,
    access: RuleAccess,
    path: &str,
    value: &str,
) -> RegistryValueRule {
    RegistryValueRule {
        enabled: true,
        action,
        access,
        path: path.to_string(),
        value: value.to_string(),
        process: None,
    }
}

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

#[test]
fn registry_value_rules_validate_and_serialize() {
    let rules = RegistryValueRuleSet {
        rules: vec![
            RegistryValueRule {
                process: Some("cmd.exe".to_string()),
                ..rule(
                    RuleAction::Block,
                    RuleAccess::Write,
                    r"HKEY_LOCAL_MACHINE\Software\Test",
                    "Secret*",
                )
            },
            rule(
                RuleAction::Isolate,
                RuleAccess::Any,
                r"HKLM\Software\Test",
                "Run*",
            ),
            rule(
                RuleAction::Allow,
                RuleAccess::Read,
                r"HKCR\Interface",
                "ThreadingModel",
            ),
        ],
    };
    rules.validate().unwrap();
    let expanded = rules.expanded().unwrap();
    assert_eq!(expanded.rules[0].path, r"HKLM\Software\Test");
    assert_eq!(expanded.rules[1].path, r"HKLM\Software\Test");
    assert_eq!(expanded.rules[2].path, r"HKLM\Software\Classes\Interface");
    let value = serde_json::to_value(&expanded).unwrap();
    assert_eq!(value["rules"][0]["action"], "block");
    assert_eq!(value["rules"][0]["access"], "write");
    assert_eq!(value["rules"][0]["path"], r"HKLM\Software\Test");
    assert_eq!(value["rules"][0]["value"], "Secret*");
    assert_eq!(value["rules"][0]["process"], "cmd.exe");
    let parsed: RegistryValueRuleSet = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, expanded);
    assert!(RegistryValueRuleSet::default().is_empty());

    let too_many = RegistryValueRuleSet {
        rules: vec![rule(RuleAction::Block, RuleAccess::Any, r"HKLM\Software\X", "v"); MAX_REGISTRY_VALUE_RULES + 1],
    };
    assert!(matches!(
        too_many.validate(),
        Err(RegistryValueRuleError::InvalidRule(_))
    ));
    for (path, value) in [
        ("not-a-root", "v"),
        (r"HKLM\Software\..\X", "v"),
        (r"HKLM\Software\X", ""),
        (r"HKLM\Software\X", "bad\\value"),
        (r"HKLM\Software\X", "bad/value"),
        (r"HKLM\Software\X", "bad\nvalue"),
        (r"HKLM\Software\X", ".."),
    ] {
        assert!(
            RegistryValueRuleSet {
                rules: vec![rule(RuleAction::Block, RuleAccess::Any, path, value)],
            }
            .validate()
            .is_err(),
            "{path:?} {value:?}"
        );
    }
}

#[derive(Default)]
struct MemoryValueRuleStore {
    values: Mutex<Vec<(BoxId, RegistryValueRuleSet)>>,
}

impl RuleStore for MemoryValueRuleStore {
    fn get(&self, _box_id: &BoxId) -> Result<Option<RuleSet>, MetadataStoreError> {
        Ok(None)
    }

    fn put(&self, _box_id: &BoxId, _rules: &RuleSet) -> Result<(), MetadataStoreError> {
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        self.values.lock().unwrap().retain(|(id, _)| id != box_id);
        Ok(())
    }

    fn get_registry_values(
        &self,
        box_id: &BoxId,
    ) -> Result<Option<RegistryValueRuleSet>, MetadataStoreError> {
        Ok(self
            .values
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == box_id)
            .map(|(_, rules)| rules.clone()))
    }

    fn put_registry_values(
        &self,
        box_id: &BoxId,
        rules: &RegistryValueRuleSet,
    ) -> Result<(), MetadataStoreError> {
        let mut items = self.values.lock().unwrap();
        items.retain(|(id, _)| id != box_id);
        if !rules.is_empty() {
            items.push((box_id.clone(), rules.clone()));
        }
        Ok(())
    }
}

#[test]
fn registry_value_rule_store_is_injectable_and_cleaned_on_delete() {
    let tmp = TempRoot::new();
    let store = Arc::new(MemoryValueRuleStore::default());
    let api = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), store.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = RegistryValueRuleSet {
        rules: vec![rule(
            RuleAction::Block,
            RuleAccess::Write,
            r"HKLM\Software\Test",
            "Secret",
        )],
    };
    api.set_box_registry_value_rules(&rec.id, &rules).unwrap();
    assert_eq!(api.box_registry_value_rules(&rec.id).unwrap(), rules);
    api.delete_box(&rec.id).unwrap();
    assert!(store.get_registry_values(&rec.id).unwrap().is_none());
    assert!(api.box_registry_value_rules(&rec.id).is_err());

    let bad = RegistryValueRuleSet {
        rules: vec![rule(
            RuleAction::Block,
            RuleAccess::Write,
            r"HKLM\Software\Test",
            "bad\\value",
        )],
    };
    let rec2 = api.store().create("B", &Policy::default()).unwrap();
    let err = api.set_box_registry_value_rules(&rec2.id, &bad).unwrap_err();
    assert!(
        matches!(err, IsoboxError::RegistryValueRules(_)),
        "{err:?}"
    );
}

#[test]
fn default_rule_store_writes_registry_value_rules_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = RegistryValueRuleSet {
        rules: vec![rule(
            RuleAction::Isolate,
            RuleAccess::Any,
            r"HKLM\Software\Test",
            "Run*",
        )],
    };
    api.set_box_registry_value_rules(&rec.id, &rules).unwrap();
    let path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("registry_value_rules.json");
    assert!(path.is_file());
    let parsed: RegistryValueRuleSet =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed, rules);
}

#[test]
fn registry_value_rules_require_file_virtualize_policy_and_materialize() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = RegistryValueRuleSet {
        rules: vec![rule(
            RuleAction::Block,
            RuleAccess::Write,
            r"HKLM\Software\Test",
            "Secret",
        )],
    };
    api.set_box_registry_value_rules(&rec.id, &rules).unwrap();
    let err = api
        .start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"))
        .unwrap_err();
    assert!(
        matches!(
            err,
            IsoboxError::RegistryValueRules(
                RegistryValueRuleError::UnsupportedPolicy
            )
        ),
        "{err:?}"
    );

    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec2 = api.store().create("B", &policy).unwrap();
    api.set_box_registry_value_rules(&rec2.id, &rules).unwrap();
    let err = api
        .start_session(
            &rec2.id,
            &StartSpec::new(r"C:\Windows\System32\notepad.exe"),
        )
        .unwrap_err();
    assert!(matches!(err, IsoboxError::MissingCredential(_)), "{err:?}");
    let path = api
        .store()
        .layout()
        .box_dir(&rec2.id)
        .join("registry_value_rules.json");
    assert!(path.is_file());
    let parsed: RegistryValueRuleSet =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed, rules);
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> u32 {
    let value = u32::from_le_bytes(bytes[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    value
}

fn take_str(bytes: &[u8], pos: &mut usize) -> String {
    let len = take_u32(bytes, pos) as usize;
    let units: Vec<u16> = bytes[*pos..*pos + len]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    *pos += len;
    String::from_utf16(&units).unwrap()
}

#[test]
fn registry_value_rules_wire_encoding_matches_kernel_format() {
    assert_eq!(DRIVER_REGISTRY_VALUE_RULE_PROTOCOL_VERSION, 1);
    assert_eq!(IOCTL_ISOBOX_SET_BOX_REGISTRY_VALUE_RULES, 0x0022_A02C);
    let rules = RegistryValueRuleSet {
        rules: vec![
            RegistryValueRule {
                process: Some("cmd.exe".to_string()),
                ..rule(
                    RuleAction::Block,
                    RuleAccess::Write,
                    r"HKLM\Software\Test",
                    "Secret*",
                )
            },
            RegistryValueRule {
                enabled: false,
                ..rule(
                    RuleAction::Allow,
                    RuleAccess::Read,
                    r"HKCU\Software\X",
                    "Value",
                )
            },
        ],
    };
    let bytes = encode_box_registry_value_rules(&box_id(), &rules).unwrap();
    let mut pos = 0;
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_str(&bytes, &mut pos), "ibx_0123456789ab");
    assert_eq!(take_u32(&bytes, &mut pos), 2);
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_u32(&bytes, &mut pos), 0);
    assert_eq!(take_u32(&bytes, &mut pos), 2);
    assert_eq!(take_str(&bytes, &mut pos), "cmd.exe");
    assert_eq!(take_str(&bytes, &mut pos), r"HKLM\Software\Test");
    assert_eq!(take_str(&bytes, &mut pos), "Secret*");
    assert_eq!(take_u32(&bytes, &mut pos), 0);
    assert_eq!(take_u32(&bytes, &mut pos), 2);
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_str(&bytes, &mut pos), "*");
    assert_eq!(take_str(&bytes, &mut pos), r"HKCU\Software\X");
    assert_eq!(take_str(&bytes, &mut pos), "Value");
    assert_eq!(pos, bytes.len());
}

struct RecordingValueDriver {
    call: Mutex<Option<(BoxId, RegistryValueRuleSet)>>,
}

impl DriverClient for RecordingValueDriver {
    fn set_box_policy(&self, _policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        unreachable!()
    }

    fn remove_box(&self, _box_id: &BoxId) -> Result<(), DriverError> {
        unreachable!()
    }

    fn set_box_registry_value_rules(
        &self,
        box_id: &BoxId,
        rules: &RegistryValueRuleSet,
    ) -> Result<(), DriverError> {
        *self.call.lock().unwrap() = Some((box_id.clone(), rules.clone()));
        Ok(())
    }
}

#[test]
fn apply_box_registry_value_rules_forwards_rules() {
    let rules = RegistryValueRuleSet {
        rules: vec![rule(
            RuleAction::Block,
            RuleAccess::Write,
            r"HKLM\Software\Test",
            "Secret",
        )],
    };
    let driver = RecordingValueDriver {
        call: Mutex::new(None),
    };
    apply_box_registry_value_rules(&driver, &box_id(), &rules).unwrap();
    assert_eq!(
        *driver.call.lock().unwrap(),
        Some((box_id(), rules))
    );
}
