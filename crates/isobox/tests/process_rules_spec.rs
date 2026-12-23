use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::driver::{
    DRIVER_PROCESS_RULE_PROTOCOL_VERSION, DriverBoxPolicy, DriverClient, DriverError,
    IOCTL_ISOBOX_SET_BOX_PROCESS_RULES, apply_box_process_rules, encode_box_process_rules,
};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::MetadataStoreError;
use isobox::process_rules::{
    MAX_PROCESS_RULES, ProcessRule, ProcessRuleAction, ProcessRuleError, ProcessRuleSet,
};
use isobox::rules::{RegistryRuleSet, RuleSet, RuleStore};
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
        let dir = std::env::temp_dir().join(format!("isobox-procrules-test-{}", BoxId::generate()));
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

fn rule(enabled: bool, action: ProcessRuleAction, image: &str) -> ProcessRule {
    ProcessRule {
        enabled,
        action,
        image: image.to_string(),
    }
}

#[test]
fn process_rule_set_validates_and_serializes() {
    let rules = ProcessRuleSet {
        rules: vec![
            rule(true, ProcessRuleAction::Block, "cmd.exe"),
            rule(false, ProcessRuleAction::Allow, "*.exe"),
        ],
    };
    rules.validate().unwrap();
    assert_eq!(rules.expanded().unwrap(), rules);
    let value = serde_json::to_value(&rules).unwrap();
    assert_eq!(value["rules"][0]["action"], "block");
    assert_eq!(value["rules"][0]["image"], "cmd.exe");
    assert_eq!(value["rules"][0]["enabled"], true);
    assert_eq!(value["rules"][1]["action"], "allow");
    assert_eq!(value["rules"][1]["enabled"], false);
    let parsed: ProcessRuleSet = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, rules);

    assert!(ProcessRuleSet::default().is_empty());
    let too_many = ProcessRuleSet {
        rules: vec![rule(true, ProcessRuleAction::Block, "cmd.exe"); MAX_PROCESS_RULES + 1],
    };
    assert!(matches!(
        too_many.validate(),
        Err(ProcessRuleError::InvalidRule(_))
    ));
    for bad in [
        "",
        "   ",
        r"sub\cmd.exe",
        "sub/cmd.exe",
        "bad\n.exe",
        ".",
        "..",
        "C:cmd.exe",
    ] {
        let bad_rules = ProcessRuleSet {
            rules: vec![rule(true, ProcessRuleAction::Block, bad)],
        };
        assert!(
            matches!(bad_rules.validate(), Err(ProcessRuleError::InvalidRule(_))),
            "{bad:?}"
        );
    }
    let long = "a".repeat(261);
    assert!(ProcessRuleSet {
        rules: vec![rule(true, ProcessRuleAction::Block, &long)],
    }
    .validate()
    .is_err());
    let trimmed = ProcessRuleSet {
        rules: vec![rule(true, ProcessRuleAction::Allow, "  notepad.exe  ")],
    };
    assert_eq!(
        trimmed.expanded().unwrap().rules[0].image,
        "notepad.exe"
    );
}

#[derive(Default)]
struct MemoryRuleStore {
    files: Mutex<Vec<(BoxId, RuleSet)>>,
    registry: Mutex<Vec<(BoxId, RegistryRuleSet)>>,
    process: Mutex<Vec<(BoxId, ProcessRuleSet)>>,
}

impl RuleStore for MemoryRuleStore {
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
        let mut items = self.files.lock().unwrap();
        items.retain(|(id, _)| id != box_id);
        if !rules.is_empty() {
            items.push((box_id.clone(), rules.clone()));
        }
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        self.files.lock().unwrap().retain(|(id, _)| id != box_id);
        self.registry
            .lock()
            .unwrap()
            .retain(|(id, _)| id != box_id);
        self.process
            .lock()
            .unwrap()
            .retain(|(id, _)| id != box_id);
        Ok(())
    }

    fn get_registry(
        &self,
        box_id: &BoxId,
    ) -> Result<Option<RegistryRuleSet>, MetadataStoreError> {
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
        let mut items = self.registry.lock().unwrap();
        items.retain(|(id, _)| id != box_id);
        if !rules.is_empty() {
            items.push((box_id.clone(), rules.clone()));
        }
        Ok(())
    }

    fn get_process(
        &self,
        box_id: &BoxId,
    ) -> Result<Option<ProcessRuleSet>, MetadataStoreError> {
        Ok(self
            .process
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == box_id)
            .map(|(_, rules)| rules.clone()))
    }

    fn put_process(
        &self,
        box_id: &BoxId,
        rules: &ProcessRuleSet,
    ) -> Result<(), MetadataStoreError> {
        let mut items = self.process.lock().unwrap();
        items.retain(|(id, _)| id != box_id);
        if !rules.is_empty() {
            items.push((box_id.clone(), rules.clone()));
        }
        Ok(())
    }
}

#[test]
fn process_rule_store_is_injectable_and_cleaned_on_delete() {
    let tmp = TempRoot::new();
    let store = Arc::new(MemoryRuleStore::default());
    let api = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), store.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = ProcessRuleSet {
        rules: vec![rule(true, ProcessRuleAction::Block, "cmd.exe")],
    };
    api.set_box_process_rules(&rec.id, &rules).unwrap();
    assert_eq!(api.box_process_rules(&rec.id).unwrap(), rules);
    api.delete_box(&rec.id).unwrap();
    assert!(store.get_process(&rec.id).unwrap().is_none());
    assert!(api.box_process_rules(&rec.id).is_err());

    let rec2 = api.store().create("B", &Policy::default()).unwrap();
    let bad = ProcessRuleSet {
        rules: vec![rule(true, ProcessRuleAction::Block, r"bad\name.exe")],
    };
    let err = api.set_box_process_rules(&rec2.id, &bad).unwrap_err();
    assert!(matches!(err, IsoboxError::ProcessRules(_)), "{err:?}");
}

#[test]
fn default_rule_store_writes_process_rules_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = ProcessRuleSet {
        rules: vec![rule(true, ProcessRuleAction::Allow, "notepad.exe")],
    };
    api.set_box_process_rules(&rec.id, &rules).unwrap();
    let path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("process_rules.json");
    assert!(path.is_file());
    let parsed: ProcessRuleSet =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed, rules);
}

#[test]
fn process_rules_require_file_virtualize_policy() {
    let tmp = TempRoot::new();
    let store = Arc::new(MemoryRuleStore::default());
    let api = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), store);
    let rec = api.store().create("A", &Policy::default()).unwrap();
    api.set_box_process_rules(
        &rec.id,
        &ProcessRuleSet {
            rules: vec![rule(true, ProcessRuleAction::Block, "cmd.exe")],
        },
    )
    .unwrap();
    let err = api
        .start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"))
        .unwrap_err();
    assert!(
        matches!(
            err,
            IsoboxError::ProcessRules(ProcessRuleError::UnsupportedPolicy)
        ),
        "{err:?}"
    );

    let deny = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Deny,
        },
        ..Policy::default()
    };
    let rec_deny = api.store().create("D", &deny).unwrap();
    api.set_box_process_rules(
        &rec_deny.id,
        &ProcessRuleSet {
            rules: vec![rule(true, ProcessRuleAction::Block, "cmd.exe")],
        },
    )
    .unwrap();
    let err = api
        .start_session(
            &rec_deny.id,
            &StartSpec::new(r"C:\Windows\System32\notepad.exe"),
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            IsoboxError::ProcessRules(ProcessRuleError::UnsupportedPolicy)
        ),
        "{err:?}"
    );
}

#[test]
fn start_session_materializes_process_rules_for_helper() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.store().create("A", &policy).unwrap();
    let rules = ProcessRuleSet {
        rules: vec![
            rule(true, ProcessRuleAction::Allow, "notepad.exe"),
            rule(true, ProcessRuleAction::Block, "*"),
        ],
    };
    api.set_box_process_rules(&rec.id, &rules).unwrap();
    let err = api
        .start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"))
        .unwrap_err();
    assert!(matches!(err, IsoboxError::MissingCredential(_)), "{err:?}");
    let path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("process_rules.json");
    assert!(path.is_file());
    let parsed: ProcessRuleSet =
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
fn process_rules_wire_encoding_matches_kernel_rule_format() {
    assert_eq!(DRIVER_PROCESS_RULE_PROTOCOL_VERSION, 1);
    assert_eq!(IOCTL_ISOBOX_SET_BOX_PROCESS_RULES, 0x0022_A028);
    let rules = ProcessRuleSet {
        rules: vec![
            rule(true, ProcessRuleAction::Block, "cmd.exe"),
            rule(false, ProcessRuleAction::Allow, "*.exe"),
        ],
    };
    let bytes = encode_box_process_rules(&box_id(), "S-1-5-21-1-2-3-1001", &rules).unwrap();
    let mut pos = 0;
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_str(&bytes, &mut pos), "ibx_0123456789ab");
    assert_eq!(take_str(&bytes, &mut pos), "S-1-5-21-1-2-3-1001");
    assert_eq!(take_u32(&bytes, &mut pos), 2);
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_u32(&bytes, &mut pos), 0);
    assert_eq!(take_str(&bytes, &mut pos), "cmd.exe");
    assert_eq!(take_u32(&bytes, &mut pos), 0);
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_str(&bytes, &mut pos), "*.exe");
    assert_eq!(pos, bytes.len());

    assert!(encode_box_process_rules(&box_id(), "not-a-sid", &rules).is_err());
}

struct RecordingProcessDriver {
    call: Mutex<Option<(BoxId, String, ProcessRuleSet)>>,
}

impl DriverClient for RecordingProcessDriver {
    fn set_box_policy(&self, _policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        unreachable!()
    }

    fn remove_box(&self, _box_id: &BoxId) -> Result<(), DriverError> {
        unreachable!()
    }

    fn set_box_process_rules(
        &self,
        box_id: &BoxId,
        sid: &str,
        rules: &ProcessRuleSet,
    ) -> Result<(), DriverError> {
        *self.call.lock().unwrap() = Some((box_id.clone(), sid.to_string(), rules.clone()));
        Ok(())
    }
}

#[test]
fn apply_box_process_rules_forwards_box_sid_and_rules() {
    let rules = ProcessRuleSet {
        rules: vec![rule(true, ProcessRuleAction::Block, "cmd.exe")],
    };
    let driver = RecordingProcessDriver {
        call: Mutex::new(None),
    };
    apply_box_process_rules(&driver, &box_id(), "S-1-5-21-1-2-3-1001", &rules).unwrap();
    assert_eq!(
        *driver.call.lock().unwrap(),
        Some((box_id(), "S-1-5-21-1-2-3-1001".to_string(), rules))
    );
}
