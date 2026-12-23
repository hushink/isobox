use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::MetadataStoreError;
use isobox::rules::{FileRule, FileRuleStore, RuleAccess, RuleAction, RuleSet, RuleStore};
use isobox::{BoxId, Policy, VirtualizationPolicy, WriteStrategy};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

struct TempRoot(std::path::PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-rules-{}", BoxId::generate()));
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
struct MemoryRuleStore {
    records: Arc<Mutex<HashMap<BoxId, RuleSet>>>,
}

impl RuleStore for MemoryRuleStore {
    fn get(&self, box_id: &BoxId) -> Result<Option<RuleSet>, MetadataStoreError> {
        Ok(self.records.lock().unwrap().get(box_id).cloned())
    }

    fn put(&self, box_id: &BoxId, rules: &RuleSet) -> Result<(), MetadataStoreError> {
        self.records
            .lock()
            .unwrap()
            .insert(box_id.clone(), rules.clone());
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        self.records.lock().unwrap().remove(box_id);
        Ok(())
    }
}

fn sample_rules() -> RuleSet {
    RuleSet {
        rules: vec![
            FileRule {
                enabled: true,
                action: RuleAction::Block,
                access: RuleAccess::Write,
                path: r"C:\Windows\System32\**".to_string(),
                process: None,
            },
            FileRule {
                enabled: true,
                action: RuleAction::Isolate,
                access: RuleAccess::Any,
                path: r"%SystemDrive%\Program Files\Microsoft\Edge\**".to_string(),
                process: Some("msedge.exe".to_string()),
            },
        ],
    }
}

#[test]
fn rule_set_validates_and_expands_environment_patterns() {
    let rules = sample_rules();
    assert!(rules.validate().is_ok());
    let expanded = rules.expanded().unwrap();
    let system_drive = std::env::var("SystemDrive").unwrap();
    let expected = format!(r"{system_drive}\Program Files\Microsoft\Edge\**");
    assert_eq!(expanded.rules[1].path, expected);
    assert_eq!(expanded.rules[1].action, RuleAction::Isolate);
    assert_eq!(expanded.rules[1].access, RuleAccess::Any);
    assert_eq!(expanded.rules[1].process.as_deref(), Some("msedge.exe"));

    let json = serde_json::to_value(&expanded).unwrap();
    assert_eq!(json["rules"][0]["action"], "block");
    assert_eq!(json["rules"][0]["access"], "write");
    assert_eq!(json["rules"][1]["action"], "isolate");
    assert_eq!(json["rules"][1]["access"], "any");
    let back: RuleSet = serde_json::from_value(json).unwrap();
    assert_eq!(back, expanded);
}

#[test]
fn rule_set_rejects_invalid_paths_processes_and_unresolved_variables() {
    let base = FileRule {
        enabled: true,
        action: RuleAction::Block,
        access: RuleAccess::Write,
        path: r"C:\Temp\**".to_string(),
        process: None,
    };
    for bad_path in [
        "relative.txt",
        r"C:\Temp\..\Windows\**",
        r"1:\bad",
        r"C:\bad:name",
        r"%ISOBOX_MISSING_VARIABLE_FOR_TEST%\x",
        "C:\\Temp\\bad\n",
    ] {
        let mut rule = base.clone();
        rule.path = bad_path.to_string();
        let rules = RuleSet { rules: vec![rule] };
        assert!(rules.validate().is_err(), "{bad_path:?}");
    }
    for bad_process in ["", r"sub\msedge.exe", "bad\n.exe"] {
        let mut rule = base.clone();
        rule.process = Some(bad_process.to_string());
        let rules = RuleSet { rules: vec![rule] };
        assert!(rules.validate().is_err(), "{bad_process:?}");
    }
    assert!(matches!(
        RuleSet::default().expanded(),
        Ok(rules) if rules.rules.is_empty()
    ));
}

#[test]
fn rule_store_injection_expands_and_persists_rules_and_cleans_on_delete() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryRuleStore::default());
    let api = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), memory.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();

    api.set_box_rules(&rec.id, &sample_rules()).unwrap();
    let stored = api.box_rules(&rec.id).unwrap();
    let system_drive = std::env::var("SystemDrive").unwrap();
    assert_eq!(
        stored.rules[1].path,
        format!(r"{system_drive}\Program Files\Microsoft\Edge\**")
    );
    assert!(memory.get(&rec.id).unwrap().is_some());

    api.delete_box(&rec.id).unwrap();
    assert!(memory.get(&rec.id).unwrap().is_none());
}

#[test]
fn default_file_rule_store_writes_box_rules_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    api.set_box_rules(&rec.id, &sample_rules()).unwrap();
    let path = api.store().layout().box_dir(&rec.id).join("rules.json");
    assert!(path.is_file());
    let parsed: RuleSet = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed.rules.len(), 2);
    let _ = FileRuleStore::new(tmp.0.clone());
}

#[test]
fn rules_require_file_virtualize_policy_before_session_start() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryRuleStore::default());
    let api = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), memory.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    api.set_box_rules(&rec.id, &sample_rules()).unwrap();
    let err = api
        .start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"))
        .unwrap_err();
    assert!(matches!(err, IsoboxError::Rules(_)), "{err:?}");

    let rec_deny = api
        .store()
        .create(
            "B",
            &Policy {
                virtualization: VirtualizationPolicy {
                    files: true,
                    strategy: WriteStrategy::Deny,
                },
                ..Policy::default()
            },
        )
        .unwrap();
    api.set_box_rules(&rec_deny.id, &sample_rules()).unwrap();
    let err = api
        .start_session(
            &rec_deny.id,
            &StartSpec::new(r"C:\Windows\System32\notepad.exe"),
        )
        .unwrap_err();
    assert!(matches!(err, IsoboxError::Rules(_)), "{err:?}");
}

#[test]
fn custom_store_rules_are_materialized_for_helper_before_logon() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryRuleStore::default());
    let api = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), memory.clone());
    let rec = api
        .create_box(
            "V",
            &Policy {
                virtualization: VirtualizationPolicy {
                    files: true,
                    strategy: WriteStrategy::Virtualize,
                },
                ..Policy::default()
            },
        )
        .unwrap();
    api.set_box_rules(&rec.id, &sample_rules()).unwrap();
    // The fake helper does not create an account, so logon fails after the
    // rules have been materialized for the helper/driver.
    let _ = api.start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"));
    let path = api.store().layout().box_dir(&rec.id).join("rules.json");
    assert!(path.is_file(), "rules cache must exist for helper");
    let parsed: RuleSet = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed.rules.len(), 2);
}
