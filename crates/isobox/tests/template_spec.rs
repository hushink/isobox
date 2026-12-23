use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use isobox::api::{Isobox, IsoboxError};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::{BoxMetadata, MetadataStoreError};
use isobox::rule_pack::RulePack;
use isobox::rules::{FileRule, RuleAccess, RuleAction, RuleSet};
use isobox::template::{BoxTemplate, FileTemplateStore, TemplateError, TemplateStore};
use isobox::{BoxId, Policy, VirtualizationPolicy, WriteStrategy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-template-{}", BoxId::generate()));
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

fn template(id: &str, version: &str) -> BoxTemplate {
    BoxTemplate {
        id: id.to_string(),
        version: version.to_string(),
        policy: Policy {
            virtualization: VirtualizationPolicy {
                files: true,
                strategy: WriteStrategy::Virtualize,
            },
            ..Policy::default()
        },
        rules: RulePack {
            version: 1,
            name: None,
            exported_at_ms: 0,
            rules: RuleSet {
                rules: vec![FileRule {
                    enabled: true,
                    action: RuleAction::Block,
                    access: RuleAccess::Write,
                    path: r"C:\Temp\template.txt".to_string(),
                    process: None,
                }],
            },
            registry_rules: Default::default(),
            process_rules: Default::default(),
            inbound_rules: Default::default(),
            registry_value_rules: Default::default(),
            icmp_rules: Default::default(),
            network_rules: Default::default(),
        },
        estimated_footprint_bytes: Some(1024),
        extensions: BTreeMap::from([("ui_group".to_string(), "browser".to_string())]),
    }
}

struct MemoryTemplateStore {
    items: Mutex<Vec<BoxTemplate>>,
}

impl TemplateStore for MemoryTemplateStore {
    fn list(&self) -> Result<Vec<BoxTemplate>, MetadataStoreError> {
        let mut items = self.items.lock().unwrap().clone();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(items)
    }

    fn get(&self, id: &str) -> Result<Option<BoxTemplate>, MetadataStoreError> {
        Ok(self
            .items
            .lock()
            .unwrap()
            .iter()
            .find(|t| t.id == id)
            .cloned())
    }

    fn put(&self, template: &BoxTemplate) -> Result<(), MetadataStoreError> {
        let mut items = self.items.lock().unwrap();
        items.retain(|t| t.id != template.id);
        items.push(template.clone());
        Ok(())
    }

    fn remove(&self, id: &str) -> Result<(), MetadataStoreError> {
        self.items.lock().unwrap().retain(|t| t.id != id);
        Ok(())
    }
}

#[test]
fn template_model_store_is_injectable_and_persists_files() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryTemplateStore {
        items: Mutex::new(Vec::new()),
    });
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper)).with_template_store(memory.clone());
    let t = template("browser", "1.0");
    api.save_template(&t).unwrap();
    assert_eq!(api.get_template("browser").unwrap(), t);
    assert_eq!(api.list_templates().unwrap(), vec![t.clone()]);
    assert!(matches!(
        api.get_template("missing"),
        Err(IsoboxError::Template(TemplateError::NotFound(_)))
    ));
    api.delete_template("browser").unwrap();
    assert!(api.list_templates().unwrap().is_empty());
    assert!(matches!(
        api.delete_template("browser"),
        Err(IsoboxError::Template(TemplateError::NotFound(_)))
    ));

    let file_api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    file_api.save_template(&t).unwrap();
    let path = tmp.0.join("templates").join("browser.json");
    assert!(path.is_file());
    let store = FileTemplateStore::new(&tmp.0);
    assert_eq!(store.get("browser").unwrap(), Some(t.clone()));
    assert_eq!(store.list().unwrap(), vec![t.clone()]);
    store.remove("browser").unwrap();
    assert_eq!(store.get("browser").unwrap(), None);

    let mut bad = t.clone();
    bad.id = "../evil".to_string();
    assert!(matches!(
        api.save_template(&bad),
        Err(IsoboxError::Template(TemplateError::InvalidTemplate(_)))
    ));
    let mut bad = t;
    bad.rules.rules.rules.push(FileRule {
        enabled: true,
        action: RuleAction::Block,
        access: RuleAccess::Any,
        path: "relative.txt".to_string(),
        process: None,
    });
    assert!(matches!(
        api.save_template(&bad),
        Err(IsoboxError::Template(_))
    ));
}

#[test]
fn create_apply_and_reset_boxes_from_templates() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let t = template("browser", "2");
    api.save_template(&t).unwrap();

    let rec = api
        .create_box_from_template("From Template", "browser")
        .unwrap();
    assert_eq!(rec.policy, t.policy);
    assert_eq!(api.box_rules(&rec.id).unwrap(), t.rules.rules);
    let meta = api.box_metadata(&rec.id).unwrap();
    assert_eq!(meta.template_id.as_deref(), Some("browser"));
    assert_eq!(meta.template_version.as_deref(), Some("2"));

    let other = api.store().create("Other", &Policy::default()).unwrap();
    api.apply_template_to_box(&other.id, "browser").unwrap();
    assert_eq!(api.get_box(&other.id).unwrap().policy, t.policy);
    assert_eq!(api.box_rules(&other.id).unwrap(), t.rules.rules);
    assert_eq!(
        api.box_metadata(&other.id).unwrap().template_id.as_deref(),
        Some("browser")
    );

    // Mutate box and reset to its assigned template.
    api.set_box_rules(&other.id, &RuleSet::default()).unwrap();
    api.set_box_metadata(
        &other.id,
        &BoxMetadata {
            archived: false,
            archived_at_ms: None,
            template_id: Some("browser".to_string()),
            template_version: Some("old".to_string()),
        },
    )
    .unwrap();
    let mut changed_policy = Policy::default();
    changed_policy.network.mode = isobox::NetworkMode::DenyAll;
    api.save_policy(&other.id, &changed_policy).unwrap();
    api.reset_box_to_template(&other.id).unwrap();
    assert_eq!(api.get_box(&other.id).unwrap().policy, t.policy);
    assert_eq!(api.box_rules(&other.id).unwrap(), t.rules.rules);
    let meta = api.box_metadata(&other.id).unwrap();
    assert_eq!(meta.template_id.as_deref(), Some("browser"));
    assert_eq!(meta.template_version.as_deref(), Some("2"));

    let unassigned = api.store().create("U", &Policy::default()).unwrap();
    assert!(matches!(
        api.reset_box_to_template(&unassigned.id),
        Err(IsoboxError::Template(TemplateError::NotAssigned(_)))
    ));
    assert!(matches!(
        api.create_box_from_template("X", "missing"),
        Err(IsoboxError::Template(TemplateError::NotFound(_)))
    ));
    assert!(matches!(
        api.apply_template_to_box(&BoxId::generate(), "browser"),
        Err(IsoboxError::Store(_))
    ));
}
