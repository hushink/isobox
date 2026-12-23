use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::driver::{
    DRIVER_ICMP_RULE_PROTOCOL_VERSION, DriverBoxPolicy, DriverClient, DriverError,
    IOCTL_ISOBOX_SET_ICMP_RULES, apply_box_icmp_rules, encode_box_icmp_rules,
};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::icmp_rules::{IcmpRule, IcmpRuleError, IcmpRuleSet, MAX_ICMP_RULES};
use isobox::net_rules::NetworkRuleAction;
use isobox::persistence::MetadataStoreError;
use isobox::rules::{RuleSet, RuleStore};
use isobox::{BoxId, Cidr, Policy, VirtualizationPolicy, WriteStrategy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-icmp-test-{}", BoxId::generate()));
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
    action: NetworkRuleAction,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    cidr: Option<&str>,
) -> IcmpRule {
    IcmpRule {
        enabled: true,
        action,
        icmp_type,
        icmp_code,
        cidr: cidr.map(|c| c.parse::<Cidr>().unwrap()),
    }
}

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

#[test]
fn icmp_rules_validate_and_serialize() {
    let rules = IcmpRuleSet {
        rules: vec![
            rule(
                NetworkRuleAction::Allow,
                Some(8),
                Some(0),
                Some("203.0.113.0/24"),
            ),
            rule(NetworkRuleAction::Block, Some(128), None, None),
            rule(NetworkRuleAction::Block, None, None, None),
        ],
    };
    rules.validate().unwrap();
    assert!(!rules.is_empty());
    let value = serde_json::to_value(&rules).unwrap();
    assert_eq!(value["rules"][0]["action"], "allow");
    assert_eq!(value["rules"][0]["icmp_type"], 8);
    assert_eq!(value["rules"][0]["icmp_code"], 0);
    assert_eq!(value["rules"][0]["cidr"], "203.0.113.0/24");
    assert_eq!(value["rules"][1]["action"], "block");
    assert_eq!(value["rules"][1]["icmp_type"], 128);
    assert_eq!(value["rules"][2]["icmp_type"], serde_json::Value::Null);
    let parsed: IcmpRuleSet = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, rules);
    assert!(IcmpRuleSet::default().is_empty());

    let too_many = IcmpRuleSet {
        rules: vec![rule(NetworkRuleAction::Block, None, None, None); MAX_ICMP_RULES + 1],
    };
    assert!(matches!(
        too_many.validate(),
        Err(IcmpRuleError::InvalidRule(_))
    ));
    let bad_code = IcmpRuleSet {
        rules: vec![rule(NetworkRuleAction::Allow, None, Some(1), None)],
    };
    assert!(matches!(
        bad_code.validate(),
        Err(IcmpRuleError::InvalidRule(_))
    ));
}

#[derive(Default)]
struct MemoryIcmpStore {
    items: Mutex<Vec<(BoxId, IcmpRuleSet)>>,
}

impl RuleStore for MemoryIcmpStore {
    fn get(&self, _box_id: &BoxId) -> Result<Option<RuleSet>, MetadataStoreError> {
        Ok(None)
    }

    fn put(&self, _box_id: &BoxId, _rules: &RuleSet) -> Result<(), MetadataStoreError> {
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        self.items.lock().unwrap().retain(|(id, _)| id != box_id);
        Ok(())
    }

    fn get_icmp_rules(&self, box_id: &BoxId) -> Result<Option<IcmpRuleSet>, MetadataStoreError> {
        Ok(self
            .items
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == box_id)
            .map(|(_, rules)| rules.clone()))
    }

    fn put_icmp_rules(
        &self,
        box_id: &BoxId,
        rules: &IcmpRuleSet,
    ) -> Result<(), MetadataStoreError> {
        let mut items = self.items.lock().unwrap();
        items.retain(|(id, _)| id != box_id);
        if !rules.is_empty() {
            items.push((box_id.clone(), rules.clone()));
        }
        Ok(())
    }
}

#[test]
fn icmp_rule_store_is_injectable_and_cleaned_on_delete() {
    let tmp = TempRoot::new();
    let store = Arc::new(MemoryIcmpStore::default());
    let api = Isobox::with_rule_store(&tmp.0, Arc::new(NoopHelper), store.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = IcmpRuleSet {
        rules: vec![rule(
            NetworkRuleAction::Allow,
            Some(8),
            Some(0),
            Some("203.0.113.0/24"),
        )],
    };
    api.set_box_icmp_rules(&rec.id, &rules).unwrap();
    assert_eq!(api.box_icmp_rules(&rec.id).unwrap(), rules);
    api.delete_box(&rec.id).unwrap();
    assert!(store.get_icmp_rules(&rec.id).unwrap().is_none());
    assert!(api.box_icmp_rules(&rec.id).is_err());

    let rec2 = api.store().create("B", &Policy::default()).unwrap();
    let bad = IcmpRuleSet {
        rules: vec![rule(NetworkRuleAction::Allow, None, Some(0), None)],
    };
    let err = api.set_box_icmp_rules(&rec2.id, &bad).unwrap_err();
    assert!(matches!(err, IsoboxError::IcmpRules(_)), "{err:?}");
}

#[test]
fn default_rule_store_writes_icmp_rules_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = IcmpRuleSet {
        rules: vec![rule(
            NetworkRuleAction::Block,
            Some(128),
            None,
            Some("2001:db8::/32"),
        )],
    };
    api.set_box_icmp_rules(&rec.id, &rules).unwrap();
    let path = api
        .store()
        .layout()
        .box_dir(&rec.id)
        .join("icmp_rules.json");
    assert!(path.is_file());
    let parsed: IcmpRuleSet =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(parsed, rules);
}

#[test]
fn icmp_rules_require_file_virtualize_policy_and_materialize() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let rules = IcmpRuleSet {
        rules: vec![rule(NetworkRuleAction::Block, None, None, None)],
    };
    api.set_box_icmp_rules(&rec.id, &rules).unwrap();
    let err = api
        .start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"))
        .unwrap_err();
    assert!(
        matches!(
            err,
            IsoboxError::IcmpRules(IcmpRuleError::UnsupportedPolicy)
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
    api.set_box_icmp_rules(&rec2.id, &rules).unwrap();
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
        .join("icmp_rules.json");
    assert!(path.is_file());
    let parsed: IcmpRuleSet =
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
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    *pos += len;
    String::from_utf16(&units).unwrap()
}

#[test]
fn icmp_rules_wire_encoding_matches_kernel_format() {
    assert_eq!(DRIVER_ICMP_RULE_PROTOCOL_VERSION, 1);
    assert_eq!(IOCTL_ISOBOX_SET_ICMP_RULES, 0x0022_A030);
    let rules = IcmpRuleSet {
        rules: vec![
            rule(
                NetworkRuleAction::Allow,
                Some(8),
                Some(0),
                Some("203.0.113.0/24"),
            ),
            rule(NetworkRuleAction::Block, None, None, None),
        ],
    };
    let bytes = encode_box_icmp_rules(&box_id(), "S-1-5-21-1-2-3-1001", &rules).unwrap();
    let mut pos = 0;
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_str(&bytes, &mut pos), "ibx_0123456789ab");
    assert_eq!(take_str(&bytes, &mut pos), "S-1-5-21-1-2-3-1001");
    assert_eq!(take_u32(&bytes, &mut pos), 2);
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_u32(&bytes, &mut pos), 8);
    assert_eq!(take_u32(&bytes, &mut pos), 0);
    assert_eq!(take_u32(&bytes, &mut pos), 4);
    assert_eq!(take_u32(&bytes, &mut pos), 24);
    assert_eq!(&bytes[pos..pos + 4], &[203, 0, 113, 0]);
    assert_eq!(&bytes[pos + 4..pos + 16], &[0u8; 12]);
    pos += 16;
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_u32(&bytes, &mut pos), 0);
    assert_eq!(take_u32(&bytes, &mut pos), u32::MAX);
    assert_eq!(take_u32(&bytes, &mut pos), u32::MAX);
    assert_eq!(take_u32(&bytes, &mut pos), 0);
    assert_eq!(take_u32(&bytes, &mut pos), 0);
    assert_eq!(&bytes[pos..pos + 16], &[0u8; 16]);
    pos += 16;
    assert_eq!(pos, bytes.len());
    assert!(encode_box_icmp_rules(&box_id(), "not-a-sid", &rules).is_err());
}

struct RecordingIcmpDriver {
    call: Mutex<Option<(BoxId, String, IcmpRuleSet)>>,
}

impl DriverClient for RecordingIcmpDriver {
    fn set_box_policy(&self, _policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        unreachable!()
    }

    fn remove_box(&self, _box_id: &BoxId) -> Result<(), DriverError> {
        unreachable!()
    }

    fn set_icmp_rules(
        &self,
        box_id: &BoxId,
        sid: &str,
        rules: &IcmpRuleSet,
    ) -> Result<(), DriverError> {
        *self.call.lock().unwrap() = Some((box_id.clone(), sid.to_string(), rules.clone()));
        Ok(())
    }
}

#[test]
fn apply_box_icmp_rules_forwards_box_sid_and_rules() {
    let rules = IcmpRuleSet {
        rules: vec![rule(NetworkRuleAction::Block, Some(8), None, None)],
    };
    let driver = RecordingIcmpDriver {
        call: Mutex::new(None),
    };
    apply_box_icmp_rules(&driver, &box_id(), "S-1-5-21-1-2-3-1001", &rules).unwrap();
    assert_eq!(
        *driver.call.lock().unwrap(),
        Some((box_id(), "S-1-5-21-1-2-3-1001".to_string(), rules))
    );
}
