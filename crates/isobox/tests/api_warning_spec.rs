use isobox::api::Isobox;
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::{BoxId, EventKind, NetworkMode, NetworkPolicy, Policy};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Default)]
struct WarningHelper {
    warning: Arc<Mutex<Option<String>>>,
}

impl HelperClient for WarningHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }

    fn execute_with_warning(
        &self,
        command: HelperCommand,
    ) -> Result<Option<String>, HelperError> {
        let has_network = match &command {
            HelperCommand::ApplyNetworkPolicy { .. } => true,
            HelperCommand::Batch { commands } => commands.iter().any(|c| {
                matches!(c, HelperCommand::ApplyNetworkPolicy { .. })
            }),
            _ => false,
        };
        let warning = self.warning.lock().unwrap().clone();
        Ok(if has_network { warning } else { None })
    }
}

fn deny_all() -> Policy {
    Policy {
        network: NetworkPolicy {
            mode: NetworkMode::DenyAll,
            cidrs: Vec::new(),
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    }
}

#[test]
fn create_box_and_save_policy_publish_policy_warning_events() {
    let tmp = TempRoot::new();
    let helper = WarningHelper::default();
    *helper.warning.lock().unwrap() =
        Some("ICMP echo policy not enforced: driver missing".to_string());
    let api = Isobox::with_helper(&tmp.0, Arc::new(helper.clone()));
    let events = api.subscribe();
    let rec = api.create_box("warn", &deny_all()).unwrap();
    let kinds: Vec<EventKind> = events
        .try_iter()
        .map(|e| e.kind)
        .collect();
    assert!(
        kinds.iter().any(|k| matches!(
            k,
            EventKind::PolicyWarning { box_id, message }
                if box_id == &rec.id && message.contains("ICMP")
        )),
        "create_box must publish PolicyWarning: {kinds:?}"
    );
    assert!(kinds.iter().any(|k| matches!(k, EventKind::BoxCreated { .. })));

    *helper.warning.lock().unwrap() = None;
    api.save_policy(&rec.id, &deny_all()).unwrap();
    let kinds: Vec<EventKind> = events
        .try_iter()
        .map(|e| e.kind)
        .collect();
    assert!(
        !kinds.iter().any(|k| matches!(k, EventKind::PolicyWarning { .. })),
        "no warning event when helper reports no degradation: {kinds:?}"
    );

    *helper.warning.lock().unwrap() =
        Some("ICMP echo policy not enforced: driver missing".to_string());
    api.save_policy(&rec.id, &deny_all()).unwrap();
    let kinds: Vec<EventKind> = events
        .try_iter()
        .map(|e| e.kind)
        .collect();
    assert!(
        kinds.iter().any(|k| matches!(
            k,
            EventKind::PolicyWarning { box_id, .. } if box_id == &rec.id
        )),
        "save_policy must publish PolicyWarning: {kinds:?}"
    );
}
