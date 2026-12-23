use std::sync::Arc;

use isobox::api::Isobox;
use isobox::event::{EventCategory, EventHub, EventKind};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::{BoxId, Policy};

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

#[test]
fn event_kinds_map_to_stable_categories() {
    let id = BoxId::generate();
    assert_eq!(
        EventKind::BoxCreated {
            box_id: id.clone(),
            display_name: "A".to_string()
        }
        .category(),
        EventCategory::Lifecycle
    );
    assert_eq!(
        EventKind::BoxDeleted { box_id: id.clone() }.category(),
        EventCategory::Lifecycle
    );
    assert_eq!(
        EventKind::BoxMetadataChanged { box_id: id.clone() }.category(),
        EventCategory::Lifecycle
    );
    assert_eq!(
        EventKind::PolicyChanged { box_id: id.clone() }.category(),
        EventCategory::Policy
    );
    assert_eq!(
        EventKind::PolicyWarning {
            box_id: id.clone(),
            message: "w".to_string()
        }
        .category(),
        EventCategory::Policy
    );
    assert_eq!(
        EventKind::SnapshotCreated {
            box_id: id.clone(),
            name: "s".to_string()
        }
        .category(),
        EventCategory::Snapshot
    );
    assert_eq!(
        EventKind::SnapshotDeleted {
            box_id: id.clone(),
            name: "s".to_string()
        }
        .category(),
        EventCategory::Snapshot
    );
    assert_eq!(
        EventKind::BoxRestored {
            box_id: id.clone(),
            snapshot: None
        }
        .category(),
        EventCategory::Snapshot
    );
    assert_eq!(
        EventKind::SessionStarted {
            box_id: id.clone(),
            session_id: 1
        }
        .category(),
        EventCategory::Session
    );
    assert_eq!(
        EventKind::SessionEnded {
            box_id: id.clone(),
            session_id: 1
        }
        .category(),
        EventCategory::Session
    );
    assert_eq!(
        EventKind::ProcessSpawned {
            box_id: id.clone(),
            pid: 1,
            ppid: 0,
            exe_path: "x".into()
        }
        .category(),
        EventCategory::Process
    );
    assert_eq!(
        EventKind::ProcessExited {
            box_id: id,
            pid: 1,
            exit_code: 0
        }
        .category(),
        EventCategory::Process
    );
    let value = serde_json::to_value(EventCategory::Snapshot).unwrap();
    assert_eq!(value, "snapshot");
}

#[test]
fn filtered_subscriptions_receive_only_requested_categories() {
    let hub = EventHub::new();
    let all = hub.subscribe();
    let snapshots = hub.subscribe_categories(&[EventCategory::Snapshot]);
    let policy_or_session =
        hub.subscribe_categories(&[EventCategory::Policy, EventCategory::Session]);

    hub.publish(EventKind::PolicyChanged {
        box_id: BoxId::generate(),
    });
    hub.publish(EventKind::SnapshotCreated {
        box_id: BoxId::generate(),
        name: "s1".to_string(),
    });
    hub.publish(EventKind::SessionStarted {
        box_id: BoxId::generate(),
        session_id: 3,
    });

    assert_eq!(all.try_iter().count(), 3);
    let received: Vec<EventKind> = snapshots.try_iter().map(|event| event.kind).collect();
    assert_eq!(received.len(), 1);
    assert!(matches!(received[0], EventKind::SnapshotCreated { .. }));
    let received: Vec<EventKind> = policy_or_session
        .try_iter()
        .map(|event| event.kind)
        .collect();
    assert_eq!(received.len(), 2);
    assert!(matches!(received[0], EventKind::PolicyChanged { .. }));
    assert!(matches!(received[1], EventKind::SessionStarted { .. }));
}

#[test]
fn isobox_filtered_subscription_integrates_with_lifecycle() {
    let root = std::env::temp_dir().join(format!("isobox-event-filter-{}", BoxId::generate()));
    std::fs::create_dir_all(&root).unwrap();
    let api = Isobox::with_helper(&root, Arc::new(NoopHelper));
    let snapshots = api.subscribe_categories(&[EventCategory::Snapshot]);
    let lifecycle = api.subscribe_categories(&[EventCategory::Lifecycle]);
    let rec = api.create_box("A", &Policy::default()).unwrap();
    let _ = api.create_snapshot(&rec.id, "s1").unwrap();

    let snap: Vec<EventKind> = snapshots.try_iter().map(|event| event.kind).collect();
    assert_eq!(snap.len(), 1);
    assert!(matches!(snap[0], EventKind::SnapshotCreated { .. }));
    let life: Vec<EventKind> = lifecycle.try_iter().map(|event| event.kind).collect();
    assert_eq!(life.len(), 1);
    assert!(matches!(life[0], EventKind::BoxCreated { .. }));
    let _ = std::fs::remove_dir_all(&root);
}
