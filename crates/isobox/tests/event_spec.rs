use isobox::{BoxId, EventHub, EventKind};
use std::path::PathBuf;

fn box_id() -> BoxId {
    BoxId::parse("ibx_0123456789ab").unwrap()
}

#[test]
fn publish_assigns_monotonic_seq_and_timestamp() {
    let hub = EventHub::new();
    let e1 = hub.publish(EventKind::BoxDeleted { box_id: box_id() });
    let e2 = hub.publish(EventKind::PolicyChanged { box_id: box_id() });
    let e3 = hub.publish(EventKind::BoxDeleted { box_id: box_id() });
    assert_eq!((e1.seq, e2.seq, e3.seq), (1, 2, 3));
    assert!(e1.timestamp_ms > 0);
    assert!(e2.timestamp_ms >= e1.timestamp_ms);
    assert!(e3.timestamp_ms >= e2.timestamp_ms);
}

#[test]
fn all_subscribers_receive_published_events() {
    let hub = EventHub::new();
    let rx1 = hub.subscribe();
    let rx2 = hub.subscribe();
    let kind = EventKind::SessionStarted {
        box_id: box_id(),
        session_id: 7,
    };
    let published = hub.publish(kind);
    assert_eq!(rx1.recv().unwrap(), published);
    assert_eq!(rx2.recv().unwrap(), published);
    assert!(rx1.try_recv().is_err());
    assert!(rx2.try_recv().is_err());
}

#[test]
fn subscriber_added_later_only_sees_future_events() {
    let hub = EventHub::new();
    hub.publish(EventKind::BoxDeleted { box_id: box_id() });
    let rx = hub.subscribe();
    assert!(rx.try_recv().is_err());
    let e = hub.publish(EventKind::PolicyChanged { box_id: box_id() });
    let got = rx.recv().unwrap();
    assert_eq!(got, e);
    assert_eq!(got.seq, 2);
}

#[test]
fn dropped_subscriber_does_not_break_others() {
    let hub = EventHub::new();
    let rx1 = hub.subscribe();
    let rx2 = hub.subscribe();
    let rx3 = hub.subscribe();
    drop(rx1);
    let e = hub.publish(EventKind::BoxDeleted { box_id: box_id() });
    assert_eq!(rx2.recv().unwrap(), e);
    assert_eq!(rx3.recv().unwrap(), e);
    drop(rx2);
    let e2 = hub.publish(EventKind::PolicyChanged { box_id: box_id() });
    assert_eq!(rx3.recv().unwrap(), e2);
}

#[test]
fn event_kinds_serialize_as_tagged_json() {
    let kind = EventKind::ProcessSpawned {
        box_id: box_id(),
        pid: 100,
        ppid: 50,
        exe_path: PathBuf::from(r"C:\Apps\Demo\app.exe"),
    };
    let json = serde_json::to_string(&kind).unwrap();
    assert!(json.contains(r#""type":"process-spawned""#), "{json}");
    let back: EventKind = serde_json::from_str(&json).unwrap();
    assert_eq!(back, kind);
}

#[test]
fn box_id_roundtrips_through_json() {
    let id = box_id();
    let json = serde_json::to_string(&id).unwrap();
    assert_eq!(json, r#""ibx_0123456789ab""#);
    let back: BoxId = serde_json::from_str(&json).unwrap();
    assert_eq!(back, id);
    assert!(serde_json::from_str::<BoxId>("\"junk\"").is_err());
}

#[test]
fn all_event_kinds_roundtrip() {
    let kinds = vec![
        EventKind::BoxCreated {
            box_id: box_id(),
            display_name: "浏览器沙盒".to_string(),
        },
        EventKind::BoxDeleted { box_id: box_id() },
        EventKind::SnapshotCreated {
            box_id: box_id(),
            name: "s1".to_string(),
        },
        EventKind::SnapshotDeleted {
            box_id: box_id(),
            name: "s1".to_string(),
        },
        EventKind::BoxRestored {
            box_id: box_id(),
            snapshot: Some("s1".to_string()),
        },
        EventKind::BoxRestored {
            box_id: box_id(),
            snapshot: None,
        },
        EventKind::SessionStarted {
            box_id: box_id(),
            session_id: 1,
        },
        EventKind::SessionEnded {
            box_id: box_id(),
            session_id: 1,
        },
        EventKind::ProcessSpawned {
            box_id: box_id(),
            pid: 10,
            ppid: 5,
            exe_path: PathBuf::from(r"C:\a\b.exe"),
        },
        EventKind::ProcessExited {
            box_id: box_id(),
            pid: 10,
            exit_code: 0,
        },
        EventKind::PolicyChanged { box_id: box_id() },
    ];
    for k in kinds {
        let json = serde_json::to_string(&k).unwrap();
        assert_eq!(serde_json::from_str::<EventKind>(&json).unwrap(), k);
    }
}
