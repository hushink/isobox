use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::id::BoxId;

/// A published event with a stream-wide monotonic sequence number and
/// wall-clock timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: EventKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum EventCategory {
    Lifecycle,
    Snapshot,
    Session,
    Process,
    Policy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum EventKind {
    BoxCreated {
        box_id: BoxId,
        display_name: String,
    },
    BoxDeleted {
        box_id: BoxId,
    },
    SnapshotCreated {
        box_id: BoxId,
        name: String,
    },
    SnapshotDeleted {
        box_id: BoxId,
        name: String,
    },
    /// `snapshot: None` means the box was reset to its initial empty state.
    BoxRestored {
        box_id: BoxId,
        snapshot: Option<String>,
    },
    SessionStarted {
        box_id: BoxId,
        session_id: u64,
    },
    SessionEnded {
        box_id: BoxId,
        session_id: u64,
    },
    ProcessSpawned {
        box_id: BoxId,
        pid: u32,
        ppid: u32,
        exe_path: PathBuf,
    },
    ProcessExited {
        box_id: BoxId,
        pid: u32,
        exit_code: u32,
    },
    PolicyChanged {
        box_id: BoxId,
    },
    BoxMetadataChanged {
        box_id: BoxId,
    },
    /// A policy was applied with reduced enforcement (for example ICMP
    /// filtering requested while the kernel driver is unavailable).
    PolicyWarning {
        box_id: BoxId,
        message: String,
    },
}

impl EventKind {
    pub fn category(&self) -> EventCategory {
        match self {
            EventKind::BoxCreated { .. }
            | EventKind::BoxDeleted { .. }
            | EventKind::BoxMetadataChanged { .. } => EventCategory::Lifecycle,
            EventKind::SnapshotCreated { .. }
            | EventKind::SnapshotDeleted { .. }
            | EventKind::BoxRestored { .. } => EventCategory::Snapshot,
            EventKind::SessionStarted { .. } | EventKind::SessionEnded { .. } => {
                EventCategory::Session
            }
            EventKind::ProcessSpawned { .. } | EventKind::ProcessExited { .. } => {
                EventCategory::Process
            }
            EventKind::PolicyChanged { .. } | EventKind::PolicyWarning { .. } => {
                EventCategory::Policy
            }
        }
    }
}

fn category_bit(category: EventCategory) -> u32 {
    match category {
        EventCategory::Lifecycle => 1 << 0,
        EventCategory::Snapshot => 1 << 1,
        EventCategory::Session => 1 << 2,
        EventCategory::Process => 1 << 3,
        EventCategory::Policy => 1 << 4,
    }
}

/// In-memory, multi-subscriber event stream (not persisted).
pub struct EventHub {
    inner: Mutex<HubInner>,
}

struct HubInner {
    seq: u64,
    subscribers: Vec<(Sender<Event>, u32)>,
}

impl EventHub {
    pub fn new() -> Self {
        EventHub {
            inner: Mutex::new(HubInner {
                seq: 0,
                subscribers: Vec::new(),
            }),
        }
    }

    pub fn subscribe(&self) -> Receiver<Event> {
        self.subscribe_mask(u32::MAX)
    }

    pub fn subscribe_categories(&self, categories: &[EventCategory]) -> Receiver<Event> {
        let mask = categories
            .iter()
            .fold(0u32, |mask, category| mask | category_bit(*category));
        self.subscribe_mask(mask)
    }

    fn subscribe_mask(&self, mask: u32) -> Receiver<Event> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .subscribers
            .push((tx, mask));
        rx
    }

    pub fn publish(&self, kind: EventKind) -> Event {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.seq += 1;
        let bit = category_bit(kind.category());
        let event = Event {
            seq: inner.seq,
            timestamp_ms: now_ms(),
            kind,
        };
        // Drop disconnected subscribers; never fail the publisher.
        inner
            .subscribers
            .retain(|(tx, mask)| *mask & bit == 0 || tx.send(event.clone()).is_ok());
        event
    }
}

impl Default for EventHub {
    fn default() -> Self {
        Self::new()
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
