use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use crate::box_lock::{BoxLock, BoxLockError};
use crate::event::{Event, EventHub, EventKind};
use crate::helper::{HelperClient, HelperCommand, HelperError};
use crate::id::BoxId;
use crate::layout::Layout;
use crate::platform::PlatformError;
use crate::platform::crypto;
use crate::policy::Policy;
use crate::snapshot::{self, SnapshotError};
use crate::store::{BoxRecord, Store, StoreError};

/// UI-agnostic facade wiring the store, event hub, snapshots and the
/// privileged helper together.
pub struct Isobox {
    store: Store,
    hub: EventHub,
    helper: Arc<dyn HelperClient>,
}

impl Isobox {
    pub fn with_helper(root: impl Into<PathBuf>, helper: Arc<dyn HelperClient>) -> Self {
        Isobox {
            store: Store::new(root),
            hub: EventHub::new(),
            helper,
        }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn subscribe(&self) -> Receiver<Event> {
        self.hub.subscribe()
    }

    pub fn create_box(
        &self,
        display_name: &str,
        policy: &Policy,
    ) -> Result<BoxRecord, IsoboxError> {
        let rec = self.store.create(display_name, policy)?;
        let layout = self.store.layout();
        let provision = (|| -> Result<(), IsoboxError> {
            let password = crypto::generate_password()?;
            let blob = crypto::protect_secret(password.as_bytes())?;
            self.helper.execute(HelperCommand::ProvisionBox {
                box_id: rec.id.clone(),
                password,
                profile_dir: layout.profile_dir(&rec.id),
            })?;
            self.helper.execute(HelperCommand::ApplyNetworkPolicy {
                box_id: rec.id.clone(),
                policy: rec.policy.network.clone(),
            })?;
            self.store.set_credential(&rec.id, &blob)?;
            Ok(())
        })();
        if let Err(e) = provision {
            let _ = self.helper.execute(HelperCommand::DeleteBox {
                box_id: rec.id.clone(),
                box_dir: layout.box_dir(&rec.id),
            });
            let _ = self.store.remove(&rec.id);
            return Err(e);
        }
        self.hub.publish(EventKind::BoxCreated {
            box_id: rec.id.clone(),
            display_name: rec.display_name.clone(),
        });
        Ok(rec)
    }

    pub fn delete_box(&self, id: &BoxId) -> Result<(), IsoboxError> {
        let rec = self.store.get(id)?;
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        for mapping in &rec.policy.mappings {
            let _ = self.helper.execute(HelperCommand::RevokeMapping {
                box_id: id.clone(),
                host_path: mapping.host_path.clone(),
            });
        }
        self.helper.execute(HelperCommand::DeleteBox {
            box_id: id.clone(),
            box_dir: layout.box_dir(id),
        })?;
        if layout.meta_path(id).is_file() {
            self.store.remove(id)?;
        }
        self.hub
            .publish(EventKind::BoxDeleted { box_id: id.clone() });
        Ok(())
    }

    pub fn save_policy(&self, id: &BoxId, policy: &Policy) -> Result<(), IsoboxError> {
        let old = self.store.get(id)?.policy;
        self.store.save_policy(id, policy)?;
        match BoxLock::acquire(self.store.layout(), id) {
            Ok(_lock) => {
                // No active session: apply network rules now. During a session
                // the policy is frozen and applied when the next session starts.
                if let Err(e) = self.helper.execute(HelperCommand::ApplyNetworkPolicy {
                    box_id: id.clone(),
                    policy: policy.network.clone(),
                }) {
                    let _ = self.store.save_policy(id, &old);
                    return Err(e.into());
                }
            }
            Err(BoxLockError::AlreadyLocked(_)) => {}
            Err(e) => return Err(e.into()),
        }
        self.hub
            .publish(EventKind::PolicyChanged { box_id: id.clone() });
        Ok(())
    }

    pub fn create_snapshot(&self, id: &BoxId, name: &str) -> Result<(), IsoboxError> {
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        snapshot::create(layout, id, name)?;
        self.hub.publish(EventKind::SnapshotCreated {
            box_id: id.clone(),
            name: name.to_owned(),
        });
        Ok(())
    }

    pub fn list_snapshots(&self, id: &BoxId) -> Result<Vec<String>, IsoboxError> {
        Ok(snapshot::list(self.store.layout(), id)?)
    }

    pub fn delete_snapshot(&self, id: &BoxId, name: &str) -> Result<(), IsoboxError> {
        snapshot::delete(self.store.layout(), id, name)?;
        self.hub.publish(EventKind::SnapshotDeleted {
            box_id: id.clone(),
            name: name.to_owned(),
        });
        Ok(())
    }

    pub fn restore_snapshot(&self, id: &BoxId, name: &str) -> Result<(), IsoboxError> {
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        snapshot::restore(layout, id, name)?;
        self.hub.publish(EventKind::BoxRestored {
            box_id: id.clone(),
            snapshot: Some(name.to_owned()),
        });
        Ok(())
    }

    pub fn reset_data(&self, id: &BoxId) -> Result<(), IsoboxError> {
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        snapshot::reset(layout, id)?;
        self.hub.publish(EventKind::BoxRestored {
            box_id: id.clone(),
            snapshot: None,
        });
        Ok(())
    }

    pub fn export(&self, id: &BoxId, rel_path: &Path, host_dest: &Path) -> Result<(), IsoboxError> {
        Ok(snapshot::export(
            self.store.layout(),
            id,
            rel_path,
            host_dest,
        )?)
    }
}

fn acquire_exclusive(layout: &Layout, id: &BoxId) -> Result<BoxLock, IsoboxError> {
    BoxLock::acquire(layout, id).map_err(|e| match e {
        BoxLockError::AlreadyLocked(_) => IsoboxError::SessionActive(id.clone()),
        BoxLockError::BoxNotFound(_) => IsoboxError::Store(StoreError::NotFound(id.clone())),
        other => IsoboxError::Lock(other),
    })
}

#[derive(Debug)]
pub enum IsoboxError {
    Store(StoreError),
    Snapshot(SnapshotError),
    Lock(BoxLockError),
    Helper(HelperError),
    Platform(PlatformError),
    SessionActive(BoxId),
}

impl fmt::Display for IsoboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IsoboxError::Store(e) => write!(f, "{e}"),
            IsoboxError::Snapshot(e) => write!(f, "{e}"),
            IsoboxError::Lock(e) => write!(f, "{e}"),
            IsoboxError::Helper(e) => write!(f, "{e}"),
            IsoboxError::Platform(e) => write!(f, "{e}"),
            IsoboxError::SessionActive(id) => {
                write!(f, "box has an active session: {id}")
            }
        }
    }
}

impl std::error::Error for IsoboxError {}

impl From<StoreError> for IsoboxError {
    fn from(e: StoreError) -> Self {
        IsoboxError::Store(e)
    }
}

impl From<SnapshotError> for IsoboxError {
    fn from(e: SnapshotError) -> Self {
        IsoboxError::Snapshot(e)
    }
}

impl From<BoxLockError> for IsoboxError {
    fn from(e: BoxLockError) -> Self {
        IsoboxError::Lock(e)
    }
}

impl From<HelperError> for IsoboxError {
    fn from(e: HelperError) -> Self {
        IsoboxError::Helper(e)
    }
}

impl From<PlatformError> for IsoboxError {
    fn from(e: PlatformError) -> Self {
        IsoboxError::Platform(e)
    }
}
