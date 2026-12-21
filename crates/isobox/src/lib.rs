//! isobox: UI-agnostic Windows high-isolation sandbox library (v1).

pub mod api;
pub mod box_lock;
pub mod elevated_helper;
pub mod event;
pub mod helper;
pub mod helper_ops;
pub mod id;
pub mod layout;
pub mod mapping;
pub mod netplan;
pub mod platform;
pub mod policy;
pub mod snapshot;
pub mod store;

pub use api::{Isobox, IsoboxError, SessionHandle, StartSpec};
pub use event::{Event, EventHub, EventKind};
pub use id::{BoxId, IdError};
pub use layout::{Layout, SnapshotNameError};
pub use mapping::{MappingError, effective_mappings, validate_host_path, validate_mappings};
pub use policy::{
    Cidr, CidrParseError, InboundPolicy, Mapping, MappingAccess, NetworkMode, NetworkPolicy,
    Policy, PolicyError, ResourceLimits, UiRestrictions,
};
pub use store::{BoxRecord, Store, StoreError};
