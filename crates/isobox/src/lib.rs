//! isobox: UI-agnostic Windows high-isolation sandbox library (v1).

pub mod api;
pub mod audit;
pub mod audit_log;
pub mod box_archive;
pub mod box_lock;
pub mod capabilities;
pub mod c_abi;
pub mod cleanup;
pub mod connection;
pub mod dns_policy;
pub mod driver;
pub mod elevated_helper;
pub mod event;
pub mod helper;
pub mod helper_ops;
pub mod icmp_rules;
pub mod id;
pub mod inbound_rules;
pub mod layout;
pub mod mapping;
pub mod net_rules;
pub mod netplan;
pub mod persistence;
pub mod platform;
pub mod policy;
pub mod process_rules;
pub mod proxy;
pub mod registry;
pub mod registry_rules;
pub mod registry_value_rules;
pub mod rules;
pub mod runtime;
pub mod rule_pack;
pub mod rule_sim;
pub mod signature;
pub mod snapshot;
pub mod snapshot_archive;
pub mod snapshot_policy;
pub mod storage;
pub mod store;
pub mod template;
pub mod virtual_layer;

pub use api::{Isobox, IsoboxError, SessionHandle, StartSpec};
pub use audit::{
    AuditBatch, AuditDetailBatch, AuditDetailRecord, AuditError, AuditRecord, AuditResult,
};
pub use audit_log::{
    AuditLogError, AuditLogExportFormat, AuditLogExportInfo, AuditLogPage, AuditLogQuery,
    AuditLogRecord, AuditLogStore, AuditSummary, AuditSyncOutcome, AuditTimelineBucket,
    FileAuditLogStore,
};
pub use box_archive::{BOX_ARCHIVE_VERSION, BoxArchiveError, BoxArchiveInfo};
pub use capabilities::{Capabilities, ErrorDetail, LIBRARY_FEATURES};
pub use cleanup::{CleanupPolicy, CleanupPolicyStore, FileCleanupPolicyStore};
pub use connection::{ConnectionInfo, ConnectionProtocol, TcpConnectionState};
pub use dns_policy::{
    DnsPolicy, DnsPolicyError, DnsPolicyMode, DnsPolicyStore, FileDnsPolicyStore,
};
pub use event::{Event, EventCategory, EventHub, EventKind};
pub use id::{BoxId, IdError};
pub use icmp_rules::{IcmpRule, IcmpRuleError, IcmpRuleSet};
pub use inbound_rules::{InboundRule, InboundRuleError, InboundRuleSet};
pub use layout::{Layout, SnapshotNameError};
pub use mapping::{MappingError, effective_mappings, validate_host_path, validate_mappings};
pub use net_rules::{
    FileNetworkRuleStore, NetworkProtocol, NetworkRule, NetworkRuleAction, NetworkRuleError,
    NetworkRuleMode, NetworkRuleSet, NetworkRuleStore,
};
pub use persistence::{
    BoxMetaStore, BoxMetadata, FileBoxMetaStore, FileSnapshotMetaStore, IsoboxStores,
    MetadataStoreError, SnapshotInfo, SnapshotKind, SnapshotMetaError, SnapshotMetaStore,
};
pub use policy::{
    Cidr, CidrParseError, InboundPolicy, Mapping, MappingAccess, NetworkMode, NetworkPolicy,
    Policy, PolicyError, RegistryMapping, ResourceLimits, UiRestrictions, VirtualizationPolicy,
    WriteStrategy,
};
pub use process_rules::{ProcessRule, ProcessRuleAction, ProcessRuleError, ProcessRuleSet};
pub use proxy::{
    DEFAULT_PROXY_PORT, FileProxyPolicyStore, ProxyError, ProxyInfo, ProxyPolicy,
    ProxyPolicyError, ProxyPolicyMode, ProxyPolicyStore, ProxyStats, Socks5Proxy,
};
pub use registry::{
    RegistryMappingError, parse_hklm_subkey, same_registry_key, validate_registry_key,
    validate_registry_mappings,
};
pub use registry_rules::{RegistryRule, RegistryRuleError, RegistryRuleSet};
pub use registry_value_rules::{
    RegistryValueRule, RegistryValueRuleError, RegistryValueRuleSet,
};
pub use rules::{FileRule, FileRuleStore, RuleAccess, RuleAction, RuleError, RuleSet, RuleStore};
pub use rule_pack::{
    RULE_PACK_VERSION, RulePack, RulePackError, RulePackImportMode, RulePackImportOutcome,
    RulePackInfo,
};
pub use rule_sim::{
    SimulationAction, SimulationCategory, SimulationDecision, SimulationError, SimulationRequest,
    simulate_rules,
};
pub use runtime::{BoxState, BoxSummary, ProcessInfo, SessionInfo, SessionState};
pub use signature::{
    ProcessSignature, SignatureError, SignatureStatus, verify_process_signature, verify_signature,
};
pub use snapshot::{
    DiffChange, DiffEntry, DiffLayer, DiffSummary, ExportArea, RestoreOptions, RestoreOutcome,
    RestorePlan, SnapshotDiff,
};
pub use snapshot_policy::{
    FileSnapshotPolicyStore, RetentionOutcome, SnapshotPolicy, SnapshotPolicyError,
    SnapshotPolicyStore,
};
pub use snapshot_archive::{SnapshotArchiveInfo, SNAPSHOT_ARCHIVE_VERSION};
pub use storage::{
    BoxStorageInfo, ReclaimOptions, ReclaimOutcome, StorageError, StorageReport,
};
pub use template::{
    BoxTemplate, FileTemplateStore, TemplateError, TemplateStore,
};
pub use virtual_layer::{
    VirtualLayerError, VirtualLayerPage, VirtualLayerQuery, VirtualLayerRecord,
};
pub use store::{BoxRecord, Store, StoreError};
