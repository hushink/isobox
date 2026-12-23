use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::audit::AuditError;
use crate::audit_log::{
    AuditLogError, AuditLogExportFormat, AuditLogExportInfo, AuditLogPage, AuditLogQuery,
    AuditLogRecord, AuditLogStore, AuditSummary, AuditSyncOutcome, AuditTimelineBucket,
    FileAuditLogStore, AUDIT_LOG_MAX_LIMIT, AUDIT_SYNC_MAX_BATCHES,
};
use crate::box_archive::{BoxArchiveError, BoxArchiveInfo, BoxArchiveManifest};
use crate::capabilities::{Capabilities, ErrorDetail, LIBRARY_FEATURES};
use crate::driver::DriverClient;
use crate::box_lock::{BoxLock, BoxLockError};
use crate::cleanup::{CleanupPolicy, CleanupPolicyStore, FileCleanupPolicyStore};
use crate::dns_policy::{DnsPolicy, DnsPolicyError, DnsPolicyStore, FileDnsPolicyStore};
use crate::event::{Event, EventHub, EventKind};
use crate::helper::{HelperClient, HelperCommand, HelperError, ProcessAction};
use crate::icmp_rules::{IcmpRuleError, IcmpRuleSet};
use crate::id::BoxId;
use crate::inbound_rules::{InboundRuleError, InboundRuleSet};
use crate::layout::Layout;
use crate::mapping::{effective_mappings, same_host_path};
use crate::net_rules::{
    FileNetworkRuleStore, NetworkRuleError, NetworkRuleSet, NetworkRuleStore,
};
use crate::persistence::{
    BoxMetaStore, BoxMetadata, FileBoxMetaStore, IsoboxStores, SnapshotInfo, SnapshotKind,
    SnapshotMetaError, SnapshotMetaStore,
};
use crate::platform::env::{
    encode_env_block, host_env, merge_env, sandbox_identity_env, sandbox_profile_env,
};
use crate::platform::job::{Job, JobLimits};
use crate::platform::session::{SpawnSpec, spawn_with_logon};
use crate::platform::{PlatformError, crypto, process};
use crate::policy::{Policy, WriteStrategy};
use crate::process_rules::{ProcessRuleError, ProcessRuleSet};
use crate::proxy::{
    FileProxyPolicyStore, ProxyError, ProxyInfo, ProxyPolicy, ProxyPolicyError, ProxyPolicyMode,
    ProxyPolicyStore, Socks5Proxy,
};
use crate::registry::same_registry_key;
use crate::registry_rules::{RegistryRuleError, RegistryRuleSet};
use crate::registry_value_rules::{RegistryValueRuleError, RegistryValueRuleSet};
use crate::rules::{FileRuleStore, RuleError, RuleSet, RuleStore};
use crate::rule_pack::{
    RulePack, RulePackError, RulePackImportMode, RulePackImportOutcome, RulePackInfo,
    RULE_PACK_VERSION,
};
use crate::rule_sim::{SimulationDecision, SimulationError, SimulationRequest};
use crate::snapshot_policy::{
    FileSnapshotPolicyStore, RetentionOutcome, SnapshotPolicy, SnapshotPolicyError,
    SnapshotPolicyStore,
};
use crate::storage::{BoxStorageInfo, ReclaimOptions, ReclaimOutcome, StorageError, StorageReport};
use crate::template::{BoxTemplate, FileTemplateStore, TemplateError, TemplateStore};
use crate::virtual_layer::{
    VirtualLayerError, VirtualLayerPage, VirtualLayerQuery,
};
use crate::runtime::{
    self, BoxState, BoxSummary, ProcessInfo, SessionInfo, SessionRegistry, SessionState,
};
use crate::signature::{ProcessSignature, SignatureError};
use crate::snapshot::{
    self, ExportArea, RestoreOptions, RestoreOutcome, RestorePlan, SnapshotDiff, SnapshotError,
};
use crate::store::{BoxRecord, Store, StoreError};

/// What to launch inside a box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartSpec {
    pub exe_path: PathBuf,
    pub args: String,
    pub cwd: Option<PathBuf>,
}

impl StartSpec {
    pub fn new(exe_path: impl Into<PathBuf>) -> Self {
        StartSpec {
            exe_path: exe_path.into(),
            args: String::new(),
            cwd: None,
        }
    }

    pub fn args(mut self, args: impl Into<String>) -> Self {
        self.args = args.into();
        self
    }

    pub fn cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }
}

/// Handle of a running session. Dropping the handle keeps the session (and
/// its box lock) alive in the monitor thread until the process tree exits;
/// call `stop` to terminate the tree or `wait` to block until it ends.
pub struct SessionHandle {
    job: Arc<Job>,
    pid: u32,
    session_id: u64,
    monitor: Option<JoinHandle<()>>,
}

impl fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionHandle")
            .field("pid", &self.pid)
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl SessionHandle {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Terminate every process in the session's job.
    pub fn stop(&self) -> Result<(), IsoboxError> {
        Ok(self.job.terminate()?)
    }

    /// Block until the whole process tree has exited.
    pub fn wait(mut self) {
        if let Some(handle) = self.monitor.take() {
            let _ = handle.join();
        }
    }
}

/// UI-agnostic facade wiring the store, event hub, snapshots and the
/// privileged helper together.
pub struct Isobox {
    store: Store,
    hub: Arc<EventHub>,
    helper: Arc<dyn HelperClient>,
    sessions: Arc<SessionRegistry>,
    snapshot_store: Arc<dyn SnapshotMetaStore>,
    box_meta_store: Arc<dyn BoxMetaStore>,
    rule_store: Arc<dyn RuleStore>,
    network_rule_store: Arc<dyn NetworkRuleStore>,
    dns_policy_store: Arc<dyn DnsPolicyStore>,
    proxy_policy_store: Arc<dyn ProxyPolicyStore>,
    cleanup_policy_store: Arc<dyn CleanupPolicyStore>,
    snapshot_policy_store: Arc<dyn SnapshotPolicyStore>,
    audit_log_store: Arc<dyn AuditLogStore>,
    template_store: Arc<dyn TemplateStore>,
    driver: Arc<dyn DriverClient + Send + Sync>,
    online_guard: Arc<Mutex<()>>,
    session_control: Mutex<()>,
    next_session_id: AtomicU64,
}

impl Isobox {
    /// Production constructor: locates `isobox-helper.exe` next to the host
    /// executable (or via `ISOBOX_HELPER`) and requests elevation on demand.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, IsoboxError> {
        let host_exe =
            std::env::current_exe().map_err(|e| IsoboxError::Platform(PlatformError::Io(e)))?;
        let helper = crate::elevated_helper::ElevatedHelper::from_host_exe(
            &host_exe,
            crate::elevated_helper::LaunchMode::Elevate,
        )?;
        Ok(Isobox::with_helper(root, Arc::new(helper)))
    }

    /// Production constructor using the default store root
    /// `%LOCALAPPDATA%\isobox`.
    pub fn open_default() -> Result<Self, IsoboxError> {
        let root = Layout::default_root().ok_or(IsoboxError::DefaultRootUnavailable)?;
        Isobox::new(root)
    }

    pub fn with_helper(root: impl Into<PathBuf>, helper: Arc<dyn HelperClient>) -> Self {
        let root = root.into();
        let stores = IsoboxStores::file_backed(root.clone());
        Self::with_stores(root, helper, stores)
    }

    /// Construct with an application-provided snapshot metadata store. The
    /// store can be backed by any durable application persistence layer while
    /// snapshot content blobs remain in the box directory.
    pub fn with_snapshot_store(
        root: impl Into<PathBuf>,
        helper: Arc<dyn HelperClient>,
        snapshot_store: Arc<dyn SnapshotMetaStore>,
    ) -> Self {
        let root = root.into();
        let stores = IsoboxStores {
            snapshot_meta: snapshot_store,
            box_meta: Arc::new(FileBoxMetaStore::new(root.clone())),
        };
        Self::with_stores(root, helper, stores)
    }

    /// Construct with fully application-provided metadata persistence backends.
    pub fn with_stores(
        root: impl Into<PathBuf>,
        helper: Arc<dyn HelperClient>,
        stores: IsoboxStores,
    ) -> Self {
        let root = root.into();
        let rule_store = Arc::new(FileRuleStore::new(root.clone()));
        let network_rule_store = Arc::new(FileNetworkRuleStore::new(root.clone()));
        let dns_policy_store = Arc::new(FileDnsPolicyStore::new(root.clone()));
        let proxy_policy_store = Arc::new(FileProxyPolicyStore::new(root.clone()));
        let cleanup_policy_store = Arc::new(FileCleanupPolicyStore::new(root.clone()));
        Self::with_all_stores(
            root,
            helper,
            stores,
            rule_store,
            network_rule_store,
            dns_policy_store,
            proxy_policy_store,
            cleanup_policy_store,
        )
    }

    /// Construct with an application-provided file rule store; snapshot and
    /// box metadata stores use their default file-backed implementations.
    pub fn with_rule_store(
        root: impl Into<PathBuf>,
        helper: Arc<dyn HelperClient>,
        rule_store: Arc<dyn RuleStore>,
    ) -> Self {
        let root = root.into();
        let stores = IsoboxStores::file_backed(root.clone());
        let network_rule_store = Arc::new(FileNetworkRuleStore::new(root.clone()));
        let dns_policy_store = Arc::new(FileDnsPolicyStore::new(root.clone()));
        let proxy_policy_store = Arc::new(FileProxyPolicyStore::new(root.clone()));
        let cleanup_policy_store = Arc::new(FileCleanupPolicyStore::new(root.clone()));
        Self::with_all_stores(
            root,
            helper,
            stores,
            rule_store,
            network_rule_store,
            dns_policy_store,
            proxy_policy_store,
            cleanup_policy_store,
        )
    }

    /// Construct with an application-provided network rule store; other
    /// persistence uses the default file-backed implementations.
    pub fn with_network_rule_store(
        root: impl Into<PathBuf>,
        helper: Arc<dyn HelperClient>,
        network_rule_store: Arc<dyn NetworkRuleStore>,
    ) -> Self {
        let root = root.into();
        let stores = IsoboxStores::file_backed(root.clone());
        let rule_store = Arc::new(FileRuleStore::new(root.clone()));
        let dns_policy_store = Arc::new(FileDnsPolicyStore::new(root.clone()));
        let proxy_policy_store = Arc::new(FileProxyPolicyStore::new(root.clone()));
        let cleanup_policy_store = Arc::new(FileCleanupPolicyStore::new(root.clone()));
        Self::with_all_stores(
            root,
            helper,
            stores,
            rule_store,
            network_rule_store,
            dns_policy_store,
            proxy_policy_store,
            cleanup_policy_store,
        )
    }

    /// Construct with application-provided file and network rule stores.
    pub fn with_rule_and_network_stores(
        root: impl Into<PathBuf>,
        helper: Arc<dyn HelperClient>,
        rule_store: Arc<dyn RuleStore>,
        network_rule_store: Arc<dyn NetworkRuleStore>,
    ) -> Self {
        let root = root.into();
        let stores = IsoboxStores::file_backed(root.clone());
        let dns_policy_store = Arc::new(FileDnsPolicyStore::new(root.clone()));
        let proxy_policy_store = Arc::new(FileProxyPolicyStore::new(root.clone()));
        let cleanup_policy_store = Arc::new(FileCleanupPolicyStore::new(root.clone()));
        Self::with_all_stores(
            root,
            helper,
            stores,
            rule_store,
            network_rule_store,
            dns_policy_store,
            proxy_policy_store,
            cleanup_policy_store,
        )
    }

    /// Construct with an application-provided DNS policy store; other
    /// persistence uses the default file-backed implementations.
    pub fn with_dns_policy_store(
        root: impl Into<PathBuf>,
        helper: Arc<dyn HelperClient>,
        dns_policy_store: Arc<dyn DnsPolicyStore>,
    ) -> Self {
        let root = root.into();
        let stores = IsoboxStores::file_backed(root.clone());
        let rule_store = Arc::new(FileRuleStore::new(root.clone()));
        let network_rule_store = Arc::new(FileNetworkRuleStore::new(root.clone()));
        let proxy_policy_store = Arc::new(FileProxyPolicyStore::new(root.clone()));
        let cleanup_policy_store = Arc::new(FileCleanupPolicyStore::new(root.clone()));
        Self::with_all_stores(
            root,
            helper,
            stores,
            rule_store,
            network_rule_store,
            dns_policy_store,
            proxy_policy_store,
            cleanup_policy_store,
        )
    }

    /// Construct with an application-provided proxy policy store; other
    /// persistence uses the default file-backed implementations.
    pub fn with_proxy_policy_store(
        root: impl Into<PathBuf>,
        helper: Arc<dyn HelperClient>,
        proxy_policy_store: Arc<dyn ProxyPolicyStore>,
    ) -> Self {
        let root = root.into();
        let stores = IsoboxStores::file_backed(root.clone());
        let rule_store = Arc::new(FileRuleStore::new(root.clone()));
        let network_rule_store = Arc::new(FileNetworkRuleStore::new(root.clone()));
        let dns_policy_store = Arc::new(FileDnsPolicyStore::new(root.clone()));
        let cleanup_policy_store = Arc::new(FileCleanupPolicyStore::new(root.clone()));
        Self::with_all_stores(
            root,
            helper,
            stores,
            rule_store,
            network_rule_store,
            dns_policy_store,
            proxy_policy_store,
            cleanup_policy_store,
        )
    }

    /// Construct with an application-provided session-end cleanup policy store.
    pub fn with_cleanup_policy_store(
        root: impl Into<PathBuf>,
        helper: Arc<dyn HelperClient>,
        cleanup_policy_store: Arc<dyn CleanupPolicyStore>,
    ) -> Self {
        let root = root.into();
        let stores = IsoboxStores::file_backed(root.clone());
        let rule_store = Arc::new(FileRuleStore::new(root.clone()));
        let network_rule_store = Arc::new(FileNetworkRuleStore::new(root.clone()));
        let dns_policy_store = Arc::new(FileDnsPolicyStore::new(root.clone()));
        let proxy_policy_store = Arc::new(FileProxyPolicyStore::new(root.clone()));
        Self::with_all_stores(
            root,
            helper,
            stores,
            rule_store,
            network_rule_store,
            dns_policy_store,
            proxy_policy_store,
            cleanup_policy_store,
        )
    }

    /// Construct with an application-provided automatic snapshot policy store.
    pub fn with_snapshot_policy_store(
        root: impl Into<PathBuf>,
        helper: Arc<dyn HelperClient>,
        snapshot_policy_store: Arc<dyn SnapshotPolicyStore>,
    ) -> Self {
        let root = root.into();
        let stores = IsoboxStores::file_backed(root.clone());
        let rule_store = Arc::new(FileRuleStore::new(root.clone()));
        let network_rule_store = Arc::new(FileNetworkRuleStore::new(root.clone()));
        let dns_policy_store = Arc::new(FileDnsPolicyStore::new(root.clone()));
        let proxy_policy_store = Arc::new(FileProxyPolicyStore::new(root.clone()));
        let cleanup_policy_store = Arc::new(FileCleanupPolicyStore::new(root.clone()));
        Self::with_all_stores_full(
            root,
            helper,
            stores,
            rule_store,
            network_rule_store,
            dns_policy_store,
            proxy_policy_store,
            cleanup_policy_store,
            snapshot_policy_store,
        )
    }

    fn with_all_stores(
        root: PathBuf,
        helper: Arc<dyn HelperClient>,
        stores: IsoboxStores,
        rule_store: Arc<dyn RuleStore>,
        network_rule_store: Arc<dyn NetworkRuleStore>,
        dns_policy_store: Arc<dyn DnsPolicyStore>,
        proxy_policy_store: Arc<dyn ProxyPolicyStore>,
        cleanup_policy_store: Arc<dyn CleanupPolicyStore>,
    ) -> Self {
        let snapshot_policy_store = Arc::new(FileSnapshotPolicyStore::new(root.clone()));
        Self::with_all_stores_full(
            root,
            helper,
            stores,
            rule_store,
            network_rule_store,
            dns_policy_store,
            proxy_policy_store,
            cleanup_policy_store,
            snapshot_policy_store,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_all_stores_full(
        root: PathBuf,
        helper: Arc<dyn HelperClient>,
        stores: IsoboxStores,
        rule_store: Arc<dyn RuleStore>,
        network_rule_store: Arc<dyn NetworkRuleStore>,
        dns_policy_store: Arc<dyn DnsPolicyStore>,
        proxy_policy_store: Arc<dyn ProxyPolicyStore>,
        cleanup_policy_store: Arc<dyn CleanupPolicyStore>,
        snapshot_policy_store: Arc<dyn SnapshotPolicyStore>,
    ) -> Self {
        let audit_log_store = Arc::new(FileAuditLogStore::new(root.clone()));
        let template_store = Arc::new(FileTemplateStore::new(root.clone()));
        Isobox {
            store: Store::new(root),
            hub: Arc::new(EventHub::new()),
            helper,
            sessions: Arc::new(SessionRegistry::new()),
            snapshot_store: stores.snapshot_meta,
            box_meta_store: stores.box_meta,
            rule_store,
            network_rule_store,
            dns_policy_store,
            proxy_policy_store,
            cleanup_policy_store,
            snapshot_policy_store,
            audit_log_store,
            template_store,
            driver: Arc::new(crate::driver::KernelDriverClient),
            online_guard: Arc::new(Mutex::new(())),
            session_control: Mutex::new(()),
            next_session_id: AtomicU64::new(0),
        }
    }

    /// Override the kernel driver client used for audit/status queries (tests
    /// and custom transports).
    pub fn with_driver_client(mut self, driver: Arc<dyn DriverClient + Send + Sync>) -> Self {
        self.driver = driver;
        self
    }

    /// Override durable audit log persistence.
    pub fn with_audit_log_store(mut self, audit_log_store: Arc<dyn AuditLogStore>) -> Self {
        self.audit_log_store = audit_log_store;
        self
    }

    /// Override global template persistence.
    pub fn with_template_store(mut self, template_store: Arc<dyn TemplateStore>) -> Self {
        self.template_store = template_store;
        self
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Library/helper/driver protocol versions, live driver status when
    /// available, and the static list of implemented library features.
    pub fn capabilities(&self) -> Capabilities {
        let (driver, driver_error) = match self.driver.query_status() {
            Ok(status) => (Some(status), None),
            Err(e) => (None, Some(e.to_string())),
        };
        Capabilities {
            library_version: env!("CARGO_PKG_VERSION").to_string(),
            helper_protocol: crate::helper::HELPER_PROTOCOL_VERSION,
            driver_protocol: crate::driver::DRIVER_PROTOCOL_VERSION,
            icmp_protocol: crate::driver::DRIVER_ICMP_PROTOCOL_VERSION,
            driver,
            driver_error,
            features: LIBRARY_FEATURES
                .iter()
                .map(|feature| (*feature).to_string())
                .collect(),
        }
    }

    pub fn list_boxes(&self) -> Result<Vec<BoxRecord>, IsoboxError> {
        Ok(self.store.list()?)
    }

    pub fn get_box(&self, id: &BoxId) -> Result<BoxRecord, IsoboxError> {
        Ok(self.store.get(id)?)
    }

    /// Box rows combined with runtime state and persisted UI metadata.
    pub fn list_box_summaries(&self) -> Result<Vec<BoxSummary>, IsoboxError> {
        let boxes = self.store.list()?;
        let mut out = Vec::with_capacity(boxes.len());
        for rec in boxes {
            let metadata = self.box_meta_store.get(&rec.id)?.unwrap_or_default();
            let active_session = self.sessions.get(&rec.id);
            let state = if metadata.archived {
                BoxState::Archived
            } else {
                match &active_session {
                    Some(session) if session.state == SessionState::Frozen => BoxState::Frozen,
                    Some(_) => BoxState::Running,
                    None => BoxState::Stopped,
                }
            };
            out.push(BoxSummary {
                box_id: rec.id,
                display_name: rec.display_name,
                created_at_ms: rec.created_at_ms,
                state,
                metadata,
                active_session,
            });
        }
        Ok(out)
    }

    pub fn box_metadata(&self, id: &BoxId) -> Result<BoxMetadata, IsoboxError> {
        self.store.get(id)?;
        Ok(self.box_meta_store.get(id)?.unwrap_or_default())
    }

    pub fn set_box_metadata(&self, id: &BoxId, metadata: &BoxMetadata) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        let mut normalized = metadata.clone();
        if normalized.archived {
            if normalized.archived_at_ms.is_none() {
                normalized.archived_at_ms = Some(runtime::now_ms());
            }
        } else {
            normalized.archived_at_ms = None;
        }
        self.box_meta_store.put(id, &normalized)?;
        self.hub
            .publish(EventKind::BoxMetadataChanged { box_id: id.clone() });
        Ok(())
    }

    /// Archive a box. Archived boxes cannot start sessions until unarchived.
    pub fn archive_box(&self, id: &BoxId) -> Result<(), IsoboxError> {
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        let mut metadata = self.box_metadata(id)?;
        if !metadata.archived {
            metadata.archived = true;
            metadata.archived_at_ms = Some(runtime::now_ms());
            self.box_meta_store.put(id, &metadata)?;
            self.hub
                .publish(EventKind::BoxMetadataChanged { box_id: id.clone() });
        }
        Ok(())
    }

    pub fn unarchive_box(&self, id: &BoxId) -> Result<(), IsoboxError> {
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        let mut metadata = self.box_metadata(id)?;
        if metadata.archived {
            metadata.archived = false;
            metadata.archived_at_ms = None;
            self.box_meta_store.put(id, &metadata)?;
            self.hub
                .publish(EventKind::BoxMetadataChanged { box_id: id.clone() });
        }
        Ok(())
    }

    pub fn box_rules(&self, id: &BoxId) -> Result<RuleSet, IsoboxError> {
        self.store.get(id)?;
        Ok(self.rule_store.get(id)?.unwrap_or_default())
    }

    pub fn set_box_rules(&self, id: &BoxId, rules: &RuleSet) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        let expanded = rules.expanded().map_err(IsoboxError::Rules)?;
        self.rule_store.put(id, &expanded)?;
        Ok(())
    }

    pub fn box_registry_rules(&self, id: &BoxId) -> Result<RegistryRuleSet, IsoboxError> {
        self.store.get(id)?;
        Ok(self.rule_store.get_registry(id)?.unwrap_or_default())
    }

    pub fn set_box_registry_rules(
        &self,
        id: &BoxId,
        rules: &RegistryRuleSet,
    ) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        let expanded = rules.expanded().map_err(IsoboxError::RegistryRules)?;
        self.rule_store.put_registry(id, &expanded)?;
        Ok(())
    }

    pub fn box_registry_value_rules(
        &self,
        id: &BoxId,
    ) -> Result<RegistryValueRuleSet, IsoboxError> {
        self.store.get(id)?;
        Ok(self.rule_store.get_registry_values(id)?.unwrap_or_default())
    }

    pub fn set_box_registry_value_rules(
        &self,
        id: &BoxId,
        rules: &RegistryValueRuleSet,
    ) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        let expanded = rules
            .expanded()
            .map_err(IsoboxError::RegistryValueRules)?;
        self.rule_store.put_registry_values(id, &expanded)?;
        Ok(())
    }

    pub fn box_process_rules(&self, id: &BoxId) -> Result<ProcessRuleSet, IsoboxError> {
        self.store.get(id)?;
        Ok(self.rule_store.get_process(id)?.unwrap_or_default())
    }

    pub fn set_box_process_rules(
        &self,
        id: &BoxId,
        rules: &ProcessRuleSet,
    ) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        let expanded = rules.expanded().map_err(IsoboxError::ProcessRules)?;
        self.rule_store.put_process(id, &expanded)?;
        Ok(())
    }

    pub fn box_network_rules(&self, id: &BoxId) -> Result<NetworkRuleSet, IsoboxError> {
        self.store.get(id)?;
        Ok(self.network_rule_store.get(id)?.unwrap_or_default())
    }

    /// Persist explicit outbound network rules; they are applied to WFP on the
    /// next session start (and cleared before re-applying base policy).
    pub fn set_box_network_rules(
        &self,
        id: &BoxId,
        rules: &NetworkRuleSet,
    ) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        rules.validate().map_err(IsoboxError::NetworkRules)?;
        self.network_rule_store.put(id, rules)?;
        Ok(())
    }

    pub fn box_icmp_rules(&self, id: &BoxId) -> Result<IcmpRuleSet, IsoboxError> {
        self.store.get(id)?;
        Ok(self.rule_store.get_icmp_rules(id)?.unwrap_or_default())
    }

    pub fn set_box_icmp_rules(&self, id: &BoxId, rules: &IcmpRuleSet) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        rules.validate().map_err(IsoboxError::IcmpRules)?;
        self.rule_store.put_icmp_rules(id, rules)?;
        Ok(())
    }

    pub fn box_inbound_rules(&self, id: &BoxId) -> Result<InboundRuleSet, IsoboxError> {
        self.store.get(id)?;
        Ok(self.rule_store.get_inbound(id)?.unwrap_or_default())
    }

    /// Persist explicit inbound rules; they are applied to WFP on the next
    /// session start (and cleared before re-applying base policy).
    pub fn set_box_inbound_rules(
        &self,
        id: &BoxId,
        rules: &InboundRuleSet,
    ) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        rules.validate().map_err(IsoboxError::InboundRules)?;
        self.rule_store.put_inbound(id, rules)?;
        Ok(())
    }

    pub fn box_dns_policy(&self, id: &BoxId) -> Result<DnsPolicy, IsoboxError> {
        self.store.get(id)?;
        Ok(self.dns_policy_store.get(id)?.unwrap_or_default())
    }

    /// Persist the box's DNS egress policy; it is applied to WFP on the next
    /// session start (and cleared before re-applying base network policy).
    pub fn set_box_dns_policy(
        &self,
        id: &BoxId,
        policy: &DnsPolicy,
    ) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        policy.validate().map_err(IsoboxError::DnsPolicy)?;
        self.dns_policy_store.put(id, policy)?;
        Ok(())
    }

    pub fn box_proxy_policy(&self, id: &BoxId) -> Result<ProxyPolicy, IsoboxError> {
        self.store.get(id)?;
        Ok(self.proxy_policy_store.get(id)?.unwrap_or_default())
    }

    /// Persist the box's forced-proxy policy; it is applied on the next
    /// session start (a loopback SOCKS5 listener plus fail-closed WFP rules).
    pub fn set_box_proxy_policy(
        &self,
        id: &BoxId,
        policy: &ProxyPolicy,
    ) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        policy.validate().map_err(IsoboxError::ProxyPolicy)?;
        self.proxy_policy_store.put(id, policy)?;
        Ok(())
    }

    /// Live statistics for the active session's local SOCKS5 proxy, if any.
    pub fn proxy_status(&self, id: &BoxId) -> Result<Option<ProxyInfo>, IsoboxError> {
        self.store.get(id)?;
        Ok(self.sessions.proxy_info(id))
    }

    /// Verify a process executable's Authenticode signature, falling back to
    /// the elevated helper when the host user cannot open the process.
    pub fn verify_process_signature(&self, pid: u32) -> Result<ProcessSignature, IsoboxError> {
        match crate::signature::verify_process_signature(pid) {
            Ok(signature) => Ok(signature),
            Err(SignatureError::ProcessUnavailable(_)) => {
                Ok(self.helper.verify_process_signature(pid)?)
            }
            Err(e) => Err(IsoboxError::Signature(e)),
        }
    }

    pub fn box_cleanup_policy(&self, id: &BoxId) -> Result<CleanupPolicy, IsoboxError> {
        self.store.get(id)?;
        Ok(self.cleanup_policy_store.get(id)?.unwrap_or_default())
    }

    /// Persist the session-end cleanup policy; it is frozen at the next
    /// session start and runs after the process tree exits.
    pub fn set_box_cleanup_policy(
        &self,
        id: &BoxId,
        policy: &CleanupPolicy,
    ) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        self.cleanup_policy_store.put(id, policy)?;
        Ok(())
    }

    pub fn box_snapshot_policy(&self, id: &BoxId) -> Result<SnapshotPolicy, IsoboxError> {
        self.store.get(id)?;
        Ok(self.snapshot_policy_store.get(id)?.unwrap_or_default())
    }

    /// Persist the automatic snapshot and retention policy for a box.
    pub fn set_box_snapshot_policy(
        &self,
        id: &BoxId,
        policy: &SnapshotPolicy,
    ) -> Result<(), IsoboxError> {
        self.store.get(id)?;
        policy.validate()?;
        self.snapshot_policy_store.put(id, policy)?;
        Ok(())
    }

    /// Capture an automatic snapshot when the configured interval has elapsed
    /// since the newest auto snapshot, then apply retention. Requires no active
    /// session; returns `None` when no interval is configured or not yet due.
    pub fn run_snapshot_policy(
        &self,
        id: &BoxId,
    ) -> Result<Option<SnapshotInfo>, IsoboxError> {
        self.store.get(id)?;
        let policy = self.snapshot_policy_store.get(id)?.unwrap_or_default();
        policy.validate()?;
        let Some(interval_secs) = policy.auto_snapshot_interval_secs else {
            return Ok(None);
        };
        let layout = self.store.layout();
        let now = crate::runtime::now_ms();
        let due = {
            let newest_auto = self
                .snapshot_store
                .list(id)?
                .into_iter()
                .filter(|info| info.kind == SnapshotKind::Auto)
                .map(|info| info.created_at_ms)
                .max();
            match newest_auto {
                Some(last) => now.saturating_sub(last) >= interval_secs.saturating_mul(1000),
                None => true,
            }
        };
        if !due {
            return Ok(None);
        }
        if self.sessions.get(id).is_some() {
            let name = unique_snapshot_name(layout, id, &format!("auto-{now}"))?;
            let info = self.create_snapshot_online_with_kind(id, &name, SnapshotKind::Auto)?;
            apply_snapshot_retention_locked(
                &self.hub,
                layout,
                id,
                &self.snapshot_store,
                &policy,
            )?;
            return Ok(Some(info));
        }
        let _lock = acquire_exclusive(layout, id)?;
        let name = unique_snapshot_name(layout, id, &format!("auto-{now}"))?;
        let info = create_snapshot_recorded(
            &self.hub,
            &self.snapshot_store,
            layout,
            id,
            &name,
            SnapshotKind::Auto,
        )?;
        apply_snapshot_retention_locked(
            &self.hub,
            layout,
            id,
            &self.snapshot_store,
            &policy,
        )?;
        Ok(Some(info))
    }

    pub fn box_storage_report(&self, id: &BoxId) -> Result<BoxStorageInfo, IsoboxError> {
        self.store.get(id)?;
        Ok(crate::storage::box_storage_info(self.store.layout(), id)?)
    }

    /// Storage usage across every box, plus volume free space when available.
    pub fn storage_report(&self) -> Result<StorageReport, IsoboxError> {
        let layout = self.store.layout();
        let boxes = self.store.list()?;
        let mut infos = Vec::with_capacity(boxes.len());
        let mut total_bytes = 0u64;
        for rec in &boxes {
            let info = crate::storage::box_storage_info(layout, &rec.id)?;
            total_bytes = total_bytes.saturating_add(info.total_bytes);
            infos.push(info);
        }
        Ok(StorageReport {
            root: layout.root().to_path_buf(),
            boxes: infos,
            total_bytes,
            volume_free_bytes: crate::storage::volume_free_bytes(layout.root()),
        })
    }

    /// Clear temp/virtual layers and/or prune automatic snapshots while holding
    /// the exclusive box lock; returns the reclaimed byte count.
    pub fn reclaim_space(
        &self,
        id: &BoxId,
        options: &ReclaimOptions,
    ) -> Result<ReclaimOutcome, IsoboxError> {
        self.store.get(id)?;
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        let before = crate::storage::box_storage_info(layout, id)?.total_bytes;
        if options.clear_temp_files {
            snapshot::clear_profile_temp(layout, id)?;
        }
        if options.clear_virtual_layer {
            snapshot::clear_virtual_layer(layout, id)?;
        }
        let mut deleted_snapshots = Vec::new();
        if options.apply_snapshot_retention {
            let policy = self.snapshot_policy_store.get(id)?.unwrap_or_default();
            policy.validate()?;
            let outcome =
                apply_snapshot_retention_locked(&self.hub, layout, id, &self.snapshot_store, &policy)?;
            deleted_snapshots = outcome.deleted;
        }
        let after = crate::storage::box_storage_info(layout, id)?.total_bytes;
        Ok(ReclaimOutcome {
            freed_bytes: before.saturating_sub(after),
            cleared_temp_files: options.clear_temp_files,
            cleared_virtual_layer: options.clear_virtual_layer,
            deleted_snapshots,
        })
    }

    /// Enumerate files in the box's virtual difference layer (including
    /// tombstoned deletions), with optional filters and pagination.
    pub fn virtual_layer(
        &self,
        id: &BoxId,
        query: &VirtualLayerQuery,
    ) -> Result<VirtualLayerPage, IsoboxError> {
        self.store.get(id)?;
        Ok(crate::virtual_layer::list(self.store.layout(), id, query)?)
    }

    /// Delete oldest automatic snapshots until count/byte limits hold. Manual
    /// and pre-restore snapshots are never removed by retention.
    pub fn apply_snapshot_retention(
        &self,
        id: &BoxId,
    ) -> Result<RetentionOutcome, IsoboxError> {
        self.store.get(id)?;
        let policy = self.snapshot_policy_store.get(id)?.unwrap_or_default();
        policy.validate()?;
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        apply_snapshot_retention_locked(&self.hub, layout, id, &self.snapshot_store, &policy)
    }

    /// Export all rule categories for a box as a versioned JSON rule pack.
    pub fn export_rule_pack(&self, id: &BoxId, dest: &Path) -> Result<RulePackInfo, IsoboxError> {
        let rec = self.store.get(id)?;
        if dest.exists() {
            return Err(RulePackError::AlreadyExists(dest.to_path_buf()).into());
        }
        let pack = RulePack {
            version: RULE_PACK_VERSION,
            name: Some(rec.display_name),
            exported_at_ms: runtime::now_ms(),
            rules: self.rule_store.get(id)?.unwrap_or_default(),
            registry_rules: self.rule_store.get_registry(id)?.unwrap_or_default(),
            process_rules: self.rule_store.get_process(id)?.unwrap_or_default(),
            inbound_rules: self.rule_store.get_inbound(id)?.unwrap_or_default(),
            registry_value_rules: self.rule_store.get_registry_values(id)?.unwrap_or_default(),
            icmp_rules: self.rule_store.get_icmp_rules(id)?.unwrap_or_default(),
            network_rules: self.network_rule_store.get(id)?.unwrap_or_default(),
        }
        .validate_and_expand()?;
        let bytes = serde_json::to_vec_pretty(&pack).map_err(RulePackError::Json)?;
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(RulePackError::Io)?;
        }
        let tmp = dest.with_file_name(format!(".rule-pack.tmp-{}", BoxId::generate().as_str()));
        let result = (|| -> Result<(), IsoboxError> {
            std::fs::write(&tmp, &bytes).map_err(RulePackError::Io)?;
            if dest.exists() {
                return Err(RulePackError::AlreadyExists(dest.to_path_buf()).into());
            }
            std::fs::rename(&tmp, dest).map_err(RulePackError::Io)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result?;
        Ok(RulePackInfo {
            path: dest.to_path_buf(),
            version: pack.version,
            name: pack.name.clone(),
            total_rules: pack.total_rules(),
        })
    }

    /// Import a rule pack into a box, either replacing all rules or appending
    /// them after existing rules (existing rules take priority).
    pub fn import_rule_pack(
        &self,
        id: &BoxId,
        source: &Path,
        mode: RulePackImportMode,
    ) -> Result<RulePackImportOutcome, IsoboxError> {
        self.store.get(id)?;
        let meta = std::fs::metadata(source).map_err(RulePackError::Io)?;
        if meta.len() > 8 * 1024 * 1024 {
            return Err(RulePackError::InvalidPack("rule pack is too large".to_string()).into());
        }
        let text = std::fs::read_to_string(source).map_err(RulePackError::Io)?;
        let pack: RulePack =
            serde_json::from_str(&text).map_err(RulePackError::Json)?;
        let pack = pack.validate_and_expand()?;
        let imported_rules = pack.total_rules();
        let final_pack = match mode {
            RulePackImportMode::Replace => pack,
            RulePackImportMode::Merge => {
                let mut rules = self.rule_store.get(id)?.unwrap_or_default().rules;
                rules.extend(pack.rules.rules);
                let mut registry_rules = self
                    .rule_store
                    .get_registry(id)?
                    .unwrap_or_default()
                    .rules;
                registry_rules.extend(pack.registry_rules.rules);
                let mut process_rules = self
                    .rule_store
                    .get_process(id)?
                    .unwrap_or_default()
                    .rules;
                process_rules.extend(pack.process_rules.rules);
                let mut inbound_rules = self
                    .rule_store
                    .get_inbound(id)?
                    .unwrap_or_default()
                    .rules;
                inbound_rules.extend(pack.inbound_rules.rules);
                let mut registry_value_rules = self
                    .rule_store
                    .get_registry_values(id)?
                    .unwrap_or_default()
                    .rules;
                registry_value_rules.extend(pack.registry_value_rules.rules);
                let mut icmp_rules = self.rule_store.get_icmp_rules(id)?.unwrap_or_default().rules;
                icmp_rules.extend(pack.icmp_rules.rules);
                let network_rules = crate::rule_pack::merge_network_rules(
                    self.network_rule_store.get(id)?.unwrap_or_default(),
                    pack.network_rules,
                );
                RulePack {
                    version: pack.version,
                    name: pack.name.clone(),
                    exported_at_ms: pack.exported_at_ms,
                    rules: RuleSet { rules },
                    registry_rules: RegistryRuleSet {
                        rules: registry_rules,
                    },
                    process_rules: ProcessRuleSet {
                        rules: process_rules,
                    },
                    inbound_rules: InboundRuleSet {
                        rules: inbound_rules,
                    },
                    registry_value_rules: RegistryValueRuleSet {
                        rules: registry_value_rules,
                    },
                    icmp_rules: IcmpRuleSet { rules: icmp_rules },
                    network_rules,
                }
                .validate_and_expand()?
            }
        };
        self.rule_store.put(id, &final_pack.rules)?;
        self.rule_store
            .put_registry(id, &final_pack.registry_rules)?;
        self.rule_store.put_process(id, &final_pack.process_rules)?;
        self.rule_store.put_inbound(id, &final_pack.inbound_rules)?;
        self.rule_store
            .put_registry_values(id, &final_pack.registry_value_rules)?;
        self.rule_store
            .put_icmp_rules(id, &final_pack.icmp_rules)?;
        self.network_rule_store
            .put(id, &final_pack.network_rules)?;
        Ok(RulePackImportOutcome {
            version: final_pack.version,
            mode,
            imported_rules,
            total_rules: final_pack.total_rules(),
        })
    }

    /// Simulate a synthetic operation against the box's effective saved rules
    /// without modifying any state.
    pub fn simulate_rules(
        &self,
        id: &BoxId,
        request: &SimulationRequest,
    ) -> Result<SimulationDecision, IsoboxError> {
        let rec = self.store.get(id)?;
        let pack = RulePack {
            version: RULE_PACK_VERSION,
            name: Some(rec.display_name),
            exported_at_ms: 0,
            rules: self.rule_store.get(id)?.unwrap_or_default(),
            registry_rules: self.rule_store.get_registry(id)?.unwrap_or_default(),
            process_rules: self.rule_store.get_process(id)?.unwrap_or_default(),
            inbound_rules: self.rule_store.get_inbound(id)?.unwrap_or_default(),
            registry_value_rules: self.rule_store.get_registry_values(id)?.unwrap_or_default(),
            icmp_rules: self.rule_store.get_icmp_rules(id)?.unwrap_or_default(),
            network_rules: self.network_rule_store.get(id)?.unwrap_or_default(),
        };
        Ok(crate::rule_sim::simulate_rules(&pack, request)?)
    }

    fn apply_rule_pack_stores(
        &self,
        id: &BoxId,
        pack: &RulePack,
    ) -> Result<(), IsoboxError> {
        self.rule_store.put(id, &pack.rules)?;
        self.rule_store.put_registry(id, &pack.registry_rules)?;
        self.rule_store.put_process(id, &pack.process_rules)?;
        self.rule_store.put_inbound(id, &pack.inbound_rules)?;
        self.rule_store
            .put_registry_values(id, &pack.registry_value_rules)?;
        self.rule_store.put_icmp_rules(id, &pack.icmp_rules)?;
        self.network_rule_store.put(id, &pack.network_rules)?;
        Ok(())
    }

    pub fn list_templates(&self) -> Result<Vec<BoxTemplate>, IsoboxError> {
        Ok(self.template_store.list()?)
    }

    pub fn get_template(&self, template_id: &str) -> Result<BoxTemplate, IsoboxError> {
        self.template_store
            .get(template_id)?
            .ok_or_else(|| TemplateError::NotFound(template_id.to_string()).into())
    }

    pub fn save_template(&self, template: &BoxTemplate) -> Result<(), IsoboxError> {
        let canonical = template.clone().validate_and_expand()?;
        self.template_store.put(&canonical)?;
        Ok(())
    }

    pub fn delete_template(&self, template_id: &str) -> Result<(), IsoboxError> {
        if self.template_store.get(template_id)?.is_none() {
            return Err(TemplateError::NotFound(template_id.to_string()).into());
        }
        self.template_store.remove(template_id)?;
        Ok(())
    }

    fn apply_template_locked(
        &self,
        box_id: &BoxId,
        template: &BoxTemplate,
    ) -> Result<(), IsoboxError> {
        let template = template.clone().validate_and_expand()?;
        self.save_policy(box_id, &template.policy)?;
        self.apply_rule_pack_stores(box_id, &template.rules)?;
        let mut meta = self.box_meta_store.get(box_id)?.unwrap_or_default();
        meta.template_id = Some(template.id.clone());
        meta.template_version = Some(template.version.clone());
        self.box_meta_store.put(box_id, &meta)?;
        self.hub.publish(EventKind::BoxMetadataChanged {
            box_id: box_id.clone(),
        });
        Ok(())
    }

    /// Apply a template's policy and rule pack to an existing box and record
    /// the template id/version in box metadata.
    pub fn apply_template_to_box(
        &self,
        box_id: &BoxId,
        template_id: &str,
    ) -> Result<(), IsoboxError> {
        self.store.get(box_id)?;
        let template = self.get_template(template_id)?;
        self.apply_template_locked(box_id, &template)
    }

    /// Create a new provisioned box from a template.
    pub fn create_box_from_template(
        &self,
        display_name: &str,
        template_id: &str,
    ) -> Result<BoxRecord, IsoboxError> {
        let template = self.get_template(template_id)?.validate_and_expand()?;
        let rec = self.create_box(display_name, &template.policy)?;
        let result = (|| -> Result<(), IsoboxError> {
            self.apply_rule_pack_stores(&rec.id, &template.rules)?;
            let meta = BoxMetadata {
                archived: false,
                archived_at_ms: None,
                template_id: Some(template.id.clone()),
                template_version: Some(template.version.clone()),
            };
            self.box_meta_store.put(&rec.id, &meta)?;
            self.hub.publish(EventKind::BoxMetadataChanged {
                box_id: rec.id.clone(),
            });
            Ok(())
        })();
        if let Err(e) = result {
            let _ = self.delete_box(&rec.id);
            return Err(e);
        }
        Ok(rec)
    }

    /// Re-apply the template assigned in box metadata, updating template version.
    pub fn reset_box_to_template(&self, box_id: &BoxId) -> Result<(), IsoboxError> {
        self.store.get(box_id)?;
        let meta = self.box_meta_store.get(box_id)?.unwrap_or_default();
        let template_id = meta
            .template_id
            .ok_or_else(|| TemplateError::NotAssigned(box_id.clone()))?;
        let template = self.get_template(&template_id)?;
        self.apply_template_locked(box_id, &template)
    }

    pub fn subscribe(&self) -> Receiver<Event> {
        self.hub.subscribe()
    }

    /// Subscribe to events in selected [`crate::event::EventCategory`] groups.
    pub fn subscribe_categories(
        &self,
        categories: &[crate::event::EventCategory],
    ) -> Receiver<Event> {
        self.hub.subscribe_categories(categories)
    }

    /// Currently active sessions started by this library instance.
    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        self.sessions.list()
    }

    /// Runtime information for the active session of one box, if any.
    pub fn get_session(&self, id: &BoxId) -> Option<SessionInfo> {
        self.sessions.get(id)
    }

    /// Processes currently assigned to the active session's Job Object, with
    /// best-effort metrics. Returns `SessionNotActive` when no session runs.
    pub fn list_processes(&self, id: &BoxId) -> Result<Vec<ProcessInfo>, IsoboxError> {
        let job = self
            .sessions
            .job(id)
            .ok_or_else(|| IsoboxError::SessionNotActive(id.clone()))?;
        let pids = job.process_ids()?;
        Ok(crate::platform::process::query_processes(&pids)
            .into_iter()
            .map(process_info_from_details)
            .collect())
    }

    /// Terminate one process that belongs to the box's active session.
    pub fn terminate_process(&self, id: &BoxId, pid: u32) -> Result<(), IsoboxError> {
        self.control_process(id, pid, ProcessAction::Terminate)
    }

    /// Active TCP/UDP endpoints owned by processes in the box's session Job,
    /// sorted deterministically. Returns `SessionNotActive` when no session runs.
    pub fn list_connections(
        &self,
        id: &BoxId,
    ) -> Result<Vec<crate::connection::ConnectionInfo>, IsoboxError> {
        let job = self
            .sessions
            .job(id)
            .ok_or_else(|| IsoboxError::SessionNotActive(id.clone()))?;
        let pids = job.process_ids()?;
        Ok(crate::platform::net::list_connections_for_pids(&pids)?)
    }

    /// Suspend one process that belongs to the box's active session.
    pub fn suspend_process(&self, id: &BoxId, pid: u32) -> Result<(), IsoboxError> {
        self.control_process(id, pid, ProcessAction::Suspend)
    }

    /// Resume one process that belongs to the box's active session.
    pub fn resume_process(&self, id: &BoxId, pid: u32) -> Result<(), IsoboxError> {
        self.control_process(id, pid, ProcessAction::Resume)
    }

    fn control_process(
        &self,
        id: &BoxId,
        pid: u32,
        action: ProcessAction,
    ) -> Result<(), IsoboxError> {
        let session = self
            .sessions
            .get(id)
            .ok_or_else(|| IsoboxError::SessionNotActive(id.clone()))?;
        let job = self
            .sessions
            .job(id)
            .ok_or_else(|| IsoboxError::SessionNotActive(id.clone()))?;
        let pids = job.process_ids()?;
        if pid == 0 || !pids.contains(&pid) {
            return Err(IsoboxError::ProcessNotInSession(id.clone(), pid));
        }
        if matches!(action, ProcessAction::Suspend | ProcessAction::Resume)
            && session.state == SessionState::Frozen
        {
            return Err(IsoboxError::SessionFrozen(id.clone()));
        }
        self.helper.control_process(id, pid, action)?;
        Ok(())
    }

    /// Suspend every process in the active session, including children spawned
    /// while freezing, and mark the session/box as frozen. Idempotent.
    pub fn freeze_box(&self, id: &BoxId) -> Result<(), IsoboxError> {
        let _guard = self
            .session_control
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ = self.suspend_session_locked(id)?;
        Ok(())
    }

    fn suspend_session_locked(&self, id: &BoxId) -> Result<bool, IsoboxError> {
        let session = self
            .sessions
            .get(id)
            .ok_or_else(|| IsoboxError::SessionNotActive(id.clone()))?;
        if session.state == SessionState::Frozen {
            return Ok(false);
        }
        let job = self
            .sessions
            .job(id)
            .ok_or_else(|| IsoboxError::SessionNotActive(id.clone()))?;
        let mut suspended: Vec<u32> = Vec::new();
        for _ in 0..16 {
            let pids = job.process_ids()?;
            let pending: Vec<u32> = pids
                .into_iter()
                .filter(|pid| *pid != 0 && !suspended.contains(pid))
                .collect();
            if pending.is_empty() {
                if self.sessions.get(id).is_none() {
                    return Err(IsoboxError::SessionNotActive(id.clone()));
                }
                self.sessions.set_state(id, SessionState::Frozen);
                return Ok(true);
            }
            if let Err(e) = self
                .helper
                .control_processes(id, &pending, ProcessAction::Suspend)
            {
                if !suspended.is_empty() {
                    let _ = self
                        .helper
                        .control_processes(id, &suspended, ProcessAction::Resume);
                }
                return Err(e.into());
            }
            suspended.extend(pending);
        }
        if !suspended.is_empty() {
            let _ = self
                .helper
                .control_processes(id, &suspended, ProcessAction::Resume);
        }
        Err(IsoboxError::ProcessControl(
            id.clone(),
            "session processes did not quiesce".to_string(),
        ))
    }

    fn resume_session_for_online_snapshot(&self, id: &BoxId) -> Result<(), IsoboxError> {
        let job = self
            .sessions
            .job(id)
            .ok_or_else(|| IsoboxError::SessionNotActive(id.clone()))?;
        let pids: Vec<u32> = job
            .process_ids()?
            .into_iter()
            .filter(|pid| *pid != 0)
            .collect();
        let resume_error = if pids.is_empty() {
            None
        } else {
            self.helper
                .control_processes(id, &pids, ProcessAction::Resume)
                .err()
                .map(IsoboxError::from)
        };
        if self.sessions.get(id).is_some() {
            self.sessions.set_state(id, SessionState::Running);
        }
        match resume_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Resume all processes of a frozen session and mark it running. Idempotent.
    pub fn unfreeze_box(&self, id: &BoxId) -> Result<(), IsoboxError> {
        let _guard = self
            .session_control
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let session = self
            .sessions
            .get(id)
            .ok_or_else(|| IsoboxError::SessionNotActive(id.clone()))?;
        if session.state != SessionState::Frozen {
            return Ok(());
        }
        let job = self
            .sessions
            .job(id)
            .ok_or_else(|| IsoboxError::SessionNotActive(id.clone()))?;
        let pids: Vec<u32> = job
            .process_ids()?
            .into_iter()
            .filter(|pid| *pid != 0)
            .collect();
        if !pids.is_empty() {
            self.helper
                .control_processes(id, &pids, ProcessAction::Resume)?;
        }
        if self.sessions.get(id).is_some() {
            self.sessions.set_state(id, SessionState::Running);
        }
        Ok(())
    }

    /// Install, start, and version-check the mandatory kernel driver through
    /// the elevated helper. Safe to call repeatedly.
    pub fn ensure_driver(&self) -> Result<(), IsoboxError> {
        self.helper.install_driver()?;
        Ok(())
    }

    /// Stop and remove the kernel driver service and image through the
    /// elevated helper (uninstall path).
    pub fn uninstall_driver(&self) -> Result<(), IsoboxError> {
        self.helper.uninstall_driver()?;
        Ok(())
    }

    /// Query the driver's read-only status device without triggering UAC.
    /// Returns `DriverError::Unavailable` when the driver is not loaded.
    pub fn driver_status(&self) -> Result<crate::driver::DriverStatus, crate::driver::DriverError> {
        crate::driver::query_driver_status(self.driver.as_ref())
    }

    /// Query file-rule audit records collected by the kernel driver after
    /// `after_seq` (exclusive). The authenticated token is read from the box
    /// directory; the driver returns at most `AUDIT_QUERY_LIMIT` records per
    /// call and sets `has_more` when more remain.
    pub fn query_audit(
        &self,
        id: &BoxId,
        after_seq: u64,
    ) -> Result<crate::audit::AuditBatch, IsoboxError> {
        self.store.get(id)?;
        let box_dir = self.store.layout().box_dir(id);
        let token = crate::audit::read_token(&box_dir)?
            .ok_or_else(|| AuditError::NotConfigured(id.clone()))?;
        Ok(crate::driver::query_box_audit(
            self.driver.as_ref(),
            id,
            &token,
            after_seq,
        )?)
    }

    /// Query extended kernel audit records including isolated redirect targets
    /// and stable rule IDs.
    pub fn query_audit_details(
        &self,
        id: &BoxId,
        after_seq: u64,
    ) -> Result<crate::audit::AuditDetailBatch, IsoboxError> {
        self.store.get(id)?;
        let box_dir = self.store.layout().box_dir(id);
        let token = crate::audit::read_token(&box_dir)?
            .ok_or_else(|| AuditError::NotConfigured(id.clone()))?;
        Ok(crate::driver::query_box_audit_details(
            self.driver.as_ref(),
            id,
            &token,
            after_seq,
        )?)
    }

    /// Pull new kernel audit detail records into the durable audit log store
    /// and advance its cursor. Covers at most `AUDIT_SYNC_MAX_BATCHES` batches
    /// per call; check `has_more` to continue.
    pub fn sync_audit(&self, id: &BoxId) -> Result<AuditSyncOutcome, IsoboxError> {
        self.store.get(id)?;
        let box_dir = self.store.layout().box_dir(id);
        let token = crate::audit::read_token(&box_dir)?
            .ok_or_else(|| AuditError::NotConfigured(id.clone()))?;
        let mut cursor = self.audit_log_store.last_seq(id)?;
        let mut outcome = AuditSyncOutcome {
            fetched: 0,
            stored: 0,
            last_seq: cursor,
            batches: 0,
            has_more: false,
        };
        for _ in 0..AUDIT_SYNC_MAX_BATCHES {
            let batch = self.driver.query_audit_details(
                id,
                &token,
                cursor,
                crate::audit::AUDIT_QUERY_LIMIT,
            )?;
            outcome.batches = outcome.batches.saturating_add(1);
            let crate::audit::AuditDetailBatch {
                records: raw_records,
                next_seq,
                has_more,
                ..
            } = batch;
            let records: Vec<AuditLogRecord> = raw_records
                .into_iter()
                .map(|record| AuditLogRecord {
                    box_id: id.clone(),
                    seq: record.seq,
                    timestamp_ms: record.timestamp_ms,
                    pid: record.pid,
                    process: record.process,
                    path: record.path,
                    access: record.access,
                    result: record.result,
                    rule_index: record.rule_index,
                    rule_id: record.rule_id,
                    redirect: record.redirect,
                })
                .collect();
            if !records.is_empty() {
                self.audit_log_store.append(id, &records)?;
                outcome.fetched = outcome.fetched.saturating_add(records.len() as u32);
                outcome.stored = outcome.stored.saturating_add(records.len() as u32);
            }
            let max_record_seq = records.iter().map(|record| record.seq).max().unwrap_or(0);
            let new_cursor = next_seq.max(max_record_seq).max(cursor);
            if new_cursor > cursor {
                cursor = new_cursor;
                self.audit_log_store.set_last_seq(id, cursor)?;
            }
            outcome.last_seq = cursor;
            if !has_more {
                outcome.has_more = false;
                return Ok(outcome);
            }
            outcome.has_more = true;
        }
        Ok(outcome)
    }

    pub fn query_audit_log(
        &self,
        id: &BoxId,
        query: &AuditLogQuery,
    ) -> Result<AuditLogPage, IsoboxError> {
        self.store.get(id)?;
        query.validate()?;
        Ok(self.audit_log_store.query(id, query)?)
    }

    /// Export all persisted audit log records matching `query` as JSON Lines.
    pub fn export_audit_log(
        &self,
        id: &BoxId,
        query: &AuditLogQuery,
        dest: &Path,
    ) -> Result<AuditLogExportInfo, IsoboxError> {
        self.export_audit_log_with_format(id, query, dest, AuditLogExportFormat::Jsonl)
    }

    /// Export filtered audit log records as JSON Lines or CSV (UTF-8 header).
    pub fn export_audit_log_with_format(
        &self,
        id: &BoxId,
        query: &AuditLogQuery,
        dest: &Path,
        format: AuditLogExportFormat,
    ) -> Result<AuditLogExportInfo, IsoboxError> {
        self.store.get(id)?;
        query.validate()?;
        if dest.exists() {
            return Err(AuditLogError::AlreadyExists(dest.to_path_buf()).into());
        }
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(AuditLogError::Io)?;
        }
        let tmp = dest.with_file_name(format!(
            ".audit-export.tmp-{}",
            BoxId::generate().as_str()
        ));
        let result = (|| -> Result<AuditLogExportInfo, IsoboxError> {
            let mut out = std::fs::File::create(&tmp).map_err(AuditLogError::Io)?;
            let mut records = 0u64;
            let mut bytes = 0u64;
            if format == AuditLogExportFormat::Csv {
                const HEADER: &str =
                    "seq,timestamp_ms,pid,process,path,access,result,rule_index,rule_id,redirect\n";
                std::io::Write::write_all(&mut out, HEADER.as_bytes())
                    .map_err(AuditLogError::Io)?;
                bytes = bytes.saturating_add(HEADER.len() as u64);
            }
            let mut after_seq = query.after_seq;
            loop {
                let page_query = AuditLogQuery {
                    after_seq,
                    from_ms: query.from_ms,
                    to_ms: query.to_ms,
                    result: query.result,
                    access: query.access,
                    process: query.process.clone(),
                    path_contains: query.path_contains.clone(),
                    rule_id: query.rule_id,
                    limit: AUDIT_LOG_MAX_LIMIT,
                };
                let page = self.audit_log_store.query(id, &page_query)?;
                let last_seq = page.records.last().map(|record| record.seq);
                for record in &page.records {
                    let mut line = match format {
                        AuditLogExportFormat::Jsonl => {
                            let mut line = serde_json::to_vec(record)
                                .map_err(AuditLogError::Json)?;
                            line.push(b'\n');
                            line
                        }
                        AuditLogExportFormat::Csv => csv_line(record).into_bytes(),
                    };
                    std::io::Write::write_all(&mut out, &line).map_err(AuditLogError::Io)?;
                    records = records.saturating_add(1);
                    bytes = bytes.saturating_add(line.len() as u64);
                    line.clear();
                }
                if !page.has_more {
                    break;
                }
                let Some(last_seq) = last_seq else {
                    break;
                };
                if Some(last_seq) == after_seq {
                    break;
                }
                after_seq = Some(last_seq);
            }
            std::io::Write::flush(&mut out).map_err(AuditLogError::Io)?;
            drop(out);
            if dest.exists() {
                return Err(AuditLogError::AlreadyExists(dest.to_path_buf()).into());
            }
            std::fs::rename(&tmp, dest).map_err(AuditLogError::Io)?;
            Ok(AuditLogExportInfo {
                path: dest.to_path_buf(),
                records,
                bytes,
            })
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    /// Delete persisted audit log records older than `before_ms`.
    pub fn prune_audit_log(&self, id: &BoxId, before_ms: u64) -> Result<u64, IsoboxError> {
        self.store.get(id)?;
        Ok(self.audit_log_store.remove_before(id, before_ms)?)
    }

    pub fn audit_summary(
        &self,
        id: &BoxId,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
    ) -> Result<AuditSummary, IsoboxError> {
        self.store.get(id)?;
        crate::audit_log::validate_range(from_ms, to_ms)?;
        let records = self.collect_audit_records(id, from_ms, to_ms)?;
        let mut summary = AuditSummary {
            total: 0,
            allowed: 0,
            blocked: 0,
            isolated: 0,
            rule_hits: 0,
        };
        for record in &records {
            summary.total = summary.total.saturating_add(1);
            match record.result {
                crate::audit::AuditResult::Allowed => {
                    summary.allowed = summary.allowed.saturating_add(1)
                }
                crate::audit::AuditResult::Blocked => {
                    summary.blocked = summary.blocked.saturating_add(1)
                }
                crate::audit::AuditResult::Isolated => {
                    summary.isolated = summary.isolated.saturating_add(1)
                }
            }
            if record.rule_index.is_some() {
                summary.rule_hits = summary.rule_hits.saturating_add(1);
            }
        }
        Ok(summary)
    }

    pub fn audit_timeline(
        &self,
        id: &BoxId,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
        bucket_ms: u64,
    ) -> Result<Vec<AuditTimelineBucket>, IsoboxError> {
        self.store.get(id)?;
        crate::audit_log::validate_range(from_ms, to_ms)?;
        if bucket_ms == 0 {
            return Err(AuditLogError::InvalidQuery(
                "bucket_ms must be >= 1".to_string(),
            )
            .into());
        }
        let records = self.collect_audit_records(id, from_ms, to_ms)?;
        let mut buckets: std::collections::BTreeMap<u64, AuditTimelineBucket> =
            std::collections::BTreeMap::new();
        for record in &records {
            let start_ms = (record.timestamp_ms / bucket_ms) * bucket_ms;
            let bucket = buckets.entry(start_ms).or_insert(AuditTimelineBucket {
                start_ms,
                allowed: 0,
                blocked: 0,
                isolated: 0,
            });
            match record.result {
                crate::audit::AuditResult::Allowed => {
                    bucket.allowed = bucket.allowed.saturating_add(1)
                }
                crate::audit::AuditResult::Blocked => {
                    bucket.blocked = bucket.blocked.saturating_add(1)
                }
                crate::audit::AuditResult::Isolated => {
                    bucket.isolated = bucket.isolated.saturating_add(1)
                }
            }
        }
        Ok(buckets.into_values().collect())
    }

    fn collect_audit_records(
        &self,
        id: &BoxId,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
    ) -> Result<Vec<AuditLogRecord>, IsoboxError> {
        let mut records = Vec::new();
        let mut after_seq = None;
        loop {
            let query = AuditLogQuery {
                after_seq,
                from_ms,
                to_ms,
                limit: AUDIT_LOG_MAX_LIMIT,
                ..Default::default()
            };
            let page = self.audit_log_store.query(id, &query)?;
            let last_seq = page.records.last().map(|record| record.seq);
            records.extend(page.records);
            if !page.has_more {
                break;
            }
            let Some(last_seq) = last_seq else {
                break;
            };
            if Some(last_seq) == after_seq {
                break;
            }
            after_seq = Some(last_seq);
        }
        Ok(records)
    }

    pub fn create_box(
        &self,
        display_name: &str,
        policy: &Policy,
    ) -> Result<BoxRecord, IsoboxError> {
        let rec = self.store.create(display_name, policy)?;
        let layout = self.store.layout();
        let provision = (|| -> Result<Option<String>, IsoboxError> {
            let password = crypto::generate_password()?;
            let blob = crypto::protect_secret(password.as_bytes())?;
            let warning = self.execute_batch(vec![
                HelperCommand::ProvisionBox {
                    box_id: rec.id.clone(),
                    password,
                    profile_dir: layout.profile_dir(&rec.id),
                },
                HelperCommand::ApplyNetworkPolicy {
                    box_id: rec.id.clone(),
                    policy: rec.policy.network.clone(),
                },
            ])?;
            self.store.set_credential(&rec.id, &blob)?;
            Ok(warning)
        })();
        let warning = match provision {
            Ok(warning) => warning,
            Err(e) => {
                // The helper rolls back partial provisioning inside the same
                // elevated invocation, so no second helper call/UAC is needed.
                let _ = self.store.remove(&rec.id);
                return Err(e);
            }
        };
        self.hub.publish(EventKind::BoxCreated {
            box_id: rec.id.clone(),
            display_name: rec.display_name.clone(),
        });
        if let Some(message) = warning {
            self.hub.publish(EventKind::PolicyWarning {
                box_id: rec.id.clone(),
                message,
            });
        }
        Ok(rec)
    }

    /// Export a box's policy, rules, metadata, profile and virtual layer to a
    /// single portable archive (never credentials or host ACL grants).
    pub fn export_box_archive(
        &self,
        id: &BoxId,
        dest: &Path,
    ) -> Result<BoxArchiveInfo, IsoboxError> {
        let rec = self.store.get(id)?;
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        let manifest = BoxArchiveManifest::new(
            rec.display_name.clone(),
            rec.created_at_ms,
            rec.policy.clone(),
            self.box_meta_store.get(id)?.unwrap_or_default(),
            self.rule_store.get(id)?.unwrap_or_default(),
            self.rule_store.get_registry(id)?.unwrap_or_default(),
            self.rule_store.get_process(id)?.unwrap_or_default(),
            self.rule_store.get_inbound(id)?.unwrap_or_default(),
            self.rule_store.get_registry_values(id)?.unwrap_or_default(),
            self.rule_store.get_icmp_rules(id)?.unwrap_or_default(),
            self.network_rule_store.get(id)?.unwrap_or_default(),
            self.dns_policy_store.get(id)?.unwrap_or_default(),
            self.proxy_policy_store.get(id)?.unwrap_or_default(),
            self.cleanup_policy_store.get(id)?.unwrap_or_default(),
            self.snapshot_policy_store.get(id)?.unwrap_or_default(),
        );
        Ok(crate::box_archive::export(layout, id, dest, manifest)?)
    }

    /// Import a box archive as a new box with a newly provisioned account and
    /// fresh credential; profile/virtual files and configuration are restored.
    pub fn import_box_archive(
        &self,
        archive: &Path,
        display_name: Option<&str>,
    ) -> Result<BoxRecord, IsoboxError> {
        let mut opened = crate::box_archive::open(archive)?;
        let manifest = opened.manifest.clone();
        let rules = manifest.rules.expanded().map_err(IsoboxError::Rules)?;
        let registry_rules = manifest
            .registry_rules
            .expanded()
            .map_err(IsoboxError::RegistryRules)?;
        let process_rules = manifest
            .process_rules
            .expanded()
            .map_err(IsoboxError::ProcessRules)?;
        manifest
            .inbound_rules
            .validate()
            .map_err(IsoboxError::InboundRules)?;
        let registry_value_rules = manifest
            .registry_value_rules
            .expanded()
            .map_err(IsoboxError::RegistryValueRules)?;
        manifest.icmp_rules.validate().map_err(IsoboxError::IcmpRules)?;
        manifest
            .network_rules
            .validate()
            .map_err(IsoboxError::NetworkRules)?;
        manifest.dns_policy.validate().map_err(IsoboxError::DnsPolicy)?;
        manifest
            .proxy_policy
            .validate()
            .map_err(IsoboxError::ProxyPolicy)?;
        manifest.snapshot_policy.validate()?;
        manifest
            .policy
            .validate()
            .map_err(|e| IsoboxError::Store(StoreError::InvalidPolicy(e)))?;
        let name = display_name.unwrap_or(&manifest.display_name).to_string();
        let rec = self.create_box(&name, &manifest.policy)?;
        let result = (|| -> Result<(), IsoboxError> {
            crate::box_archive::extract(&mut opened, self.store.layout(), &rec.id)?;
            if manifest.box_metadata != BoxMetadata::default() {
                self.box_meta_store.put(&rec.id, &manifest.box_metadata)?;
            }
            if !rules.is_empty() {
                self.rule_store.put(&rec.id, &rules)?;
            }
            if !registry_rules.is_empty() {
                self.rule_store.put_registry(&rec.id, &registry_rules)?;
            }
            if !process_rules.is_empty() {
                self.rule_store.put_process(&rec.id, &process_rules)?;
            }
            if !manifest.inbound_rules.is_empty() {
                self.rule_store.put_inbound(&rec.id, &manifest.inbound_rules)?;
            }
            if !registry_value_rules.is_empty() {
                self.rule_store
                    .put_registry_values(&rec.id, &registry_value_rules)?;
            }
            if !manifest.icmp_rules.is_empty() {
                self.rule_store.put_icmp_rules(&rec.id, &manifest.icmp_rules)?;
            }
            if !manifest.network_rules.is_empty() {
                self.network_rule_store
                    .put(&rec.id, &manifest.network_rules)?;
            }
            if !manifest.dns_policy.is_empty() {
                self.dns_policy_store.put(&rec.id, &manifest.dns_policy)?;
            }
            if !manifest.proxy_policy.is_empty() {
                self.proxy_policy_store.put(&rec.id, &manifest.proxy_policy)?;
            }
            if !manifest.cleanup_policy.is_empty() {
                self.cleanup_policy_store
                    .put(&rec.id, &manifest.cleanup_policy)?;
            }
            if !manifest.snapshot_policy.is_empty() {
                self.snapshot_policy_store
                    .put(&rec.id, &manifest.snapshot_policy)?;
            }
            Ok(())
        })();
        if let Err(e) = result {
            let _ = self.delete_box(&rec.id);
            return Err(e);
        }
        Ok(rec)
    }

    pub fn delete_box(&self, id: &BoxId) -> Result<(), IsoboxError> {
        let rec = self.store.get(id)?;
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        // Revoke every mapping ACL we know about: recorded grants (includes
        // auto exe-directory mappings) plus explicit policy mappings.
        let mut revoke_paths: Vec<PathBuf> = rec
            .policy
            .mappings
            .iter()
            .map(|m| m.host_path.clone())
            .collect();
        if let Ok(grants) = self.store.mapping_grants(id) {
            for grant in grants {
                if !revoke_paths
                    .iter()
                    .any(|p| same_host_path(p, &grant.host_path))
                {
                    revoke_paths.push(grant.host_path);
                }
            }
        }
        let mut revoke_registry_keys: Vec<String> = rec
            .policy
            .registry_mappings
            .iter()
            .map(|m| m.key.clone())
            .collect();
        if let Ok(grants) = self.store.registry_grants(id) {
            for grant in grants {
                if !revoke_registry_keys
                    .iter()
                    .any(|k| same_registry_key(k, &grant.key))
                {
                    revoke_registry_keys.push(grant.key);
                }
            }
        }
        self.helper.execute(HelperCommand::DeleteBox {
            box_id: id.clone(),
            box_dir: layout.box_dir(id),
            revoke_paths,
            revoke_registry_keys,
        })?;
        if layout.meta_path(id).is_file() {
            self.store.remove(id)?;
        }
        self.snapshot_store.remove_box(id)?;
        self.box_meta_store.remove_box(id)?;
        self.rule_store.remove_box(id)?;
        self.network_rule_store.remove_box(id)?;
        self.dns_policy_store.remove_box(id)?;
        self.proxy_policy_store.remove_box(id)?;
        self.cleanup_policy_store.remove_box(id)?;
        self.snapshot_policy_store.remove_box(id)?;
        self.audit_log_store.remove_box(id)?;
        self.hub
            .publish(EventKind::BoxDeleted { box_id: id.clone() });
        Ok(())
    }

    pub fn save_policy(&self, id: &BoxId, policy: &Policy) -> Result<(), IsoboxError> {
        let old = self.store.get(id)?.policy;
        self.store.save_policy(id, policy)?;
        let mut warning = None;
        match BoxLock::acquire(self.store.layout(), id) {
            Ok(_lock) => {
                // No active session: apply network rules now. During a session
                // the policy is frozen and applied when the next session starts.
                match self.helper.execute_with_warning(HelperCommand::ApplyNetworkPolicy {
                    box_id: id.clone(),
                    policy: policy.network.clone(),
                }) {
                    Ok(w) => warning = w,
                    Err(e) => {
                        let _ = self.store.save_policy(id, &old);
                        return Err(e.into());
                    }
                }
            }
            Err(BoxLockError::AlreadyLocked(_)) => {}
            Err(e) => return Err(e.into()),
        }
        self.hub
            .publish(EventKind::PolicyChanged { box_id: id.clone() });
        if let Some(message) = warning {
            self.hub.publish(EventKind::PolicyWarning {
                box_id: id.clone(),
                message,
            });
        }
        Ok(())
    }

    pub fn create_snapshot(&self, id: &BoxId, name: &str) -> Result<(), IsoboxError> {
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        self.create_snapshot_locked(layout, id, name, SnapshotKind::Manual)?;
        Ok(())
    }

    /// Create a snapshot of a running box by briefly suspending every process
    /// in the active session, copying profile + virtual layers, then resuming.
    /// If the session was already frozen it stays frozen.
    pub fn create_snapshot_online(
        &self,
        id: &BoxId,
        name: &str,
    ) -> Result<SnapshotInfo, IsoboxError> {
        self.create_snapshot_online_with_kind(id, name, SnapshotKind::Manual)
    }

    fn create_snapshot_online_with_kind(
        &self,
        id: &BoxId,
        name: &str,
        kind: SnapshotKind,
    ) -> Result<SnapshotInfo, IsoboxError> {
        self.store.get(id)?;
        let layout = self.store.layout();
        let dest = layout.snapshot_dir(id, name)?;
        if dest.exists() || layout.snapshot_virtual_dir(id, name)?.exists() {
            return Err(SnapshotError::AlreadyExists(dest).into());
        }
        let _session_guard = self
            .session_control
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _online_guard = self
            .online_guard
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let session = self
            .sessions
            .get(id)
            .ok_or_else(|| IsoboxError::SessionNotActive(id.clone()))?;
        let changed = if session.state != SessionState::Frozen {
            self.suspend_session_locked(id)?
        } else {
            false
        };
        let create_result = self.create_snapshot_locked(layout, id, name, kind);
        let resume_result = if changed {
            self.resume_session_for_online_snapshot(id)
        } else {
            Ok(())
        };
        match (create_result, resume_result) {
            (Ok(info), Ok(())) => Ok(info),
            (Err(e), Ok(())) => Err(e),
            (Err(e), Err(resume_err)) => {
                self.hub.publish(EventKind::PolicyWarning {
                    box_id: id.clone(),
                    message: format!("resume after online snapshot failed: {resume_err}"),
                });
                Err(e)
            }
            (Ok(_), Err(resume_err)) => {
                self.hub.publish(EventKind::PolicyWarning {
                    box_id: id.clone(),
                    message: format!("resume after online snapshot failed: {resume_err}"),
                });
                Err(resume_err)
            }
        }
    }

    fn create_snapshot_locked(
        &self,
        layout: &Layout,
        id: &BoxId,
        name: &str,
        kind: SnapshotKind,
    ) -> Result<SnapshotInfo, IsoboxError> {
        create_snapshot_recorded(&self.hub, &self.snapshot_store, layout, id, name, kind)
    }

    fn unique_pre_restore_name(&self, layout: &Layout, id: &BoxId) -> Result<String, IsoboxError> {
        let base = format!("pre-restore-{}", runtime::now_ms());
        for suffix in 0..1000u32 {
            let name = if suffix == 0 {
                base.clone()
            } else {
                format!("{base}-{suffix}")
            };
            let dir = layout.snapshot_dir(id, &name)?;
            let virtual_dir = layout.snapshot_virtual_dir(id, &name)?;
            if !dir.exists() && !virtual_dir.exists() {
                return Ok(name);
            }
        }
        Err(IsoboxError::InvalidStart(
            "unable to allocate a unique pre-restore snapshot name".to_string(),
        ))
    }

    pub fn list_snapshots(&self, id: &BoxId) -> Result<Vec<String>, IsoboxError> {
        Ok(snapshot::list(self.store.layout(), id)?)
    }

    /// Compare a stored snapshot against the current profile and virtual layers.
    pub fn diff_snapshot_to_current(
        &self,
        id: &BoxId,
        snapshot: &str,
    ) -> Result<SnapshotDiff, IsoboxError> {
        Ok(snapshot::diff_snapshot_to_current(
            self.store.layout(),
            id,
            snapshot,
        )?)
    }

    pub fn diff_snapshots(
        &self,
        id: &BoxId,
        from: &str,
        to: &str,
    ) -> Result<SnapshotDiff, IsoboxError> {
        Ok(snapshot::diff_snapshots(self.store.layout(), id, from, to)?)
    }

    /// Preview file changes that restoring `snapshot` would apply.
    pub fn preview_restore(&self, id: &BoxId, snapshot: &str) -> Result<RestorePlan, IsoboxError> {
        Ok(snapshot::plan_restore(self.store.layout(), id, snapshot)?)
    }

    /// Durable snapshot metadata (timestamps, kind and size) from the injected
    /// snapshot metadata store.
    pub fn list_snapshot_info(&self, id: &BoxId) -> Result<Vec<SnapshotInfo>, IsoboxError> {
        self.store.get(id)?;
        let mut items = self.snapshot_store.list(id)?;
        items.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(items)
    }

    pub fn delete_snapshot(&self, id: &BoxId, name: &str) -> Result<(), IsoboxError> {
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        snapshot::delete(layout, id, name)?;
        self.snapshot_store.remove(id, name)?;
        self.hub.publish(EventKind::SnapshotDeleted {
            box_id: id.clone(),
            name: name.to_owned(),
        });
        Ok(())
    }

    /// Export one snapshot (profile + virtual layer) to a versioned archive.
    pub fn export_snapshot_archive(
        &self,
        id: &BoxId,
        name: &str,
        dest: &Path,
    ) -> Result<crate::snapshot_archive::SnapshotArchiveInfo, IsoboxError> {
        self.store.get(id)?;
        let layout = self.store.layout();
        let snap = layout.snapshot_dir(id, name)?;
        if !snap.is_dir() {
            return Err(SnapshotError::NotFound(snap).into());
        }
        let info = match self.snapshot_store.get(id, name)? {
            Some(info) => info,
            None => {
                let mut info = snapshot::inspect(layout, id, name)?;
                info.kind = SnapshotKind::Manual;
                info
            }
        };
        Ok(crate::snapshot_archive::export(
            layout,
            id,
            name,
            dest,
            info.kind,
            info.created_at_ms,
        )?)
    }

    /// Import a snapshot archive as a new snapshot of an existing box.
    pub fn import_snapshot_archive(
        &self,
        id: &BoxId,
        archive: &Path,
        name: &str,
    ) -> Result<SnapshotInfo, IsoboxError> {
        self.store.get(id)?;
        let layout = self.store.layout();
        let _lock = acquire_exclusive(layout, id)?;
        let info = crate::snapshot_archive::import(layout, id, archive, name)?;
        if let Err(e) = self.snapshot_store.put(id, &info) {
            let _ = snapshot::delete(layout, id, name);
            return Err(IsoboxError::Persistence(e));
        }
        self.hub.publish(EventKind::SnapshotCreated {
            box_id: id.clone(),
            name: name.to_owned(),
        });
        Ok(info)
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

    /// Execute a restore with explicit active-session handling and optional
    /// automatic pre-restore snapshot capture.
    pub fn restore_snapshot_with_plan(
        &self,
        id: &BoxId,
        name: &str,
        options: &RestoreOptions,
    ) -> Result<RestoreOutcome, IsoboxError> {
        self.store.get(id)?;
        let layout = self.store.layout();
        let _control = self
            .session_control
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let active = self.sessions.get(id);
        let mut terminated_session_id = None;
        let lock = if let Some(session) = active {
            if !options.terminate_active_session {
                return Err(IsoboxError::SessionActive(id.clone()));
            }
            let job = self
                .sessions
                .job(id)
                .ok_or_else(|| IsoboxError::SessionActive(id.clone()))?;
            job.terminate()?;
            let deadline = Instant::now() + Duration::from_secs(10);
            while job.active_processes().unwrap_or(0) > 0 {
                if Instant::now() >= deadline {
                    return Err(IsoboxError::ProcessControl(
                        id.clone(),
                        "session process tree did not stop".to_string(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            loop {
                match acquire_exclusive(layout, id) {
                    Ok(lock) => {
                        terminated_session_id = Some(session.session_id);
                        break lock;
                    }
                    Err(IsoboxError::SessionActive(_)) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => return Err(e),
                }
            }
        } else {
            acquire_exclusive(layout, id)?
        };
        let target = layout.snapshot_dir(id, name)?;
        if !target.is_dir() {
            return Err(SnapshotError::NotFound(target).into());
        }
        let pre_restore_snapshot = if options.preserve_current_snapshot {
            let pre_name = self.unique_pre_restore_name(layout, id)?;
            self.create_snapshot_locked(layout, id, &pre_name, SnapshotKind::PreRestore)?;
            Some(pre_name)
        } else {
            None
        };
        snapshot::restore(layout, id, name)?;
        self.hub.publish(EventKind::BoxRestored {
            box_id: id.clone(),
            snapshot: Some(name.to_owned()),
        });
        drop(lock);
        Ok(RestoreOutcome {
            restored_snapshot: name.to_owned(),
            pre_restore_snapshot,
            terminated_session_id,
        })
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
        self.export_area(id, ExportArea::Profile, rel_path, host_dest)
    }

    /// Export a path from either the profile layer or the file-virtualization
    /// layer.
    pub fn export_area(
        &self,
        id: &BoxId,
        area: ExportArea,
        rel_path: &Path,
        host_dest: &Path,
    ) -> Result<(), IsoboxError> {
        let layout = self.store.layout();
        Ok(snapshot::export_area(
            layout, id, area, rel_path, host_dest,
        )?)
    }

    /// Start a session: freeze the box policy, grant its mappings, apply its
    /// network policy, then launch `spec` as the sandbox account inside a Job.
    pub fn start_session(
        &self,
        id: &BoxId,
        spec: &StartSpec,
    ) -> Result<SessionHandle, IsoboxError> {
        if !spec.exe_path.is_absolute() {
            return Err(IsoboxError::InvalidStart(
                "executable path must be absolute".to_string(),
            ));
        }
        let rec = self.store.get(id)?;
        if self
            .box_meta_store
            .get(id)?
            .is_some_and(|metadata| metadata.archived)
        {
            return Err(IsoboxError::BoxArchived(id.clone()));
        }
        // Policy and rules are frozen for the lifetime of this session.
        let policy = rec.policy.clone();
        let rules = self
            .rule_store
            .get(id)?
            .unwrap_or_default()
            .expanded()
            .map_err(IsoboxError::Rules)?;
        if !rules.is_empty()
            && (!policy.virtualization.files
                || policy.virtualization.strategy != WriteStrategy::Virtualize)
        {
            return Err(IsoboxError::Rules(RuleError::UnsupportedPolicy));
        }
        let registry_rules = self
            .rule_store
            .get_registry(id)?
            .unwrap_or_default()
            .expanded()
            .map_err(IsoboxError::RegistryRules)?;
        if !registry_rules.is_empty()
            && (!policy.virtualization.files
                || policy.virtualization.strategy != WriteStrategy::Virtualize)
        {
            return Err(IsoboxError::RegistryRules(
                RegistryRuleError::UnsupportedPolicy,
            ));
        }
        let process_rules = self
            .rule_store
            .get_process(id)?
            .unwrap_or_default()
            .expanded()
            .map_err(IsoboxError::ProcessRules)?;
        let registry_value_rules = self
            .rule_store
            .get_registry_values(id)?
            .unwrap_or_default()
            .expanded()
            .map_err(IsoboxError::RegistryValueRules)?;
        if !registry_value_rules.is_empty()
            && (!policy.virtualization.files
                || policy.virtualization.strategy != WriteStrategy::Virtualize)
        {
            return Err(IsoboxError::RegistryValueRules(
                RegistryValueRuleError::UnsupportedPolicy,
            ));
        }
        let icmp_rules = self
            .rule_store
            .get_icmp_rules(id)?
            .unwrap_or_default();
        icmp_rules.validate().map_err(IsoboxError::IcmpRules)?;
        if !icmp_rules.is_empty()
            && (!policy.virtualization.files
                || policy.virtualization.strategy != WriteStrategy::Virtualize)
        {
            return Err(IsoboxError::IcmpRules(IcmpRuleError::UnsupportedPolicy));
        }
        if !process_rules.is_empty()
            && (!policy.virtualization.files
                || policy.virtualization.strategy != WriteStrategy::Virtualize)
        {
            return Err(IsoboxError::ProcessRules(
                ProcessRuleError::UnsupportedPolicy,
            ));
        }
        let network_rules = self.network_rule_store.get(id)?.unwrap_or_default();
        network_rules.validate().map_err(IsoboxError::NetworkRules)?;
        let inbound_rules = self.rule_store.get_inbound(id)?.unwrap_or_default();
        inbound_rules.validate().map_err(IsoboxError::InboundRules)?;
        let dns_policy = self.dns_policy_store.get(id)?.unwrap_or_default();
        dns_policy.validate().map_err(IsoboxError::DnsPolicy)?;
        let proxy_policy = self.proxy_policy_store.get(id)?.unwrap_or_default();
        proxy_policy.validate().map_err(IsoboxError::ProxyPolicy)?;
        let cleanup_policy = self.cleanup_policy_store.get(id)?.unwrap_or_default();
        let snapshot_policy = self.snapshot_policy_store.get(id)?.unwrap_or_default();
        snapshot_policy.validate()?;
        let layout = self.store.layout();
        let lock = acquire_exclusive(layout, id)?;
        crate::rules::materialize_for_helper(&layout.box_dir(id), &rules)
            .map_err(IsoboxError::Rules)?;
        crate::registry_rules::materialize_for_helper(&layout.box_dir(id), &registry_rules)
            .map_err(IsoboxError::RegistryRules)?;
        crate::process_rules::materialize_for_helper(&layout.box_dir(id), &process_rules)
            .map_err(IsoboxError::ProcessRules)?;
        crate::registry_value_rules::materialize_for_helper(&layout.box_dir(id), &registry_value_rules)
            .map_err(IsoboxError::RegistryValueRules)?;
        crate::icmp_rules::materialize_for_helper(&layout.box_dir(id), &icmp_rules)
            .map_err(IsoboxError::IcmpRules)?;
        crate::audit::materialize_for_helper(&layout.box_dir(id))?;

        let blob = self
            .store
            .credential(id)?
            .ok_or_else(|| IsoboxError::MissingCredential(id.clone()))?;
        let password = String::from_utf8(crypto::unprotect_secret(&blob)?)
            .map_err(|_| IsoboxError::MissingCredential(id.clone()))?;

        // Bind the loopback proxy before applying any helper policy so a bind
        // failure aborts cleanly; the effective ephemeral port is what WFP and
        // the session environment use.
        let mut effective_proxy = if proxy_policy.mode == ProxyPolicyMode::LocalSocks5 {
            let bound = Socks5Proxy::bind(proxy_policy.port).map_err(IsoboxError::Proxy)?;
            let effective = ProxyPolicy {
                mode: proxy_policy.mode,
                port: bound.local_addr().port(),
            };
            Some((Arc::new(bound), effective))
        } else {
            None
        };

        let mappings = effective_mappings(&policy, &spec.exe_path)?;
        let previous = self.store.mapping_grants(id)?;
        let registry_mappings = policy.registry_mappings.clone();
        let previous_registry = self.store.registry_grants(id)?;
        let previous_virtualization = self.store.virtualization_active(id)?;
        let apply_virtualization = policy.virtualization.files || previous_virtualization;
        // One elevated helper invocation (one UAC prompt): revoke ACLs for
        // stale mappings, grant the effective mappings, and re-apply the
        // network policy in case it changed while a previous session held
        // the box lock.
        let mut commands = Vec::new();
        for stale in &previous {
            if !mappings
                .iter()
                .any(|m| same_host_path(&m.host_path, &stale.host_path))
            {
                commands.push(HelperCommand::RevokeMapping {
                    box_id: id.clone(),
                    host_path: stale.host_path.clone(),
                });
            }
        }
        for stale in &previous_registry {
            if !registry_mappings
                .iter()
                .any(|m| same_registry_key(&m.key, &stale.key))
            {
                commands.push(HelperCommand::RevokeRegistryMapping {
                    box_id: id.clone(),
                    key: stale.key.clone(),
                });
            }
        }
        for mapping in &mappings {
            commands.push(HelperCommand::GrantMapping {
                box_id: id.clone(),
                host_path: mapping.host_path.clone(),
                access: mapping.access,
            });
        }
        for mapping in &registry_mappings {
            commands.push(HelperCommand::GrantRegistryMapping {
                box_id: id.clone(),
                key: mapping.key.clone(),
                access: mapping.access,
            });
        }
        commands.push(HelperCommand::ApplyNetworkPolicy {
            box_id: id.clone(),
            policy: policy.network.clone(),
        });
        if apply_virtualization {
            commands.push(HelperCommand::ApplyVirtualizationPolicy {
                box_id: id.clone(),
                box_dir: layout.box_dir(id),
                profile_dir: layout.profile_dir(id),
                policy: policy.virtualization.clone(),
                mappings: mappings.clone(),
                registry_mappings: registry_mappings.clone(),
            });
        }
        let warning = match self.execute_batch(commands) {
            Ok(warning) => warning,
            Err(e) => {
                // A failed batch may have applied some grants before stopping;
                // record the union of previous and attempted mappings so any
                // ACLs created are still tracked for later revocation.
                let mut tracked = previous;
                for mapping in &mappings {
                    if !tracked
                        .iter()
                        .any(|g| same_host_path(&g.host_path, &mapping.host_path))
                    {
                        tracked.push(mapping.clone());
                    }
                }
                let _ = self.store.save_mapping_grants(id, &tracked);
                let mut tracked_registry = previous_registry;
                for mapping in &registry_mappings {
                    if !tracked_registry
                        .iter()
                        .any(|g| same_registry_key(&g.key, &mapping.key))
                    {
                        tracked_registry.push(mapping.clone());
                    }
                }
                let _ = self.store.save_registry_grants(id, &tracked_registry);
                if apply_virtualization {
                    let _ = self.store.set_virtualization_active(id, true);
                }
                return Err(e);
            }
        };
        self.store.save_mapping_grants(id, &mappings)?;
        self.store.save_registry_grants(id, &registry_mappings)?;
        if apply_virtualization {
            self.store
                .set_virtualization_active(id, policy.virtualization.files)?;
        }
        if !network_rules.is_empty() {
            self.helper.apply_network_rules(id, &network_rules)?;
        }
        if !inbound_rules.is_empty() {
            self.helper.apply_inbound_rules(id, &inbound_rules)?;
        }
        if !dns_policy.is_empty() {
            self.helper.apply_dns_policy(id, &dns_policy)?;
        }
        if let Some((_, applied)) = &effective_proxy {
            self.helper.apply_proxy_policy(id, applied)?;
        }
        if let Some(message) = warning {
            self.hub.publish(EventKind::PolicyWarning {
                box_id: id.clone(),
                message,
            });
        }

        let profile_dir = layout.profile_dir(id);
        let proxy_env = effective_proxy
            .as_ref()
            .map(|(proxy, _)| proxy.env_vars())
            .unwrap_or_default();
        let env = merge_env(&[
            host_env(),
            sandbox_profile_env(&profile_dir),
            sandbox_identity_env(&profile_dir, id.as_str()),
            policy.env.clone(),
            proxy_env,
        ]);
        let env_block = encode_env_block(&env);
        let session_proxy = effective_proxy.take().map(|(proxy, _)| proxy);

        let job = Arc::new(Job::new()?);
        job.apply_limits(&JobLimits::from_policy(&policy))?;

        // After reset or an empty-snapshot restore the profile has no hive;
        // seed it from the default user template before logging on as the
        // sandbox account, or Windows would drop the ProfileList entry.
        snapshot::ensure_profile_seeded(&layout.profile_dir(id))?;

        if snapshot_policy.snapshot_on_session_start {
            let name = unique_snapshot_name(layout, id, &format!("auto-{}", runtime::now_ms()))?;
            create_snapshot_recorded(
                &self.hub,
                &self.snapshot_store,
                layout,
                id,
                &name,
                SnapshotKind::Auto,
            )?;
            apply_snapshot_retention_locked(
                &self.hub,
                layout,
                id,
                &self.snapshot_store,
                &snapshot_policy,
            )?;
        }

        let process = spawn_with_logon(&SpawnSpec {
            username: id.as_str().to_owned(),
            password,
            exe_path: spec.exe_path.clone(),
            args: spec.args.clone(),
            cwd: spec.cwd.clone(),
            env_block: Some(env_block),
        })?;
        // shortcut: the process runs briefly before joining the job; children
        // spawned inside that window are not tracked by the job.
        job.assign_process(process.raw_handle())?;

        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed) + 1;
        let pid = process.pid();
        self.sessions.register_with_proxy(
            SessionInfo {
                box_id: id.clone(),
                session_id,
                root_pid: pid,
                started_at_ms: runtime::now_ms(),
                exe_path: spec.exe_path.clone(),
                state: SessionState::Running,
            },
            Arc::clone(&job),
            session_proxy,
        );
        self.hub.publish(EventKind::SessionStarted {
            box_id: id.clone(),
            session_id,
        });
        self.hub.publish(EventKind::ProcessSpawned {
            box_id: id.clone(),
            pid,
            ppid: std::process::id(),
            exe_path: spec.exe_path.clone(),
        });

        let hub = Arc::clone(&self.hub);
        let sessions = Arc::clone(&self.sessions);
        let job_thread = Arc::clone(&job);
        let box_id = id.clone();
        let monitor_layout = layout.clone();
        let monitor_cleanup = cleanup_policy;
        let monitor_snapshot_policy = snapshot_policy;
        let monitor_snapshot_store = Arc::clone(&self.snapshot_store);
        let monitor_online_guard = Arc::clone(&self.online_guard);
        let monitor = std::thread::spawn(move || {
            // The box lock stays held until the whole process tree is gone.
            let lock = lock;
            let mut children: HashMap<u32, Option<windows::Win32::Foundation::HANDLE>> =
                HashMap::new();
            loop {
                let active = job_thread.active_processes().unwrap_or(0);
                if let Ok(ids) = job_thread.process_ids() {
                    for p in &ids {
                        if *p != pid && !children.contains_key(p) {
                            children.insert(*p, process::open(*p).ok());
                            hub.publish(EventKind::ProcessSpawned {
                                box_id: box_id.clone(),
                                pid: *p,
                                ppid: process::parent_pid(*p).unwrap_or(0),
                                exe_path: process::exe_path(*p).unwrap_or_default(),
                            });
                        }
                    }
                    let gone: Vec<u32> = children
                        .keys()
                        .filter(|p| !ids.contains(p))
                        .copied()
                        .collect();
                    for p in gone {
                        let exit_code = match children.remove(&p).flatten() {
                            Some(handle) => {
                                let code = process::exit_code(handle).unwrap_or(0);
                                process::close(handle);
                                code
                            }
                            None => 0,
                        };
                        hub.publish(EventKind::ProcessExited {
                            box_id: box_id.clone(),
                            pid: p,
                            exit_code,
                        });
                    }
                }
                if active == 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let exit_code = process.exit_code().unwrap_or(0);
            hub.publish(EventKind::ProcessExited {
                box_id: box_id.clone(),
                pid,
                exit_code,
            });
            finish_session_monitor_with_snapshot(
                &hub,
                &sessions,
                lock,
                &monitor_layout,
                &box_id,
                session_id,
                &monitor_cleanup,
                &monitor_snapshot_policy,
                &monitor_snapshot_store,
                &monitor_online_guard,
            );
        });

        Ok(SessionHandle {
            job,
            pid,
            session_id,
            monitor: Some(monitor),
        })
    }

    /// Run a group of helper commands in one elevated helper invocation so
    /// the operation triggers at most one UAC prompt.
    fn execute_batch(&self, commands: Vec<HelperCommand>) -> Result<Option<String>, IsoboxError> {
        match commands.len() {
            0 => Ok(None),
            1 => {
                let command = commands.into_iter().next().expect("single command");
                self.helper
                    .execute_with_warning(command)
                    .map_err(IsoboxError::from)
            }
            _ => self
                .helper
                .execute_with_warning(HelperCommand::Batch { commands })
                .map_err(IsoboxError::from),
        }
    }
}

fn csv_escape(value: &str) -> String {
    if value
        .chars()
        .any(|c| matches!(c, ',' | '"' | '\n' | '\r'))
    {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn csv_line(record: &AuditLogRecord) -> String {
    let access = match record.access {
        crate::rules::RuleAccess::Read => "read",
        crate::rules::RuleAccess::Write => "write",
        crate::rules::RuleAccess::Delete => "delete",
        crate::rules::RuleAccess::Any => "any",
    };
    let result = match record.result {
        crate::audit::AuditResult::Allowed => "allowed",
        crate::audit::AuditResult::Blocked => "blocked",
        crate::audit::AuditResult::Isolated => "isolated",
    };
    format!(
        "{},{},{},{},{},{},{},{},{},{}\n",
        record.seq,
        record.timestamp_ms,
        record.pid,
        csv_escape(&record.process),
        csv_escape(&record.path),
        access,
        result,
        record
            .rule_index
            .map(|v| v.to_string())
            .unwrap_or_default(),
        record.rule_id.map(|v| v.to_string()).unwrap_or_default(),
        csv_escape(record.redirect.as_deref().unwrap_or("")),
    )
}

fn create_snapshot_recorded(
    hub: &EventHub,
    snapshot_store: &Arc<dyn SnapshotMetaStore>,
    layout: &Layout,
    id: &BoxId,
    name: &str,
    kind: SnapshotKind,
) -> Result<SnapshotInfo, IsoboxError> {
    snapshot::create(layout, id, name)?;
    let mut info = match snapshot::inspect(layout, id, name) {
        Ok(info) => info,
        Err(e) => {
            let _ = snapshot::delete(layout, id, name);
            return Err(e.into());
        }
    };
    info.kind = kind;
    if let Err(e) = snapshot_store.put(id, &info) {
        let _ = snapshot::delete(layout, id, name);
        return Err(IsoboxError::Persistence(e));
    }
    hub.publish(EventKind::SnapshotCreated {
        box_id: id.clone(),
        name: name.to_owned(),
    });
    Ok(info)
}

fn unique_snapshot_name(
    layout: &Layout,
    id: &BoxId,
    prefix: &str,
) -> Result<String, IsoboxError> {
    for suffix in 0..1000u32 {
        let name = if suffix == 0 {
            prefix.to_string()
        } else {
            format!("{prefix}-{suffix}")
        };
        let dir = layout.snapshot_dir(id, &name)?;
        let virtual_dir = layout.snapshot_virtual_dir(id, &name)?;
        if !dir.exists() && !virtual_dir.exists() {
            return Ok(name);
        }
    }
    Err(IsoboxError::InvalidStart(
        "unable to allocate a unique snapshot name".to_string(),
    ))
}

fn apply_snapshot_retention_locked(
    hub: &EventHub,
    layout: &Layout,
    id: &BoxId,
    snapshot_store: &Arc<dyn SnapshotMetaStore>,
    policy: &SnapshotPolicy,
) -> Result<RetentionOutcome, IsoboxError> {
    let mut autos: Vec<SnapshotInfo> = snapshot_store
        .list(id)?
        .into_iter()
        .filter(|info| info.kind == SnapshotKind::Auto)
        .collect();
    autos.sort_by(|a, b| {
        a.created_at_ms
            .cmp(&b.created_at_ms)
            .then_with(|| a.name.cmp(&b.name))
    });
    let mut remaining = autos.len() as u64;
    let mut bytes = autos
        .iter()
        .fold(0u64, |acc, info| acc.saturating_add(info.size_bytes));
    let mut outcome = RetentionOutcome::default();
    for info in autos {
        // Always keep the newest automatic snapshot, even if it alone exceeds
        // max_auto_bytes.
        if remaining <= 1 {
            break;
        }
        let over_count = policy
            .max_auto_snapshots
            .is_some_and(|max| remaining > u64::from(max));
        let over_bytes = policy.max_auto_bytes.is_some_and(|max| bytes > max);
        if !over_count && !over_bytes {
            break;
        }
        match snapshot::delete(layout, id, &info.name) {
            Ok(()) => {}
            Err(SnapshotError::NotFound(_)) => {}
            Err(e) => return Err(e.into()),
        }
        snapshot_store.remove(id, &info.name)?;
        hub.publish(EventKind::SnapshotDeleted {
            box_id: id.clone(),
            name: info.name.clone(),
        });
        outcome.deleted.push(info.name);
        outcome.freed_bytes = outcome.freed_bytes.saturating_add(info.size_bytes);
        remaining = remaining.saturating_sub(1);
        bytes = bytes.saturating_sub(info.size_bytes);
    }
    Ok(outcome)
}

#[cfg_attr(not(test), allow(dead_code))]
fn finish_session_monitor(
    hub: &EventHub,
    sessions: &SessionRegistry,
    lock: BoxLock,
    layout: &Layout,
    box_id: &BoxId,
    session_id: u64,
    cleanup_policy: &CleanupPolicy,
) {
    finish_session_monitor_full(
        hub,
        sessions,
        lock,
        layout,
        box_id,
        session_id,
        cleanup_policy,
        &SnapshotPolicy::default(),
        None,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn finish_session_monitor_with_snapshot(
    hub: &EventHub,
    sessions: &SessionRegistry,
    lock: BoxLock,
    layout: &Layout,
    box_id: &BoxId,
    session_id: u64,
    cleanup_policy: &CleanupPolicy,
    snapshot_policy: &SnapshotPolicy,
    snapshot_store: &Arc<dyn SnapshotMetaStore>,
    online_guard: &Mutex<()>,
) {
    finish_session_monitor_full(
        hub,
        sessions,
        lock,
        layout,
        box_id,
        session_id,
        cleanup_policy,
        snapshot_policy,
        Some(snapshot_store),
        Some(online_guard),
    );
}

#[allow(clippy::too_many_arguments)]
fn finish_session_monitor_full(
    hub: &EventHub,
    sessions: &SessionRegistry,
    lock: BoxLock,
    layout: &Layout,
    box_id: &BoxId,
    session_id: u64,
    cleanup_policy: &CleanupPolicy,
    snapshot_policy: &SnapshotPolicy,
    snapshot_store: Option<&Arc<dyn SnapshotMetaStore>>,
    online_guard: Option<&Mutex<()>>,
) {
    let _online_guard = online_guard.map(|guard| guard.lock().unwrap_or_else(|e| e.into_inner()));
    if let Err(message) = crate::cleanup::apply_session_end_cleanup(layout, box_id, cleanup_policy) {
        hub.publish(EventKind::PolicyWarning {
            box_id: box_id.clone(),
            message: format!("session-end cleanup failed: {message}"),
        });
    }
    if snapshot_policy.snapshot_on_session_end {
        if let Some(snapshot_store) = snapshot_store {
            let result = (|| -> Result<(), IsoboxError> {
                let name =
                    unique_snapshot_name(layout, box_id, &format!("auto-{}", runtime::now_ms()))?;
                create_snapshot_recorded(
                    hub,
                    snapshot_store,
                    layout,
                    box_id,
                    &name,
                    SnapshotKind::Auto,
                )?;
                apply_snapshot_retention_locked(
                    hub,
                    layout,
                    box_id,
                    snapshot_store,
                    snapshot_policy,
                )?;
                Ok(())
            })();
            if let Err(e) = result {
                hub.publish(EventKind::PolicyWarning {
                    box_id: box_id.clone(),
                    message: format!("session-end snapshot failed: {e}"),
                });
            }
        }
    }
    sessions.unregister(box_id, session_id);
    // Release the box lock before publishing SessionEnded so event handlers
    // can immediately start a session or mutate box data.
    drop(lock);
    hub.publish(EventKind::SessionEnded {
        box_id: box_id.clone(),
        session_id,
    });
}

fn acquire_exclusive(layout: &Layout, id: &BoxId) -> Result<BoxLock, IsoboxError> {
    BoxLock::acquire(layout, id).map_err(|e| match e {
        BoxLockError::AlreadyLocked(_) => IsoboxError::SessionActive(id.clone()),
        BoxLockError::BoxNotFound(_) => IsoboxError::Store(StoreError::NotFound(id.clone())),
        other => IsoboxError::Lock(other),
    })
}

fn process_info_from_details(details: crate::platform::process::ProcessDetails) -> ProcessInfo {
    ProcessInfo {
        pid: details.pid,
        ppid: details.ppid,
        name: details.name,
        exe_path: details.exe_path,
        command_line: details.command_line,
        started_at_ms: details.started_at_ms,
        thread_count: details.thread_count,
        handle_count: details.handle_count,
        cpu_time_ms: details.cpu_time_ms,
        working_set_bytes: details.working_set_bytes,
        private_bytes: details.private_bytes,
    }
}

#[derive(Debug)]
pub enum IsoboxError {
    Store(StoreError),
    Snapshot(SnapshotError),
    BoxArchive(BoxArchiveError),
    Lock(BoxLockError),
    Helper(HelperError),
    Platform(PlatformError),
    Mapping(crate::mapping::MappingError),
    Rules(RuleError),
    RulePack(RulePackError),
    Simulation(SimulationError),
    Template(TemplateError),
    RegistryRules(RegistryRuleError),
    RegistryValueRules(RegistryValueRuleError),
    ProcessRules(ProcessRuleError),
    NetworkRules(NetworkRuleError),
    InboundRules(InboundRuleError),
    IcmpRules(IcmpRuleError),
    DnsPolicy(DnsPolicyError),
    ProxyPolicy(ProxyPolicyError),
    Proxy(ProxyError),
    Signature(SignatureError),
    Audit(AuditError),
    AuditLog(AuditLogError),
    SnapshotPolicy(SnapshotPolicyError),
    Storage(StorageError),
    VirtualLayer(VirtualLayerError),
    Persistence(SnapshotMetaError),
    SessionActive(BoxId),
    SessionNotActive(BoxId),
    ProcessNotInSession(BoxId, u32),
    SessionFrozen(BoxId),
    ProcessControl(BoxId, String),
    BoxArchived(BoxId),
    MissingCredential(BoxId),
    InvalidStart(String),
    DefaultRootUnavailable,
}

impl fmt::Display for IsoboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IsoboxError::Store(e) => write!(f, "{e}"),
            IsoboxError::Snapshot(e) => write!(f, "{e}"),
            IsoboxError::BoxArchive(e) => write!(f, "{e}"),
            IsoboxError::Lock(e) => write!(f, "{e}"),
            IsoboxError::Helper(e) => write!(f, "{e}"),
            IsoboxError::Platform(e) => write!(f, "{e}"),
            IsoboxError::Mapping(e) => write!(f, "{e}"),
            IsoboxError::Rules(e) => write!(f, "{e}"),
            IsoboxError::RulePack(e) => write!(f, "{e}"),
            IsoboxError::Simulation(e) => write!(f, "{e}"),
            IsoboxError::Template(e) => write!(f, "{e}"),
            IsoboxError::RegistryRules(e) => write!(f, "{e}"),
            IsoboxError::RegistryValueRules(e) => write!(f, "{e}"),
            IsoboxError::ProcessRules(e) => write!(f, "{e}"),
            IsoboxError::NetworkRules(e) => write!(f, "{e}"),
            IsoboxError::InboundRules(e) => write!(f, "{e}"),
            IsoboxError::IcmpRules(e) => write!(f, "{e}"),
            IsoboxError::DnsPolicy(e) => write!(f, "{e}"),
            IsoboxError::ProxyPolicy(e) => write!(f, "{e}"),
            IsoboxError::Proxy(e) => write!(f, "{e}"),
            IsoboxError::Signature(e) => write!(f, "{e}"),
            IsoboxError::Audit(e) => write!(f, "{e}"),
            IsoboxError::AuditLog(e) => write!(f, "{e}"),
            IsoboxError::SnapshotPolicy(e) => write!(f, "{e}"),
            IsoboxError::Storage(e) => write!(f, "{e}"),
            IsoboxError::VirtualLayer(e) => write!(f, "{e}"),
            IsoboxError::Persistence(e) => write!(f, "{e}"),
            IsoboxError::SessionActive(id) => {
                write!(f, "box has an active session: {id}")
            }
            IsoboxError::SessionNotActive(id) => {
                write!(f, "box has no active session: {id}")
            }
            IsoboxError::ProcessNotInSession(id, pid) => {
                write!(
                    f,
                    "process {pid} is not part of the active session for box: {id}"
                )
            }
            IsoboxError::SessionFrozen(id) => {
                write!(f, "box session is frozen: {id}")
            }
            IsoboxError::ProcessControl(id, msg) => {
                write!(f, "session process control failed for box {id}: {msg}")
            }
            IsoboxError::BoxArchived(id) => {
                write!(f, "box is archived: {id}")
            }
            IsoboxError::MissingCredential(id) => {
                write!(f, "box has no stored credential: {id}")
            }
            IsoboxError::InvalidStart(msg) => write!(f, "invalid start request: {msg}"),
            IsoboxError::DefaultRootUnavailable => {
                f.write_str("LOCALAPPDATA is not set; pass an explicit root to Isobox::new")
            }
        }
    }
}

impl std::error::Error for IsoboxError {}

impl IsoboxError {
    /// Stable machine-readable error code for UI localization.
    pub fn error_code(&self) -> &'static str {
        match self {
            IsoboxError::Store(e) => match e {
                StoreError::NotFound(_) => "box.not_found",
                StoreError::InvalidName(_) => "box.invalid_name",
                StoreError::InvalidPolicy(_) => "policy.invalid",
                StoreError::Credential(_) => "box.credential",
                _ => "store.error",
            },
            IsoboxError::Snapshot(e) => match e {
                SnapshotError::NotFound(_) => "snapshot.not_found",
                SnapshotError::AlreadyExists(_) => "snapshot.exists",
                SnapshotError::InvalidName(_) => "snapshot.invalid_name",
                SnapshotError::InvalidExportPath(_) => "snapshot.invalid_export_path",
                SnapshotError::InvalidArchive(_) => "snapshot.invalid_archive",
                SnapshotError::ReparsePointNotAllowed(_) => "snapshot.reparse_point",
                _ => "snapshot.io",
            },
            IsoboxError::BoxArchive(e) => match e {
                BoxArchiveError::InvalidArchive(_) => "box_archive.invalid",
                BoxArchiveError::AlreadyExists(_) => "box_archive.exists",
                _ => "box_archive.io",
            },
            IsoboxError::Lock(e) => match e {
                BoxLockError::AlreadyLocked(_) => "box.locked",
                BoxLockError::BoxNotFound(_) => "box.not_found",
                _ => "lock.io",
            },
            IsoboxError::Helper(e) => match e {
                HelperError::Rejected(_) => "helper.rejected",
                HelperError::Protocol(_) => "helper.protocol",
                HelperError::Path(_) | HelperError::UnsafePath(_) => "helper.path",
                _ => "helper.platform",
            },
            IsoboxError::Platform(_) => "platform.error",
            IsoboxError::Mapping(_) => "mapping.invalid",
            IsoboxError::Rules(_) => "rules.invalid",
            IsoboxError::RulePack(e) => match e {
                RulePackError::InvalidPack(_) => "rule_pack.invalid",
                RulePackError::UnsupportedVersion(_) => "rule_pack.unsupported_version",
                RulePackError::AlreadyExists(_) => "rule_pack.exists",
                _ => "rule_pack.io",
            },
            IsoboxError::Simulation(e) => match e {
                SimulationError::InvalidRequest(_) => "simulation.invalid_request",
                SimulationError::Rules(_) => "simulation.rules",
            },
            IsoboxError::Template(e) => match e {
                TemplateError::InvalidTemplate(_) => "template.invalid",
                TemplateError::NotFound(_) => "template.not_found",
                TemplateError::NotAssigned(_) => "template.not_assigned",
                _ => "template.io",
            },
            IsoboxError::RegistryRules(_) => "registry_rules.invalid",
            IsoboxError::RegistryValueRules(_) => "registry_value_rules.invalid",
            IsoboxError::ProcessRules(_) => "process_rules.invalid",
            IsoboxError::NetworkRules(_) => "network_rules.invalid",
            IsoboxError::InboundRules(_) => "inbound_rules.invalid",
            IsoboxError::IcmpRules(_) => "icmp_rules.invalid",
            IsoboxError::DnsPolicy(_) => "dns_policy.invalid",
            IsoboxError::ProxyPolicy(_) => "proxy_policy.invalid",
            IsoboxError::Proxy(_) => "proxy.error",
            IsoboxError::Signature(_) => "signature.error",
            IsoboxError::Audit(e) => match e {
                AuditError::NotConfigured(_) => "audit.not_configured",
                AuditError::InvalidToken(_) => "audit.invalid_token",
                AuditError::Driver(_) => "driver.audit_error",
                _ => "audit.io",
            },
            IsoboxError::AuditLog(e) => match e {
                AuditLogError::InvalidQuery(_) => "audit_log.invalid_query",
                AuditLogError::AlreadyExists(_) => "audit_log.exists",
                _ => "audit_log.io",
            },
            IsoboxError::SnapshotPolicy(_) => "snapshot_policy.invalid",
            IsoboxError::Storage(_) => "storage.error",
            IsoboxError::VirtualLayer(e) => match e {
                VirtualLayerError::InvalidQuery(_) => "virtual_layer.invalid_query",
                _ => "virtual_layer.io",
            },
            IsoboxError::Persistence(_) => "persistence.error",
            IsoboxError::SessionActive(_) => "session.active",
            IsoboxError::SessionNotActive(_) => "session.not_active",
            IsoboxError::ProcessNotInSession(_, _) => "session.process_not_in_session",
            IsoboxError::SessionFrozen(_) => "session.frozen",
            IsoboxError::ProcessControl(_, _) => "session.process_control",
            IsoboxError::BoxArchived(_) => "box.archived",
            IsoboxError::MissingCredential(_) => "box.missing_credential",
            IsoboxError::InvalidStart(_) => "session.invalid_start",
            IsoboxError::DefaultRootUnavailable => "platform.default_root_unavailable",
        }
    }

    pub fn detail(&self) -> ErrorDetail {
        ErrorDetail {
            code: self.error_code().to_string(),
            message: self.to_string(),
        }
    }
}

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

impl From<BoxArchiveError> for IsoboxError {
    fn from(e: BoxArchiveError) -> Self {
        IsoboxError::BoxArchive(e)
    }
}

impl From<crate::layout::SnapshotNameError> for IsoboxError {
    fn from(e: crate::layout::SnapshotNameError) -> Self {
        IsoboxError::Snapshot(SnapshotError::InvalidName(e))
    }
}

impl From<BoxLockError> for IsoboxError {
    fn from(e: BoxLockError) -> Self {
        IsoboxError::Lock(e)
    }
}

impl From<SnapshotMetaError> for IsoboxError {
    fn from(e: SnapshotMetaError) -> Self {
        IsoboxError::Persistence(e)
    }
}

impl From<SnapshotPolicyError> for IsoboxError {
    fn from(e: SnapshotPolicyError) -> Self {
        IsoboxError::SnapshotPolicy(e)
    }
}

impl From<StorageError> for IsoboxError {
    fn from(e: StorageError) -> Self {
        IsoboxError::Storage(e)
    }
}

impl From<VirtualLayerError> for IsoboxError {
    fn from(e: VirtualLayerError) -> Self {
        IsoboxError::VirtualLayer(e)
    }
}

impl From<RuleError> for IsoboxError {
    fn from(e: RuleError) -> Self {
        IsoboxError::Rules(e)
    }
}

impl From<RulePackError> for IsoboxError {
    fn from(e: RulePackError) -> Self {
        IsoboxError::RulePack(e)
    }
}

impl From<SimulationError> for IsoboxError {
    fn from(e: SimulationError) -> Self {
        IsoboxError::Simulation(e)
    }
}

impl From<TemplateError> for IsoboxError {
    fn from(e: TemplateError) -> Self {
        IsoboxError::Template(e)
    }
}

impl From<RegistryRuleError> for IsoboxError {
    fn from(e: RegistryRuleError) -> Self {
        IsoboxError::RegistryRules(e)
    }
}

impl From<RegistryValueRuleError> for IsoboxError {
    fn from(e: RegistryValueRuleError) -> Self {
        IsoboxError::RegistryValueRules(e)
    }
}

impl From<ProcessRuleError> for IsoboxError {
    fn from(e: ProcessRuleError) -> Self {
        IsoboxError::ProcessRules(e)
    }
}

impl From<NetworkRuleError> for IsoboxError {
    fn from(e: NetworkRuleError) -> Self {
        IsoboxError::NetworkRules(e)
    }
}

impl From<InboundRuleError> for IsoboxError {
    fn from(e: InboundRuleError) -> Self {
        IsoboxError::InboundRules(e)
    }
}

impl From<IcmpRuleError> for IsoboxError {
    fn from(e: IcmpRuleError) -> Self {
        IsoboxError::IcmpRules(e)
    }
}

impl From<DnsPolicyError> for IsoboxError {
    fn from(e: DnsPolicyError) -> Self {
        IsoboxError::DnsPolicy(e)
    }
}

impl From<ProxyPolicyError> for IsoboxError {
    fn from(e: ProxyPolicyError) -> Self {
        IsoboxError::ProxyPolicy(e)
    }
}

impl From<ProxyError> for IsoboxError {
    fn from(e: ProxyError) -> Self {
        IsoboxError::Proxy(e)
    }
}

impl From<SignatureError> for IsoboxError {
    fn from(e: SignatureError) -> Self {
        IsoboxError::Signature(e)
    }
}

impl From<AuditError> for IsoboxError {
    fn from(e: AuditError) -> Self {
        IsoboxError::Audit(e)
    }
}

impl From<AuditLogError> for IsoboxError {
    fn from(e: AuditLogError) -> Self {
        IsoboxError::AuditLog(e)
    }
}

impl From<crate::driver::DriverError> for IsoboxError {
    fn from(e: crate::driver::DriverError) -> Self {
        IsoboxError::Audit(AuditError::Driver(e))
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

impl From<crate::mapping::MappingError> for IsoboxError {
    fn from(e: crate::mapping::MappingError) -> Self {
        IsoboxError::Mapping(e)
    }
}

#[cfg(test)]
mod process_control_tests {
    use super::*;
    use crate::helper::{HelperError, ProcessAction};
    use crate::platform::job::Job;
    use std::os::windows::io::AsRawHandle;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    struct RecordingHelper {
        actions: Mutex<Vec<(BoxId, u32, ProcessAction)>>,
    }

    impl HelperClient for RecordingHelper {
        fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
            Ok(())
        }

        fn control_process(
            &self,
            box_id: &BoxId,
            pid: u32,
            action: ProcessAction,
        ) -> Result<(), HelperError> {
            self.actions
                .lock()
                .unwrap()
                .push((box_id.clone(), pid, action));
            Ok(())
        }
    }

    #[test]
    fn process_control_checks_job_membership_and_forwards_to_helper() {
        let root = std::env::temp_dir().join(format!("isobox-process-api-{}", BoxId::generate()));
        std::fs::create_dir_all(&root).unwrap();
        let helper = Arc::new(RecordingHelper {
            actions: Mutex::new(Vec::new()),
        });
        let api = Isobox::with_helper(&root, helper.clone());
        let rec = api.store().create("A", &Policy::default()).unwrap();
        let job = Arc::new(Job::new().unwrap());
        let mut child = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ping");
        job.assign_process(child.as_raw_handle()).unwrap();
        api.sessions.register(
            SessionInfo {
                box_id: rec.id.clone(),
                session_id: 1,
                root_pid: child.id(),
                started_at_ms: 1,
                exe_path: root.clone(),
                state: SessionState::Running,
            },
            job,
        );

        api.terminate_process(&rec.id, child.id()).unwrap();
        api.suspend_process(&rec.id, child.id()).unwrap();
        api.resume_process(&rec.id, child.id()).unwrap();
        assert_eq!(
            *helper.actions.lock().unwrap(),
            vec![
                (rec.id.clone(), child.id(), ProcessAction::Terminate),
                (rec.id.clone(), child.id(), ProcessAction::Suspend),
                (rec.id.clone(), child.id(), ProcessAction::Resume),
            ]
        );

        let err = api.terminate_process(&rec.id, 0).unwrap_err();
        assert!(
            matches!(err, IsoboxError::ProcessNotInSession(_, 0)),
            "{err:?}"
        );
        let err = api
            .suspend_process(&rec.id, std::process::id())
            .unwrap_err();
        assert!(
            matches!(err, IsoboxError::ProcessNotInSession(_, _)),
            "{err:?}"
        );
        assert_eq!(helper.actions.lock().unwrap().len(), 3);

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod freeze_tests {
    use super::*;
    use crate::helper::{HelperError, ProcessAction};
    use crate::platform::job::Job;
    use std::os::windows::io::AsRawHandle;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    struct FreezeHelper {
        single_actions: Mutex<Vec<(BoxId, u32, ProcessAction)>>,
        list_actions: Mutex<Vec<(BoxId, Vec<u32>, ProcessAction)>>,
    }

    impl HelperClient for FreezeHelper {
        fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
            Ok(())
        }

        fn control_process(
            &self,
            box_id: &BoxId,
            pid: u32,
            action: ProcessAction,
        ) -> Result<(), HelperError> {
            self.single_actions
                .lock()
                .unwrap()
                .push((box_id.clone(), pid, action));
            Ok(())
        }

        fn control_processes(
            &self,
            box_id: &BoxId,
            pids: &[u32],
            action: ProcessAction,
        ) -> Result<(), HelperError> {
            self.list_actions
                .lock()
                .unwrap()
                .push((box_id.clone(), pids.to_vec(), action));
            Ok(())
        }
    }

    #[test]
    fn freeze_and_unfreeze_update_session_and_box_state() {
        let root = std::env::temp_dir().join(format!("isobox-freeze-api-{}", BoxId::generate()));
        std::fs::create_dir_all(&root).unwrap();
        let helper = Arc::new(FreezeHelper {
            single_actions: Mutex::new(Vec::new()),
            list_actions: Mutex::new(Vec::new()),
        });
        let api = Isobox::with_helper(&root, helper.clone());
        let rec = api.store().create("A", &Policy::default()).unwrap();
        let job = Arc::new(Job::new().unwrap());
        let mut child = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ping");
        job.assign_process(child.as_raw_handle()).unwrap();
        let pid = child.id();
        api.sessions.register(
            SessionInfo {
                box_id: rec.id.clone(),
                session_id: 1,
                root_pid: pid,
                started_at_ms: 1,
                exe_path: root.clone(),
                state: SessionState::Running,
            },
            job,
        );
        assert_eq!(
            api.list_box_summaries().unwrap()[0].state,
            BoxState::Running
        );

        api.freeze_box(&rec.id).unwrap();
        assert_eq!(
            api.get_session(&rec.id).unwrap().state,
            SessionState::Frozen
        );
        assert_eq!(api.list_box_summaries().unwrap()[0].state, BoxState::Frozen);
        assert!(matches!(
            api.suspend_process(&rec.id, pid),
            Err(IsoboxError::SessionFrozen(_))
        ));
        assert!(matches!(
            api.resume_process(&rec.id, pid),
            Err(IsoboxError::SessionFrozen(_))
        ));
        api.terminate_process(&rec.id, pid).unwrap();
        assert_eq!(helper.single_actions.lock().unwrap().len(), 1);
        api.freeze_box(&rec.id).unwrap();
        let calls = helper.list_actions.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, rec.id);
        assert_eq!(calls[0].2, ProcessAction::Suspend);
        assert!(calls[0].1.contains(&pid));

        api.unfreeze_box(&rec.id).unwrap();
        assert_eq!(
            api.get_session(&rec.id).unwrap().state,
            SessionState::Running
        );
        assert_eq!(
            api.list_box_summaries().unwrap()[0].state,
            BoxState::Running
        );
        let calls = helper.list_actions.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].2, ProcessAction::Resume);
        assert!(calls[1].1.contains(&pid));
        api.unfreeze_box(&rec.id).unwrap();
        assert_eq!(helper.list_actions.lock().unwrap().len(), 2);

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod restore_plan_tests {
    use super::*;
    use crate::helper::HelperError;
    use crate::platform::job::Job;
    use std::os::windows::io::AsRawHandle;
    use std::process::{Command, Stdio};

    struct NoopHelper;

    impl HelperClient for NoopHelper {
        fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
            Ok(())
        }
    }

    #[test]
    fn restore_terminates_registered_session_when_requested() {
        let root = std::env::temp_dir().join(format!("isobox-restore-api-{}", BoxId::generate()));
        std::fs::create_dir_all(&root).unwrap();
        let api = Isobox::with_helper(&root, Arc::new(NoopHelper));
        let rec = api.store().create("A", &Policy::default()).unwrap();
        let layout = api.store().layout();
        let profile = layout.profile_dir(&rec.id);
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(profile.join("a.txt"), "v1").unwrap();
        api.create_snapshot(&rec.id, "base").unwrap();
        std::fs::write(profile.join("a.txt"), "v2").unwrap();

        let job = Arc::new(Job::new().unwrap());
        let mut child = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ping");
        job.assign_process(child.as_raw_handle()).unwrap();
        let pid = child.id();
        api.sessions.register(
            SessionInfo {
                box_id: rec.id.clone(),
                session_id: 7,
                root_pid: pid,
                started_at_ms: 1,
                exe_path: root.clone(),
                state: SessionState::Running,
            },
            job,
        );

        let err = api
            .restore_snapshot_with_plan(&rec.id, "base", &RestoreOptions::default())
            .unwrap_err();
        assert!(matches!(err, IsoboxError::SessionActive(_)), "{err:?}");
        assert_eq!(
            std::fs::read_to_string(profile.join("a.txt")).unwrap(),
            "v2"
        );

        let outcome = api
            .restore_snapshot_with_plan(
                &rec.id,
                "base",
                &RestoreOptions {
                    preserve_current_snapshot: true,
                    terminate_active_session: true,
                },
            )
            .unwrap();
        assert_eq!(outcome.terminated_session_id, Some(7));
        assert_eq!(outcome.restored_snapshot, "base");
        assert!(outcome.pre_restore_snapshot.is_some());
        assert_eq!(
            std::fs::read_to_string(profile.join("a.txt")).unwrap(),
            "v1"
        );
        let _ = child.wait();
        api.sessions.unregister(&rec.id, 7);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod session_cleanup_tests {
    use super::*;

    #[test]
    fn session_end_cleanup_runs_before_event_and_releases_lock_first() {
        let root = std::env::temp_dir().join(format!("isobox-cleanup-api-{}", BoxId::generate()));
        std::fs::create_dir_all(&root).unwrap();
        let store = Store::new(&root);
        let rec = store.create("A", &Policy::default()).unwrap();
        let layout = Layout::new(&root);
        let virtual_dir = layout.virtual_dir(&rec.id);
        std::fs::create_dir_all(virtual_dir.join("C")).unwrap();
        std::fs::write(virtual_dir.join("C").join("x.txt"), "v").unwrap();
        let temp_dir = layout
            .profile_dir(&rec.id)
            .join("AppData")
            .join("Local")
            .join("Temp");
        std::fs::create_dir_all(&temp_dir).unwrap();
        let temp_file = temp_dir.join("t.tmp");
        std::fs::write(&temp_file, "t").unwrap();

        let lock = BoxLock::acquire(&layout, &rec.id).unwrap();
        let hub = EventHub::new();
        let events = hub.subscribe();
        let sessions = SessionRegistry::new();
        let policy = CleanupPolicy {
            clear_virtual_layer: true,
            clear_temp_files: true,
        };
        finish_session_monitor(&hub, &sessions, lock, &layout, &rec.id, 9, &policy);

        assert!(!virtual_dir.exists());
        assert!(!temp_file.exists());
        assert!(temp_dir.is_dir());
        let ev = events.try_recv().unwrap();
        assert!(
            matches!(ev.kind, EventKind::SessionEnded { session_id: 9, .. }),
            "{ev:?}"
        );
        // The lock must already be released when SessionEnded is observed.
        let relock = BoxLock::acquire(&layout, &rec.id).unwrap();
        drop(relock);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn failed_cleanup_publishes_warning_before_session_end() {
        let root =
            std::env::temp_dir().join(format!("isobox-cleanup-warn-{}", BoxId::generate()));
        std::fs::create_dir_all(&root).unwrap();
        let store = Store::new(&root);
        let rec = store.create("A", &Policy::default()).unwrap();
        let layout = Layout::new(&root);
        std::fs::write(layout.virtual_dir(&rec.id), "not a directory").unwrap();
        let lock = BoxLock::acquire(&layout, &rec.id).unwrap();
        let hub = EventHub::new();
        let events = hub.subscribe();
        let sessions = SessionRegistry::new();
        let policy = CleanupPolicy {
            clear_virtual_layer: true,
            clear_temp_files: false,
        };
        finish_session_monitor(&hub, &sessions, lock, &layout, &rec.id, 10, &policy);
        let first = events.try_recv().unwrap();
        assert!(
            matches!(first.kind, EventKind::PolicyWarning { .. }),
            "{first:?}"
        );
        let second = events.try_recv().unwrap();
        assert!(
            matches!(second.kind, EventKind::SessionEnded { session_id: 10, .. }),
            "{second:?}"
        );
        drop(BoxLock::acquire(&layout, &rec.id).unwrap());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod snapshot_policy_api_tests {
    use super::*;
    use crate::persistence::FileSnapshotMetaStore;

    #[test]
    fn session_end_snapshot_runs_under_lock_and_applies_retention() {
        let root =
            std::env::temp_dir().join(format!("isobox-snap-end-api-{}", BoxId::generate()));
        std::fs::create_dir_all(&root).unwrap();
        let store = Store::new(&root);
        let rec = store.create("A", &Policy::default()).unwrap();
        let layout = Layout::new(&root);
        let profile = layout.profile_dir(&rec.id);
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(profile.join("state.txt"), "saved").unwrap();

        let snapshot_store: Arc<dyn SnapshotMetaStore> =
            Arc::new(FileSnapshotMetaStore::new(&root));
        crate::snapshot::create(&layout, &rec.id, "auto-old").unwrap();
        let mut old = crate::snapshot::inspect(&layout, &rec.id, "auto-old").unwrap();
        old.kind = SnapshotKind::Auto;
        old.created_at_ms = 1;
        snapshot_store.put(&rec.id, &old).unwrap();

        let lock = BoxLock::acquire(&layout, &rec.id).unwrap();
        let hub = EventHub::new();
        let events = hub.subscribe();
        let sessions = SessionRegistry::new();
        let policy = SnapshotPolicy {
            snapshot_on_session_end: true,
            max_auto_snapshots: Some(1),
            ..Default::default()
        };
        finish_session_monitor_with_snapshot(
            &hub,
            &sessions,
            lock,
            &layout,
            &rec.id,
            11,
            &CleanupPolicy::default(),
            &policy,
            &snapshot_store,
            &Mutex::new(()),
        );

        let first = events.try_recv().unwrap();
        assert!(
            matches!(first.kind, EventKind::SnapshotCreated { .. }),
            "{first:?}"
        );
        let second = events.try_recv().unwrap();
        assert!(
            matches!(second.kind, EventKind::SnapshotDeleted { .. }),
            "{second:?}"
        );
        let third = events.try_recv().unwrap();
        assert!(
            matches!(third.kind, EventKind::SessionEnded { session_id: 11, .. }),
            "{third:?}"
        );
        assert!(!layout.snapshot_dir(&rec.id, "auto-old").unwrap().exists());
        let infos = snapshot_store.list(&rec.id).unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].kind, SnapshotKind::Auto);
        drop(BoxLock::acquire(&layout, &rec.id).unwrap());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod online_snapshot_tests {
    use super::*;
    use crate::helper::{HelperError, ProcessAction};
    use crate::platform::job::Job;
    use std::os::windows::io::AsRawHandle;
    use std::process::{Command, Stdio};

    struct RecordListHelper {
        list_actions: Mutex<Vec<(BoxId, Vec<u32>, ProcessAction)>>,
    }

    impl HelperClient for RecordListHelper {
        fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
            Ok(())
        }

        fn control_processes(
            &self,
            box_id: &BoxId,
            pids: &[u32],
            action: ProcessAction,
        ) -> Result<(), HelperError> {
            self.list_actions
                .lock()
                .unwrap()
                .push((box_id.clone(), pids.to_vec(), action));
            Ok(())
        }
    }

    #[test]
    fn online_snapshot_freezes_running_session_and_restores_state() {
        let root =
            std::env::temp_dir().join(format!("isobox-online-snap-{}", BoxId::generate()));
        std::fs::create_dir_all(&root).unwrap();
        let helper = Arc::new(RecordListHelper {
            list_actions: Mutex::new(Vec::new()),
        });
        let api = Isobox::with_helper(&root, helper.clone());
        let rec = api.store().create("A", &Policy::default()).unwrap();
        assert!(matches!(
            api.create_snapshot_online(&rec.id, "none"),
            Err(IsoboxError::SessionNotActive(_))
        ));

        let layout = api.store().layout();
        let profile = layout.profile_dir(&rec.id);
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(profile.join("state.txt"), b"online").unwrap();

        let job = Arc::new(Job::new().unwrap());
        let mut child = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ping");
        job.assign_process(child.as_raw_handle()).unwrap();
        let pid = child.id();
        api.sessions.register(
            SessionInfo {
                box_id: rec.id.clone(),
                session_id: 1,
                root_pid: pid,
                started_at_ms: 1,
                exe_path: root.clone(),
                state: SessionState::Running,
            },
            job,
        );
        let events = api.subscribe();
        let info = api.create_snapshot_online(&rec.id, "online").unwrap();
        assert_eq!(info.name, "online");
        assert_eq!(info.kind, SnapshotKind::Manual);
        assert_eq!(api.get_session(&rec.id).unwrap().state, SessionState::Running);
        let calls = helper.list_actions.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].2, ProcessAction::Suspend);
        assert!(calls[0].1.contains(&pid));
        assert_eq!(calls[1].2, ProcessAction::Resume);
        assert!(calls[1].1.contains(&pid));
        assert!(layout
            .snapshot_dir(&rec.id, "online")
            .unwrap()
            .join("state.txt")
            .is_file());
        let mut saw_created = false;
        while let Ok(event) = events.try_recv() {
            if matches!(event.kind, EventKind::SnapshotCreated { ref name, .. } if name == "online")
            {
                saw_created = true;
            }
        }
        assert!(saw_created);

        api.freeze_box(&rec.id).unwrap();
        assert_eq!(helper.list_actions.lock().unwrap().len(), 3);
        let info = api
            .create_snapshot_online(&rec.id, "online-frozen")
            .unwrap();
        assert_eq!(info.name, "online-frozen");
        assert_eq!(api.get_session(&rec.id).unwrap().state, SessionState::Frozen);
        assert_eq!(helper.list_actions.lock().unwrap().len(), 3);
        assert!(layout
            .snapshot_dir(&rec.id, "online-frozen")
            .unwrap()
            .join("state.txt")
            .is_file());

        assert!(matches!(
            api.create_snapshot_online(&rec.id, "online"),
            Err(IsoboxError::Snapshot(SnapshotError::AlreadyExists(_)))
        ));
        assert_eq!(helper.list_actions.lock().unwrap().len(), 3);

        api.unfreeze_box(&rec.id).unwrap();
        let actions_before_schedule = helper.list_actions.lock().unwrap().len();
        api.set_box_snapshot_policy(
            &rec.id,
            &SnapshotPolicy {
                auto_snapshot_interval_secs: Some(3600),
                max_auto_snapshots: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        let scheduled = api.run_snapshot_policy(&rec.id).unwrap().unwrap();
        assert_eq!(scheduled.kind, SnapshotKind::Auto);
        assert!(scheduled.name.starts_with("auto-"));
        assert_eq!(api.get_session(&rec.id).unwrap().state, SessionState::Running);
        let actions = helper.list_actions.lock().unwrap().clone();
        assert_eq!(actions.len(), actions_before_schedule + 2);
        assert_eq!(actions[actions.len() - 2].2, ProcessAction::Suspend);
        assert_eq!(actions[actions.len() - 1].2, ProcessAction::Resume);
        assert!(api.run_snapshot_policy(&rec.id).unwrap().is_none());
        assert_eq!(
            helper.list_actions.lock().unwrap().len(),
            actions_before_schedule + 2
        );

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&root);
    }
}
