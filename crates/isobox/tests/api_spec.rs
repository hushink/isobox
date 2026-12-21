use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::box_lock::BoxLock;
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::platform::crypto::unprotect_secret;
use isobox::{
    BoxId, EventKind, Mapping, MappingAccess, NetworkMode, NetworkPolicy, Policy, RegistryMapping,
    StoreError, VirtualizationPolicy,
};
use std::path::{Path, PathBuf};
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
struct FakeHelper {
    state: Arc<Mutex<FakeState>>,
}

#[derive(Default)]
struct FakeState {
    commands: Vec<HelperCommand>,
    fail_provision: bool,
    fail_network: bool,
    fail_revoke: bool,
    fail_virtualization: bool,
}

impl FakeHelper {
    fn new() -> Self {
        Self::default()
    }

    fn commands(&self) -> Vec<HelperCommand> {
        self.state.lock().unwrap().commands.clone()
    }

    fn clear(&self) {
        self.state.lock().unwrap().commands.clear();
    }

    fn set_fail_provision(&self, v: bool) {
        self.state.lock().unwrap().fail_provision = v;
    }

    fn set_fail_network(&self, v: bool) {
        self.state.lock().unwrap().fail_network = v;
    }

    fn set_fail_revoke(&self, v: bool) {
        self.state.lock().unwrap().fail_revoke = v;
    }

    fn set_fail_virtualization(&self, v: bool) {
        self.state.lock().unwrap().fail_virtualization = v;
    }
}

impl HelperClient for FakeHelper {
    fn execute(&self, command: HelperCommand) -> Result<(), HelperError> {
        let mut state = self.state.lock().unwrap();
        let fail = should_fail(&state, &command);
        state.commands.push(command);
        if fail {
            Err(HelperError::Rejected("fake helper failure".to_string()))
        } else {
            Ok(())
        }
    }
}

fn should_fail(state: &FakeState, command: &HelperCommand) -> bool {
    match command {
        HelperCommand::ProvisionBox { .. } => state.fail_provision,
        HelperCommand::ApplyNetworkPolicy { .. } => state.fail_network,
        HelperCommand::RevokeMapping { .. } | HelperCommand::RevokeRegistryMapping { .. } => {
            state.fail_revoke
        }
        HelperCommand::ApplyVirtualizationPolicy { .. } => state.fail_virtualization,
        HelperCommand::GrantMapping { .. }
        | HelperCommand::GrantRegistryMapping { .. }
        | HelperCommand::DeleteBox { .. } => false,
        HelperCommand::Batch { commands } => commands.iter().any(|c| should_fail(state, c)),
    }
}

/// Flatten one level of `Batch` commands for assertions on primitive steps.
fn flatten_commands(commands: &[HelperCommand]) -> Vec<HelperCommand> {
    let mut out = Vec::new();
    for command in commands {
        match command {
            HelperCommand::Batch { commands } => out.extend(commands.iter().cloned()),
            other => out.push(other.clone()),
        }
    }
    out
}

fn with_network(network: NetworkPolicy) -> Policy {
    Policy {
        network,
        ..Policy::default()
    }
}

#[test]
fn create_box_provisions_and_stores_credential() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let events = api.subscribe();
    let policy = Policy::default();

    let rec = api.create_box("浏览器沙盒", &policy).unwrap();
    assert_eq!(rec.display_name, "浏览器沙盒");

    let cmds = fake.commands();
    assert_eq!(
        cmds.len(),
        1,
        "create_box must use one helper invocation: {cmds:?}"
    );
    let HelperCommand::Batch { commands } = &cmds[0] else {
        panic!("create_box must send a batch: {:?}", cmds[0]);
    };
    assert_eq!(commands.len(), 2, "{commands:?}");
    let HelperCommand::ProvisionBox {
        box_id,
        password,
        profile_dir,
    } = &commands[0]
    else {
        panic!("first command must be ProvisionBox: {:?}", commands[0]);
    };
    assert_eq!(box_id, &rec.id);
    assert_eq!(profile_dir, &api.store().layout().profile_dir(&rec.id));
    assert_eq!(password.len(), 32);
    match &commands[1] {
        HelperCommand::ApplyNetworkPolicy {
            box_id,
            policy: applied,
        } => {
            assert_eq!(box_id, &rec.id);
            assert_eq!(applied, &policy.network);
        }
        other => panic!("second command must be ApplyNetworkPolicy: {other:?}"),
    }

    let blob = api
        .store()
        .credential(&rec.id)
        .unwrap()
        .expect("credential stored");
    let decrypted = String::from_utf8(unprotect_secret(&blob).unwrap()).unwrap();
    assert_eq!(&decrypted, password);

    let ev = events.try_recv().unwrap();
    assert!(matches!(ev.kind, EventKind::BoxCreated { box_id, .. } if box_id == rec.id));
    assert!(events.try_recv().is_err());
    assert_eq!(api.store().list().unwrap(), vec![rec]);
}

#[test]
fn create_box_rolls_back_when_provision_rejected() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    fake.set_fail_provision(true);
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let events = api.subscribe();

    let err = api.create_box("A", &Policy::default()).unwrap_err();
    assert!(matches!(err, IsoboxError::Helper(_)), "{err:?}");
    assert!(api.store().list().unwrap().is_empty());
    let boxes = api.store().layout().boxes_dir();
    assert!(!boxes.exists() || std::fs::read_dir(&boxes).unwrap().next().is_none());
    assert!(events.try_recv().is_err());
}

#[test]
fn create_box_rolls_back_when_network_policy_fails() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    fake.set_fail_network(true);
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));

    let err = api.create_box("A", &Policy::default()).unwrap_err();
    assert!(matches!(err, IsoboxError::Helper(_)), "{err:?}");
    assert!(api.store().list().unwrap().is_empty());
    let cmds = fake.commands();
    assert_eq!(
        cmds.len(),
        1,
        "create_box failure must not need a second helper invocation: {cmds:?}"
    );
    let HelperCommand::Batch { commands } = &cmds[0] else {
        panic!("create_box must send a batch: {:?}", cmds[0]);
    };
    assert!(matches!(commands[0], HelperCommand::ProvisionBox { .. }));
    assert!(matches!(
        commands[1],
        HelperCommand::ApplyNetworkPolicy { .. }
    ));
}

#[test]
fn create_box_invalid_input_does_not_call_helper() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));

    let err = api.create_box("", &Policy::default()).unwrap_err();
    assert!(matches!(err, IsoboxError::Store(_)));

    let bad_policy = Policy {
        mappings: vec![Mapping {
            host_path: PathBuf::from(r"relative"),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    let err = api.create_box("A", &bad_policy).unwrap_err();
    assert!(matches!(err, IsoboxError::Store(_)));
    assert!(fake.commands().is_empty());
}

#[test]
fn save_policy_applies_network_and_emits_event() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let rec = api.create_box("A", &Policy::default()).unwrap();
    fake.clear();
    let events = api.subscribe();

    let new_policy = with_network(NetworkPolicy {
        mode: NetworkMode::DenyAll,
        cidrs: vec![],
        domains: Vec::new(),
        inbound: Default::default(),
    });
    api.save_policy(&rec.id, &new_policy).unwrap();

    let cmds = fake.commands();
    assert_eq!(cmds.len(), 1);
    assert!(matches!(
        &cmds[0],
        HelperCommand::ApplyNetworkPolicy { box_id, policy }
            if box_id == &rec.id && policy.mode == NetworkMode::DenyAll
    ));
    assert_eq!(api.store().get(&rec.id).unwrap().policy, new_policy);
    let ev = events.try_recv().unwrap();
    assert!(matches!(ev.kind, EventKind::PolicyChanged { box_id } if box_id == rec.id));
}

#[test]
fn save_policy_rolls_back_on_helper_failure() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let rec = api.create_box("A", &Policy::default()).unwrap();
    let events = api.subscribe();

    fake.set_fail_network(true);
    let new_policy = with_network(NetworkPolicy {
        mode: NetworkMode::DenyAll,
        cidrs: vec![],
        domains: Vec::new(),
        inbound: Default::default(),
    });
    let err = api.save_policy(&rec.id, &new_policy).unwrap_err();
    assert!(matches!(err, IsoboxError::Helper(_)), "{err:?}");
    assert_eq!(api.store().get(&rec.id).unwrap().policy, Policy::default());
    assert!(events.try_recv().is_err());
}

#[test]
fn save_policy_while_session_locked_persists_without_helper_call() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let rec = api.create_box("A", &Policy::default()).unwrap();
    fake.clear();
    let events = api.subscribe();
    let lock = BoxLock::acquire(api.store().layout(), &rec.id).unwrap();

    let new_policy = with_network(NetworkPolicy {
        mode: NetworkMode::DenyAll,
        cidrs: vec![],
        domains: Vec::new(),
        inbound: Default::default(),
    });
    api.save_policy(&rec.id, &new_policy).unwrap();
    assert!(fake.commands().is_empty());
    assert_eq!(api.store().get(&rec.id).unwrap().policy, new_policy);
    let ev = events.try_recv().unwrap();
    assert!(matches!(ev.kind, EventKind::PolicyChanged { .. }));
    drop(lock);
}

#[test]
fn delete_box_revokes_mappings_and_deletes() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let policy = Policy {
        mappings: vec![Mapping {
            host_path: PathBuf::from(r"C:\Data\Input"),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    let rec = api.create_box("A", &policy).unwrap();
    fake.clear();
    let events = api.subscribe();

    api.delete_box(&rec.id).unwrap();
    let cmds = fake.commands();
    assert_eq!(
        cmds.len(),
        1,
        "delete_box must use one helper invocation: {cmds:?}"
    );
    assert!(matches!(
        &cmds[0],
        HelperCommand::DeleteBox { box_id, revoke_paths, .. }
            if box_id == &rec.id
                && revoke_paths == &vec![PathBuf::from(r"C:\Data\Input")]
    ));
    assert!(matches!(
        api.store().get(&rec.id),
        Err(StoreError::NotFound(_))
    ));
    let ev = events.try_recv().unwrap();
    assert!(matches!(ev.kind, EventKind::BoxDeleted { box_id } if box_id == rec.id));
}

#[test]
fn delete_box_with_active_session_errors() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let rec = api.create_box("A", &Policy::default()).unwrap();
    fake.clear();

    let lock = BoxLock::acquire(api.store().layout(), &rec.id).unwrap();
    let err = api.delete_box(&rec.id).unwrap_err();
    assert!(matches!(err, IsoboxError::SessionActive(_)));
    assert!(fake.commands().is_empty());
    drop(lock);

    api.delete_box(&rec.id).unwrap();
}

#[test]
fn snapshots_through_api_emit_events() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let rec = api.create_box("A", &Policy::default()).unwrap();
    std::fs::write(
        api.store().layout().profile_dir(&rec.id).join("f.txt"),
        "v1",
    )
    .unwrap();
    let events = api.subscribe();

    api.create_snapshot(&rec.id, "s1").unwrap();
    assert_eq!(api.list_snapshots(&rec.id).unwrap(), vec!["s1".to_string()]);
    assert!(matches!(
        events.try_recv().unwrap().kind,
        EventKind::SnapshotCreated { name, .. } if name == "s1"
    ));

    api.restore_snapshot(&rec.id, "s1").unwrap();
    assert!(matches!(
        events.try_recv().unwrap().kind,
        EventKind::BoxRestored { snapshot: Some(name), .. } if name == "s1"
    ));

    api.reset_data(&rec.id).unwrap();
    assert!(matches!(
        events.try_recv().unwrap().kind,
        EventKind::BoxRestored { snapshot: None, .. }
    ));

    api.delete_snapshot(&rec.id, "s1").unwrap();
    assert!(matches!(
        events.try_recv().unwrap().kind,
        EventKind::SnapshotDeleted { name, .. } if name == "s1"
    ));
}

#[test]
fn snapshot_mutations_require_no_active_session() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let rec = api.create_box("A", &Policy::default()).unwrap();
    let lock = BoxLock::acquire(api.store().layout(), &rec.id).unwrap();

    for result in [
        api.create_snapshot(&rec.id, "s1"),
        api.restore_snapshot(&rec.id, "s1"),
        api.reset_data(&rec.id),
    ] {
        assert!(
            matches!(result, Err(IsoboxError::SessionActive(_))),
            "{result:?}"
        );
    }
    drop(lock);
}

#[test]
fn delete_snapshot_requires_no_active_session() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake));
    let rec = api.create_box("A", &Policy::default()).unwrap();
    api.create_snapshot(&rec.id, "s1").unwrap();

    let lock = BoxLock::acquire(api.store().layout(), &rec.id).unwrap();
    assert!(matches!(
        api.delete_snapshot(&rec.id, "s1"),
        Err(IsoboxError::SessionActive(_))
    ));
    drop(lock);

    api.delete_snapshot(&rec.id, "s1").unwrap();
    assert!(api.list_snapshots(&rec.id).unwrap().is_empty());
}

#[test]
fn export_through_api() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let rec = api.create_box("A", &Policy::default()).unwrap();
    std::fs::write(
        api.store().layout().profile_dir(&rec.id).join("a.txt"),
        "hello",
    )
    .unwrap();

    let dest = tmp.0.join("out.txt");
    api.export(&rec.id, Path::new("a.txt"), &dest).unwrap();
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "hello");

    let err = api
        .export(&rec.id, Path::new("missing.txt"), &tmp.0.join("x.txt"))
        .unwrap_err();
    assert!(matches!(err, IsoboxError::Snapshot(_)), "{err:?}");
}

#[test]
fn export_is_allowed_while_box_is_locked() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake));
    let rec = api.create_box("A", &Policy::default()).unwrap();
    std::fs::write(
        api.store().layout().profile_dir(&rec.id).join("a.txt"),
        "hello",
    )
    .unwrap();
    let dest = tmp.0.join("out.txt");

    let lock = BoxLock::acquire(api.store().layout(), &rec.id).unwrap();
    api.export(&rec.id, Path::new("a.txt"), &dest).unwrap();
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "hello");
    drop(lock);
}

#[test]
fn start_session_rejects_relative_exe_and_missing_box() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));

    let missing = BoxId::parse("ibx_0123456789ab").unwrap();
    let abs = StartSpec::new(r"C:\Windows\System32\cmd.exe");
    assert!(matches!(
        api.start_session(&missing, &abs),
        Err(IsoboxError::Store(_))
    ));

    let rec = api.create_box("A", &Policy::default()).unwrap();
    fake.clear();
    let events = api.subscribe();
    let rel = StartSpec::new(r"cmd.exe");
    assert!(matches!(
        api.start_session(&rec.id, &rel),
        Err(IsoboxError::InvalidStart(_))
    ));
    assert!(fake.commands().is_empty());
    assert!(BoxLock::acquire(api.store().layout(), &rec.id).is_ok());
    assert!(events.try_recv().is_err());
}

#[test]
fn start_session_grants_mappings_then_fails_cleanly_on_logon() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let policy = Policy {
        mappings: vec![Mapping {
            host_path: PathBuf::from(r"C:\Data\Input"),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    let rec = api.create_box("A", &policy).unwrap();
    fake.clear();

    // The fake box has no real Windows account, so the logon must fail and
    // release the box lock.
    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe");
    let err = api.start_session(&rec.id, &spec).unwrap_err();
    assert!(matches!(err, IsoboxError::Platform(_)), "{err:?}");

    let cmds = fake.commands();
    assert_eq!(
        cmds.len(),
        1,
        "start_session must use one helper invocation: {cmds:?}"
    );
    let HelperCommand::Batch { commands } = &cmds[0] else {
        panic!("start_session must send a batch: {:?}", cmds[0]);
    };
    assert_eq!(commands.len(), 3, "{commands:?}");
    assert!(matches!(
        &commands[0],
        HelperCommand::GrantMapping { host_path, .. }
            if host_path == &PathBuf::from(r"C:\Data\Input")
    ));
    assert!(matches!(
        &commands[1],
        HelperCommand::GrantMapping { host_path, .. }
            if host_path == &PathBuf::from(r"C:\Windows\System32")
    ));
    assert!(matches!(
        &commands[2],
        HelperCommand::ApplyNetworkPolicy { .. }
    ));
    let lock = BoxLock::acquire(api.store().layout(), &rec.id).unwrap();
    drop(lock);
}

#[test]
fn start_session_blocked_when_locked() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let rec = api.create_box("A", &Policy::default()).unwrap();
    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe");

    let lock = BoxLock::acquire(api.store().layout(), &rec.id).unwrap();
    assert!(matches!(
        api.start_session(&rec.id, &spec),
        Err(IsoboxError::SessionActive(_))
    ));
    drop(lock);
}

#[test]
fn new_constructor_uses_host_exe_directory() {
    let tmp = TempRoot::new();
    let api = Isobox::new(&tmp.0).unwrap();
    assert!(api.store().list().unwrap().is_empty());
}

#[test]
fn facade_lists_and_gets_boxes() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let a = api.create_box("A", &Policy::default()).unwrap();
    let b = api.create_box("B", &Policy::default()).unwrap();

    assert_eq!(api.get_box(&a.id).unwrap(), a);
    let listed = api.list_boxes().unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().any(|r| r.id == a.id));
    assert!(listed.iter().any(|r| r.id == b.id));
}

#[test]
fn open_default_uses_local_appdata_root() {
    let api = Isobox::open_default().unwrap();
    assert_eq!(
        api.store().layout().root(),
        isobox::Layout::default_root().unwrap()
    );
}

#[test]
fn start_session_records_grants_and_revokes_stale_ones() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let policy = Policy {
        mappings: vec![Mapping {
            host_path: PathBuf::from(r"C:\Data\Input"),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    let rec = api.create_box("A", &policy).unwrap();
    fake.clear();

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe");
    assert!(api.start_session(&rec.id, &spec).is_err());
    let grants = api.store().mapping_grants(&rec.id).unwrap();
    assert_eq!(grants.len(), 2, "{grants:?}");

    let new_policy = Policy {
        mappings: vec![Mapping {
            host_path: PathBuf::from(r"D:\Other"),
            access: MappingAccess::ReadWrite,
        }],
        ..Policy::default()
    };
    api.save_policy(&rec.id, &new_policy).unwrap();
    fake.clear();

    assert!(api.start_session(&rec.id, &spec).is_err());
    let cmds = fake.commands();
    assert_eq!(cmds.len(), 1, "{cmds:?}");
    let flat = flatten_commands(&cmds);
    assert!(
        flat.iter().any(|c| matches!(
            c,
            HelperCommand::RevokeMapping { host_path, .. }
                if host_path == &PathBuf::from(r"C:\Data\Input")
        )),
        "{flat:?}"
    );
    assert!(
        flat.iter().any(|c| matches!(
            c,
            HelperCommand::GrantMapping { host_path, .. }
                if host_path == &PathBuf::from(r"D:\Other")
        )),
        "{flat:?}"
    );
    assert!(
        !flat.iter().any(|c| matches!(
            c,
            HelperCommand::RevokeMapping { host_path, .. }
                if host_path == &PathBuf::from(r"C:\Windows\System32")
        )),
        "{flat:?}"
    );
    let grants = api.store().mapping_grants(&rec.id).unwrap();
    assert_eq!(grants.len(), 2, "{grants:?}");
    assert!(
        grants
            .iter()
            .any(|m| m.host_path.as_path() == Path::new(r"C:\Windows\System32"))
    );
    assert!(
        grants
            .iter()
            .any(|m| m.host_path.as_path() == Path::new(r"D:\Other"))
    );
}

#[test]
fn start_session_fails_when_stale_mapping_revocation_fails() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let old_path = PathBuf::from(r"C:\Data\Input");
    let new_path = PathBuf::from(r"D:\Other");
    let policy = Policy {
        mappings: vec![Mapping {
            host_path: old_path.clone(),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    let rec = api.create_box("A", &policy).unwrap();
    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe");
    assert!(api.start_session(&rec.id, &spec).is_err());

    let new_policy = Policy {
        mappings: vec![Mapping {
            host_path: new_path.clone(),
            access: MappingAccess::ReadWrite,
        }],
        ..Policy::default()
    };
    api.save_policy(&rec.id, &new_policy).unwrap();
    fake.clear();
    fake.set_fail_revoke(true);

    let err = api.start_session(&rec.id, &spec).unwrap_err();
    assert!(matches!(err, IsoboxError::Helper(_)), "{err:?}");
    let cmds = fake.commands();
    assert_eq!(
        cmds.len(),
        1,
        "start_session must use one helper invocation: {cmds:?}"
    );
    let flat = flatten_commands(&cmds);
    let revoke_idx = flat
        .iter()
        .position(|c| matches!(c, HelperCommand::RevokeMapping { host_path, .. } if host_path == &old_path))
        .unwrap_or_else(|| panic!("missing stale revoke: {flat:?}"));
    let grant_idx = flat
        .iter()
        .position(|c| matches!(c, HelperCommand::GrantMapping { host_path, .. } if host_path == &new_path))
        .unwrap_or_else(|| panic!("missing new grant: {flat:?}"));
    assert!(
        revoke_idx < grant_idx,
        "stale revoke must precede granting new mappings: {flat:?}"
    );
    let grants = api.store().mapping_grants(&rec.id).unwrap();
    assert!(
        grants.iter().any(|g| g.host_path == old_path),
        "failed revocation must keep the stale grant recorded for retry: {grants:?}"
    );
    assert!(
        grants.iter().any(|g| g.host_path == new_path),
        "attempted mappings must be tracked conservatively for cleanup: {grants:?}"
    );

    fake.set_fail_revoke(false);
    fake.clear();
    assert!(api.start_session(&rec.id, &spec).is_err());
    let grants = api.store().mapping_grants(&rec.id).unwrap();
    assert!(!grants.iter().any(|g| g.host_path == old_path));
    assert!(grants.iter().any(|g| g.host_path == new_path));
}

#[test]
fn delete_box_revokes_recorded_auto_mapping_grants() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let rec = api.create_box("A", &Policy::default()).unwrap();
    fake.clear();
    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe");
    assert!(api.start_session(&rec.id, &spec).is_err());
    fake.clear();

    api.delete_box(&rec.id).unwrap();
    let cmds = fake.commands();
    assert_eq!(cmds.len(), 1, "{cmds:?}");
    assert!(
        matches!(
            &cmds[0],
            HelperCommand::DeleteBox { revoke_paths, .. }
                if revoke_paths.iter().any(|p| p == Path::new(r"C:\Windows\System32"))
        ),
        "{cmds:?}"
    );
}

#[test]
fn start_session_grants_registry_mappings_and_revokes_stale_ones() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let key_a = r"HKLM\SOFTWARE\IsBoxTest\A";
    let key_b = r"HKLM\SOFTWARE\IsBoxTest\B";
    let registry_policy = |entries: Vec<(&str, MappingAccess)>| Policy {
        registry_mappings: entries
            .into_iter()
            .map(|(key, access)| RegistryMapping {
                key: key.to_string(),
                access,
            })
            .collect(),
        ..Policy::default()
    };
    let rec = api
        .create_box(
            "A",
            &registry_policy(vec![(key_a, MappingAccess::ReadWrite)]),
        )
        .unwrap();
    fake.clear();
    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe");
    assert!(api.start_session(&rec.id, &spec).is_err());

    let cmds = fake.commands();
    assert_eq!(cmds.len(), 1, "{cmds:?}");
    let flat = flatten_commands(&cmds);
    assert!(
        flat.iter().any(|c| matches!(
            c,
            HelperCommand::GrantRegistryMapping { key, access, .. }
                if key == key_a && *access == MappingAccess::ReadWrite
        )),
        "{flat:?}"
    );
    assert!(
        flat.iter()
            .any(|c| matches!(c, HelperCommand::ApplyNetworkPolicy { .. })),
        "{flat:?}"
    );
    assert_eq!(
        api.store().registry_grants(&rec.id).unwrap(),
        vec![RegistryMapping {
            key: key_a.to_string(),
            access: MappingAccess::ReadWrite,
        }]
    );

    api.save_policy(
        &rec.id,
        &registry_policy(vec![(key_b, MappingAccess::ReadOnly)]),
    )
    .unwrap();
    fake.clear();
    assert!(api.start_session(&rec.id, &spec).is_err());
    let flat = flatten_commands(&fake.commands());
    let revoke_idx = flat
        .iter()
        .position(|c| matches!(c, HelperCommand::RevokeRegistryMapping { key, .. } if key == key_a))
        .unwrap_or_else(|| panic!("missing stale registry revoke: {flat:?}"));
    let grant_idx = flat
        .iter()
        .position(|c| {
            matches!(
                c,
                HelperCommand::GrantRegistryMapping { key, access, .. }
                    if key == key_b && *access == MappingAccess::ReadOnly
            )
        })
        .unwrap_or_else(|| panic!("missing registry grant: {flat:?}"));
    assert!(
        revoke_idx < grant_idx,
        "stale registry revoke must precede new grant: {flat:?}"
    );
    assert_eq!(
        api.store().registry_grants(&rec.id).unwrap(),
        vec![RegistryMapping {
            key: key_b.to_string(),
            access: MappingAccess::ReadOnly,
        }]
    );
}

#[test]
fn start_session_tracks_registry_grants_after_failed_batch() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let key = r"HKLM\SOFTWARE\IsBoxTest\Tracked";
    let policy = Policy {
        registry_mappings: vec![RegistryMapping {
            key: key.to_string(),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    let rec = api.create_box("A", &policy).unwrap();
    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe");

    fake.set_fail_network(true);
    assert!(api.start_session(&rec.id, &spec).is_err());
    assert_eq!(
        api.store().registry_grants(&rec.id).unwrap(),
        vec![RegistryMapping {
            key: key.to_string(),
            access: MappingAccess::ReadOnly,
        }],
        "a partially applied batch must keep registry grants recorded for cleanup"
    );

    fake.set_fail_network(false);
    fake.clear();
    assert!(api.start_session(&rec.id, &spec).is_err());
    let flat = flatten_commands(&fake.commands());
    assert!(
        flat.iter().any(|c| matches!(
            c,
            HelperCommand::GrantRegistryMapping { key: k, .. } if k == key
        )),
        "{flat:?}"
    );
}

#[test]
fn delete_box_revokes_policy_and_recorded_registry_mappings() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let recorded_key = r"HKLM\SOFTWARE\IsBoxTest\Recorded";
    let alias_key = r"HKEY_LOCAL_MACHINE\software\isboxtest\recorded";
    let other_key = r"HKLM\SOFTWARE\IsBoxTest\Other";
    let policy = Policy {
        registry_mappings: vec![RegistryMapping {
            key: recorded_key.to_string(),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    let rec = api.create_box("A", &policy).unwrap();
    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe");
    assert!(api.start_session(&rec.id, &spec).is_err());

    api.save_policy(
        &rec.id,
        &Policy {
            registry_mappings: vec![
                RegistryMapping {
                    key: alias_key.to_string(),
                    access: MappingAccess::ReadOnly,
                },
                RegistryMapping {
                    key: other_key.to_string(),
                    access: MappingAccess::ReadWrite,
                },
            ],
            ..Policy::default()
        },
    )
    .unwrap();
    fake.clear();

    api.delete_box(&rec.id).unwrap();
    let cmds = fake.commands();
    assert_eq!(cmds.len(), 1, "{cmds:?}");
    let HelperCommand::DeleteBox {
        revoke_registry_keys,
        ..
    } = &cmds[0]
    else {
        panic!("expected DeleteBox, got {:?}", cmds[0]);
    };
    assert_eq!(
        revoke_registry_keys.len(),
        2,
        "alias/case duplicate must be collapsed: {revoke_registry_keys:?}"
    );
    assert!(
        revoke_registry_keys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(alias_key)),
        "{revoke_registry_keys:?}"
    );
    assert!(
        revoke_registry_keys.iter().any(|k| k == other_key),
        "{revoke_registry_keys:?}"
    );
}

#[test]
fn start_session_applies_and_clears_virtualization_policy() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let policy = Policy {
        mappings: vec![Mapping {
            host_path: PathBuf::from(r"C:\Data\Input"),
            access: MappingAccess::ReadOnly,
        }],
        registry_mappings: vec![RegistryMapping {
            key: r"HKLM\SOFTWARE\IsBoxTest\One".to_string(),
            access: MappingAccess::ReadWrite,
        }],
        virtualization: VirtualizationPolicy {
            files: true,
            ..VirtualizationPolicy::default()
        },
        ..Policy::default()
    };
    let rec = api.create_box("V", &policy).unwrap();
    let layout = api.store().layout();
    fake.clear();
    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe");

    assert!(api.start_session(&rec.id, &spec).is_err());
    let flat = flatten_commands(&fake.commands());
    let applied = flat
        .iter()
        .find_map(|c| match c {
            HelperCommand::ApplyVirtualizationPolicy {
                box_dir,
                profile_dir,
                policy,
                mappings,
                registry_mappings,
                ..
            } => Some((box_dir, profile_dir, policy, mappings, registry_mappings)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("virtualization command missing: {flat:?}"));
    assert_eq!(applied.0, &layout.box_dir(&rec.id));
    assert_eq!(applied.1, &layout.profile_dir(&rec.id));
    assert!(applied.2.files);
    assert!(
        applied
            .3
            .iter()
            .any(|m| m.host_path == Path::new(r"C:\Data\Input")),
        "{:?}",
        applied.3
    );
    assert!(
        applied
            .3
            .iter()
            .any(|m| m.host_path == Path::new(r"C:\Windows\System32")),
        "{:?}",
        applied.3
    );
    assert!(
        applied.4.iter().any(|m| {
            m.key == r"HKLM\SOFTWARE\IsBoxTest\One" && m.access == MappingAccess::ReadWrite
        }),
        "{:?}",
        applied.4
    );
    assert!(api.store().virtualization_active(&rec.id).unwrap());

    api.save_policy(&rec.id, &Policy::default()).unwrap();
    fake.clear();
    assert!(api.start_session(&rec.id, &spec).is_err());
    let flat = flatten_commands(&fake.commands());
    assert!(
        flat.iter().any(|c| matches!(
            c,
            HelperCommand::ApplyVirtualizationPolicy { policy, .. } if !policy.files
        )),
        "{flat:?}"
    );
    assert!(!api.store().virtualization_active(&rec.id).unwrap());

    fake.clear();
    assert!(api.start_session(&rec.id, &spec).is_err());
    let flat = flatten_commands(&fake.commands());
    assert!(
        !flat
            .iter()
            .any(|c| matches!(c, HelperCommand::ApplyVirtualizationPolicy { .. })),
        "default boxes must not send virtualization commands: {flat:?}"
    );
}

#[test]
fn start_session_fails_closed_when_virtualization_apply_fails() {
    let tmp = TempRoot::new();
    let fake = FakeHelper::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(fake.clone()));
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            ..VirtualizationPolicy::default()
        },
        ..Policy::default()
    };
    let rec = api.create_box("V", &policy).unwrap();
    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe");

    fake.set_fail_virtualization(true);
    fake.clear();
    let err = api.start_session(&rec.id, &spec).unwrap_err();
    assert!(matches!(err, IsoboxError::Helper(_)), "{err:?}");
    assert!(
        api.store().virtualization_active(&rec.id).unwrap(),
        "failed apply must be tracked conservatively for cleanup"
    );

    api.save_policy(&rec.id, &Policy::default()).unwrap();
    fake.clear();
    let err = api.start_session(&rec.id, &spec).unwrap_err();
    assert!(matches!(err, IsoboxError::Helper(_)), "{err:?}");
    assert!(
        api.store().virtualization_active(&rec.id).unwrap(),
        "failed disable must keep virtualization tracked as possibly active"
    );

    fake.set_fail_virtualization(false);
    fake.clear();
    assert!(api.start_session(&rec.id, &spec).is_err());
    assert!(!api.store().virtualization_active(&rec.id).unwrap());
}
