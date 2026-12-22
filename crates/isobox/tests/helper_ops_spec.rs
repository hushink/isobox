use isobox::MappingAccess;
use isobox::helper::HelperCommand;
use isobox::helper_ops::{
    acl_grant_sid, acl_revoke_sid, execute, prepare_virtual_store, registry_acl_grant_sid,
    registry_acl_revoke_sid, registry_sid_has_ace, sid_has_ace,
};
use isobox::{BoxId, NetworkMode, NetworkPolicy};
use std::path::{Path, PathBuf};

const FAKE_SID: &str = "S-1-5-21-1-2-3-1001";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn acl_grant_and_revoke_on_owned_file() {
    let tmp = TempDir::new();
    let file = tmp.0.join("data.txt");
    std::fs::write(&file, "x").unwrap();

    assert!(!sid_has_ace(&file, FAKE_SID).unwrap());
    acl_grant_sid(&file, FAKE_SID, MappingAccess::ReadOnly).unwrap();
    assert!(sid_has_ace(&file, FAKE_SID).unwrap());
    acl_grant_sid(&file, FAKE_SID, MappingAccess::ReadWrite).unwrap();
    assert!(sid_has_ace(&file, FAKE_SID).unwrap());
    acl_revoke_sid(&file, FAKE_SID).unwrap();
    assert!(!sid_has_ace(&file, FAKE_SID).unwrap());
    acl_revoke_sid(&file, FAKE_SID).unwrap();
}

#[test]
fn prepare_virtual_store_creates_dir_with_inherited_sandbox_access() {
    let tmp = TempDir::new();
    let box_dir = tmp.0.join("box");
    std::fs::create_dir_all(&box_dir).unwrap();

    let virtual_dir = prepare_virtual_store(&box_dir, FAKE_SID).unwrap();
    assert_eq!(virtual_dir, box_dir.join("virtual"));
    assert!(virtual_dir.is_dir());
    assert!(sid_has_ace(&virtual_dir, FAKE_SID).unwrap());

    let file = virtual_dir.join("probe.txt");
    std::fs::write(&file, "x").unwrap();
    assert!(
        sid_has_ace(&file, FAKE_SID).unwrap(),
        "new virtual files must inherit sandbox access"
    );
    let sub = virtual_dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    assert!(
        sid_has_ace(&sub, FAKE_SID).unwrap(),
        "new virtual dirs must inherit sandbox access"
    );

    // Idempotent on repeat apply.
    assert_eq!(
        prepare_virtual_store(&box_dir, FAKE_SID).unwrap(),
        virtual_dir
    );
    assert!(sid_has_ace(&virtual_dir, FAKE_SID).unwrap());
}

#[test]
fn prepare_virtual_store_rejects_non_directory_target() {
    let tmp = TempDir::new();
    let box_dir = tmp.0.join("box");
    std::fs::create_dir_all(&box_dir).unwrap();
    std::fs::write(box_dir.join("virtual"), "not a dir").unwrap();
    assert!(prepare_virtual_store(&box_dir, FAKE_SID).is_err());
}

#[test]
fn acl_grant_rejects_invalid_sid_and_missing_path() {
    let tmp = TempDir::new();
    let file = tmp.0.join("data.txt");
    std::fs::write(&file, "x").unwrap();
    assert!(acl_grant_sid(&file, "not-a-sid", MappingAccess::ReadOnly).is_err());
    assert!(acl_revoke_sid(&file, "not-a-sid").is_err());
    assert!(sid_has_ace(&file, "not-a-sid").is_err());

    let missing = Path::new(r"C:\definitely-missing-isobox-test\file.txt");
    assert!(acl_grant_sid(missing, FAKE_SID, MappingAccess::ReadOnly).is_err());
}

#[test]
fn grant_succeeds_when_users_already_have_read_access() {
    let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
    if cmd.is_file() {
        // System directories are TrustedInstaller-owned; Users already has RX,
        // so the grant must succeed without touching the DACL.
        acl_grant_sid(cmd, FAKE_SID, MappingAccess::ReadOnly).unwrap();
    }
}

#[test]
fn revoke_without_explicit_ace_is_noop_on_protected_path() {
    let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
    if cmd.is_file() {
        // No explicit ACE for the fake SID; revocation must not attempt to
        // rewrite a protected DACL and must succeed as a no-op.
        acl_revoke_sid(cmd, FAKE_SID).unwrap();
    }
}

#[test]
fn revoke_missing_path_is_noop() {
    let missing = Path::new(r"C:\definitely-missing-isobox-test\file.txt");
    acl_revoke_sid(missing, FAKE_SID).unwrap();
}

#[test]
fn registry_acl_rejects_invalid_keys_and_sids() {
    let missing = r"HKLM\SOFTWARE\isobox-definitely-missing-registry-key-test";
    assert!(registry_acl_grant_sid(missing, FAKE_SID, MappingAccess::ReadOnly).is_err());
    assert!(registry_acl_grant_sid(r"HKCU\Software\A", FAKE_SID, MappingAccess::ReadOnly).is_err());
    assert!(registry_acl_grant_sid(missing, "not-a-sid", MappingAccess::ReadOnly).is_err());
    assert!(registry_acl_revoke_sid(r"HKCU\Software\A", FAKE_SID).is_err());
    assert!(registry_acl_revoke_sid(missing, FAKE_SID).is_ok());
    assert!(registry_sid_has_ace(r"HKCU\Software\A", FAKE_SID).is_err());
    assert!(!registry_sid_has_ace(missing, FAKE_SID).unwrap());
}

#[test]
fn batch_executes_commands_and_rejects_empty_or_nested() {
    let allow_all = HelperCommand::ApplyNetworkPolicy {
        box_id: BoxId::parse("ibx_0123456789ab").unwrap(),
        policy: NetworkPolicy::default(),
    };
    assert!(
        execute(&HelperCommand::Batch {
            commands: vec![allow_all.clone()]
        })
        .is_ok()
    );
    assert!(
        execute(&HelperCommand::Batch {
            commands: Vec::new()
        })
        .is_err()
    );
    assert!(
        execute(&HelperCommand::Batch {
            commands: vec![HelperCommand::Batch {
                commands: vec![allow_all]
            }]
        })
        .is_err()
    );
}

#[test]
fn network_policy_allow_all_is_noop_and_non_admin_apply_is_rejected() {
    let id = BoxId::parse("ibx_0123456789ab").unwrap();
    let ok = HelperCommand::ApplyNetworkPolicy {
        box_id: id.clone(),
        policy: NetworkPolicy {
            mode: NetworkMode::AllowAll,
            cidrs: vec![],
            domains: Vec::new(),
            inbound: Default::default(),
        },
    };
    assert!(execute(&ok).is_ok());
    for mode in [NetworkMode::DenyAll, NetworkMode::AllowList] {
        let deny = HelperCommand::ApplyNetworkPolicy {
            box_id: id.clone(),
            policy: NetworkPolicy {
                mode,
                cidrs: vec!["10.0.0.0/8".parse().unwrap()],
                domains: Vec::new(),
                inbound: Default::default(),
            },
        };
        assert!(execute(&deny).is_err(), "{mode:?}");
    }
}
