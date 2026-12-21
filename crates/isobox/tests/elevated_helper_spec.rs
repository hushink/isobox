use isobox::elevated_helper::{ElevatedHelper, LaunchMode, check_helper_path_safe};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::{BoxId, NetworkMode, NetworkPolicy};
use std::path::PathBuf;

fn helper_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper"))
}

fn box_id() -> BoxId {
    BoxId::parse("ibx_0123456789ab").unwrap()
}

#[test]
fn direct_client_executes_allow_all_policy() {
    let client = ElevatedHelper::new(helper_bin(), LaunchMode::Direct);
    client
        .execute(HelperCommand::ApplyNetworkPolicy {
            box_id: box_id(),
            policy: NetworkPolicy::default(),
        })
        .unwrap();
}

#[test]
fn direct_client_surfaces_helper_rejection() {
    let client = ElevatedHelper::new(helper_bin(), LaunchMode::Direct);
    let err = client
        .execute(HelperCommand::ApplyNetworkPolicy {
            box_id: box_id(),
            policy: NetworkPolicy {
                mode: NetworkMode::DenyAll,
                cidrs: vec![],
                domains: Vec::new(),
                inbound: Default::default(),
            },
        })
        .unwrap_err();
    match err {
        HelperError::Rejected(msg) => {
            assert!(!msg.is_empty(), "rejection message must be non-empty")
        }
        other => panic!("expected Rejected, got {other:?}"),
    }
}

#[test]
fn missing_helper_reports_error() {
    let client = ElevatedHelper::new(
        PathBuf::from(r"C:\definitely-missing-isobox\isobox-helper.exe"),
        LaunchMode::Direct,
    );
    assert!(
        client
            .execute(HelperCommand::ApplyNetworkPolicy {
                box_id: box_id(),
                policy: NetworkPolicy::default(),
            })
            .is_err()
    );
}

#[test]
fn check_helper_path_rejects_user_writable_helper() {
    let dir = std::env::temp_dir().join(format!("isobox-test-{}", BoxId::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let helper = dir.join("isobox-helper.exe");
    std::fs::write(&helper, b"x").unwrap();
    let err = check_helper_path_safe(&helper).unwrap_err();
    assert!(matches!(err, HelperError::UnsafePath(_)), "{err:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_helper_path_accepts_protected_location_and_rejects_missing() {
    let notepad = PathBuf::from(r"C:\Windows\System32\notepad.exe");
    if notepad.is_file() {
        assert!(check_helper_path_safe(&notepad).is_ok());
    }
    let missing = PathBuf::from(r"C:\definitely-missing-isobox\isobox-helper.exe");
    assert!(check_helper_path_safe(&missing).is_err());
}
