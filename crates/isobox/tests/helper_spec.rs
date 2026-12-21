use isobox::{
    BoxId, Mapping, MappingAccess, NetworkMode, NetworkPolicy, VirtualizationPolicy,
    helper::{
        HELPER_FILE_NAME, HELPER_PROTOCOL_VERSION, HelperCommand, HelperPathError,
        HelperProtocolError, HelperRequest, HelperResponse, is_valid_nonce, resolve_helper_path,
    },
};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

fn box_id() -> BoxId {
    BoxId::parse("ibx_0123456789ab").unwrap()
}

#[test]
fn resolve_helper_path_uses_env_override_when_set() {
    let p = resolve_helper_path(
        Some(OsStr::new(r"D:\tools\isobox-helper.exe")),
        Path::new(r"C:\Apps\ui.exe"),
    )
    .unwrap();
    assert_eq!(p, PathBuf::from(r"D:\tools\isobox-helper.exe"));
}

#[test]
fn empty_env_override_falls_back_to_host_directory() {
    let p = resolve_helper_path(Some(OsStr::new("")), Path::new(r"C:\Apps\ui.exe")).unwrap();
    assert_eq!(p, PathBuf::from(r"C:\Apps").join(HELPER_FILE_NAME));
}

#[test]
fn resolve_helper_path_falls_back_to_host_exe_directory() {
    let p = resolve_helper_path(None, Path::new(r"C:\Apps\ui.exe")).unwrap();
    assert_eq!(p, PathBuf::from(r"C:\Apps\isobox-helper.exe"));
}

#[test]
fn resolve_helper_path_rejects_relative_env_override() {
    let err = resolve_helper_path(
        Some(OsStr::new(r"tools\isobox-helper.exe")),
        Path::new(r"C:\Apps\ui.exe"),
    )
    .unwrap_err();
    assert!(matches!(err, HelperPathError::EnvNotAbsolute(_)));
}

#[test]
fn resolve_helper_path_rejects_relative_host_exe() {
    let err = resolve_helper_path(None, Path::new("ui.exe")).unwrap_err();
    assert!(matches!(err, HelperPathError::HostExeNotAbsolute(_)));
}

#[test]
fn nonce_validation() {
    assert!(is_valid_nonce(NONCE));
    assert!(!is_valid_nonce(""));
    assert!(!is_valid_nonce(&NONCE[..31]));
    assert!(!is_valid_nonce(&format!("{NONCE}0")));
    assert!(!is_valid_nonce("0123456789ABCDEF0123456789abcdef"));
    assert!(!is_valid_nonce("0123456789abcdef0123456789abcdeg"));
}

#[test]
fn request_roundtrips_through_line() {
    let command = HelperCommand::GrantMapping {
        box_id: box_id(),
        host_path: PathBuf::from(r"C:\Data\Input"),
        access: MappingAccess::ReadOnly,
    };
    let req = HelperRequest::new(NONCE.to_string(), command);
    assert_eq!(req.v, HELPER_PROTOCOL_VERSION);
    let line = req.to_line().unwrap();
    assert!(line.ends_with('\n'));
    assert_eq!(HelperRequest::from_line(&line).unwrap(), req);
}

#[test]
fn all_commands_roundtrip() {
    let commands = vec![
        HelperCommand::ProvisionBox {
            box_id: box_id(),
            password: "secret-password".to_string(),
            profile_dir: PathBuf::from(r"C:\isobox-root\boxes\ibx_0123456789ab\profile"),
        },
        HelperCommand::GrantMapping {
            box_id: box_id(),
            host_path: PathBuf::from(r"C:\Data\Input"),
            access: MappingAccess::ReadWrite,
        },
        HelperCommand::RevokeMapping {
            box_id: box_id(),
            host_path: PathBuf::from(r"C:\Data\Input"),
        },
        HelperCommand::ApplyNetworkPolicy {
            box_id: box_id(),
            policy: NetworkPolicy {
                mode: NetworkMode::DenyAll,
                cidrs: vec![],
                domains: Vec::new(),
                inbound: Default::default(),
            },
        },
        HelperCommand::DeleteBox {
            box_id: box_id(),
            box_dir: PathBuf::from(r"C:\isobox-root\boxes\ibx_0123456789ab"),
            revoke_paths: vec![PathBuf::from(r"C:\Data\Input")],
            revoke_registry_keys: vec![r"HKLM\SOFTWARE\IsBoxTest\One".to_string()],
        },
        HelperCommand::Batch {
            commands: vec![
                HelperCommand::ApplyNetworkPolicy {
                    box_id: box_id(),
                    policy: NetworkPolicy::default(),
                },
                HelperCommand::RevokeMapping {
                    box_id: box_id(),
                    host_path: PathBuf::from(r"C:\Data\Input"),
                },
            ],
        },
    ];
    for command in commands {
        let req = HelperRequest::new(NONCE.to_string(), command);
        let line = req.to_line().unwrap();
        assert_eq!(HelperRequest::from_line(&line).unwrap(), req);
    }
}

#[test]
fn request_rejects_unsupported_version() {
    let json = format!(
        r#"{{"v":999,"nonce":"{NONCE}","command":{{"cmd":"revoke-mapping","box_id":"ibx_0123456789ab","host_path":"C:\\Data"}}}}"#
    );
    assert!(matches!(
        HelperRequest::from_line(&json),
        Err(HelperProtocolError::UnsupportedVersion(999))
    ));
}

#[test]
fn request_rejects_invalid_nonce_and_unknown_command() {
    let bad_nonce = r#"{"v":1,"nonce":"xyz","command":{"cmd":"revoke-mapping","box_id":"ibx_0123456789ab","host_path":"C:\\Data"}}"#;
    assert!(matches!(
        HelperRequest::from_line(bad_nonce),
        Err(HelperProtocolError::InvalidNonce)
    ));

    let unknown = format!(r#"{{"v":1,"nonce":"{NONCE}","command":{{"cmd":"rm-rf"}}}}"#);
    assert!(matches!(
        HelperRequest::from_line(&unknown),
        Err(HelperProtocolError::Json(_))
    ));
}

#[test]
fn response_roundtrips_and_checks_nonce() {
    let ok = HelperResponse::ok(NONCE);
    let line = ok.to_line().unwrap();
    assert_eq!(HelperResponse::from_line(&line, NONCE).unwrap(), ok);

    let err = HelperResponse::err(NONCE, "access denied");
    let line = err.to_line().unwrap();
    assert_eq!(HelperResponse::from_line(&line, NONCE).unwrap(), err);

    assert!(matches!(
        HelperResponse::from_line(&line, "ffffffffffffffffffffffffffffffff"),
        Err(HelperProtocolError::NonceMismatch)
    ));
}

#[test]
fn debug_redacts_password() {
    let cmd = HelperCommand::ProvisionBox {
        box_id: box_id(),
        password: "super-secret".to_string(),
        profile_dir: PathBuf::from(r"C:\p"),
    };
    let dbg = format!("{cmd:?}");
    assert!(!dbg.contains("super-secret"), "{dbg}");
    assert!(dbg.contains("redacted"), "{dbg}");
}

#[test]
fn batch_debug_redacts_nested_password() {
    let cmd = HelperCommand::Batch {
        commands: vec![HelperCommand::ProvisionBox {
            box_id: box_id(),
            password: "nested-secret".to_string(),
            profile_dir: PathBuf::from(r"C:\p"),
        }],
    };
    let dbg = format!("{cmd:?}");
    assert!(!dbg.contains("nested-secret"), "{dbg}");
    assert!(dbg.contains("redacted"), "{dbg}");
}

#[test]
fn registry_mapping_commands_roundtrip() {
    let commands = vec![
        HelperCommand::GrantRegistryMapping {
            box_id: box_id(),
            key: r"HKLM\SOFTWARE\IsBoxTest\One".to_string(),
            access: MappingAccess::ReadWrite,
        },
        HelperCommand::RevokeRegistryMapping {
            box_id: box_id(),
            key: r"HKLM\SOFTWARE\IsBoxTest\One".to_string(),
        },
        HelperCommand::DeleteBox {
            box_id: box_id(),
            box_dir: PathBuf::from(r"C:\isobox-root\boxes\ibx_0123456789ab"),
            revoke_paths: Vec::new(),
            revoke_registry_keys: vec![r"HKLM\SOFTWARE\IsBoxTest\One".to_string()],
        },
    ];
    for command in commands {
        let req = HelperRequest::new(NONCE.to_string(), command);
        let line = req.to_line().unwrap();
        assert_eq!(HelperRequest::from_line(&line).unwrap(), req);
    }
}

#[test]
fn virtualization_policy_command_roundtrip() {
    let command = HelperCommand::ApplyVirtualizationPolicy {
        box_id: box_id(),
        box_dir: PathBuf::from(r"C:\isobox-root\boxes\ibx_0123456789ab"),
        profile_dir: PathBuf::from(r"C:\isobox-root\boxes\ibx_0123456789ab\profile"),
        policy: VirtualizationPolicy {
            files: true,
            ..VirtualizationPolicy::default()
        },
        mappings: vec![Mapping {
            host_path: PathBuf::from(r"C:\Data\Input"),
            access: MappingAccess::ReadOnly,
        }],
        registry_mappings: vec![isobox::RegistryMapping {
            key: r"HKLM\SOFTWARE\IsBoxTest\One".to_string(),
            access: MappingAccess::ReadOnly,
        }],
    };
    let req = HelperRequest::new(NONCE.to_string(), command);
    let line = req.to_line().unwrap();
    assert_eq!(HelperRequest::from_line(&line).unwrap(), req);
}
