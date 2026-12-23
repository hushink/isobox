use std::path::PathBuf;

use isobox::signature::{
    ProcessSignature, SignatureError, SignatureStatus, verify_process_signature, verify_signature,
};

#[test]
fn signed_system_binary_reports_valid_signer_and_issuer() {
    let signed = PathBuf::from(r"C:\Windows\System32\kernel32.dll");
    assert!(signed.is_file(), "kernel32.dll must exist on Windows");
    let sig = verify_signature(&signed).unwrap();
    assert_eq!(sig.path, signed);
    assert_eq!(sig.status, SignatureStatus::Valid);
    assert!(
        sig.signer
            .as_deref()
            .is_some_and(|s| s.to_lowercase().contains("microsoft")),
        "{:?}",
        sig.signer
    );
    assert!(sig.issuer.as_deref().is_some_and(|s| !s.is_empty()));
    assert_eq!(sig.failure_code, None);
    assert_eq!(sig.failure_reason, None);
}

#[test]
fn unsigned_current_process_reports_unsigned() {
    let exe = std::env::current_exe().unwrap();
    let sig = verify_signature(&exe).unwrap();
    assert_eq!(sig.status, SignatureStatus::Unsigned, "{sig:?}");
    assert_eq!(sig.signer, None);
    assert!(sig.failure_code.is_some());
    assert!(sig.failure_reason.is_some());

    let by_pid = verify_process_signature(std::process::id()).unwrap();
    assert_eq!(by_pid.status, SignatureStatus::Unsigned, "{by_pid:?}");
    assert_eq!(
        by_pid.path.file_name(),
        exe.file_name(),
        "{} vs {}",
        by_pid.path.display(),
        exe.display()
    );
}

#[test]
fn missing_file_and_directory_and_missing_pid_error() {
    let missing = std::env::temp_dir().join(format!(
        "isobox-sig-missing-{}.exe",
        isobox::BoxId::generate()
    ));
    assert!(matches!(
        verify_signature(&missing),
        Err(SignatureError::NotFound(path)) if path == missing
    ));
    let dir = std::env::temp_dir();
    assert!(matches!(
        verify_signature(&dir),
        Err(SignatureError::NotFile(path)) if path == dir
    ));
    let err = verify_process_signature(u32::MAX).unwrap_err();
    assert!(
        matches!(err, SignatureError::ProcessUnavailable(pid) if pid == u32::MAX),
        "{err:?}"
    );
}

#[test]
fn process_signature_models_serialize_as_ui_contract() {
    let sig = ProcessSignature {
        path: PathBuf::from(r"C:\Windows\System32\kernel32.dll"),
        status: SignatureStatus::Valid,
        signer: Some("Microsoft Windows".to_string()),
        issuer: Some("Microsoft Windows Production PCA 2011".to_string()),
        failure_code: None,
        failure_reason: None,
    };
    let value = serde_json::to_value(&sig).unwrap();
    assert_eq!(value["path"], r"C:\Windows\System32\kernel32.dll");
    assert_eq!(value["status"], "valid");
    assert_eq!(value["signer"], "Microsoft Windows");
    assert_eq!(value["issuer"], "Microsoft Windows Production PCA 2011");
    assert!(value["failure_code"].is_null());
    assert!(value["failure_reason"].is_null());

    let invalid = ProcessSignature {
        status: SignatureStatus::Invalid,
        failure_code: Some(0x8009_6010),
        failure_reason: Some("bad digest".to_string()),
        ..sig.clone()
    };
    let value = serde_json::to_value(&invalid).unwrap();
    assert_eq!(value["status"], "invalid");
    assert_eq!(value["failure_code"], 0x8009_6010u32);
    assert_eq!(value["failure_reason"], "bad digest");

    let parsed: ProcessSignature =
        serde_json::from_value(serde_json::to_value(&sig).unwrap()).unwrap();
    assert_eq!(parsed, sig);
}
