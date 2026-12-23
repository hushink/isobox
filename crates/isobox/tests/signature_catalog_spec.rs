use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use isobox::signature::{SignatureStatus, verify_signature};

#[test]
fn catalog_signed_system_binary_is_valid() {
    let notepad = PathBuf::from(r"C:\Windows\System32\notepad.exe");
    assert!(notepad.is_file(), "notepad.exe must exist on Windows");
    let sig = verify_signature(&notepad).unwrap();
    assert_eq!(sig.status, SignatureStatus::Valid, "{sig:?}");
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
fn copied_unsigned_binary_is_not_catalog_signed() {
    let source = std::env::current_exe().unwrap();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let copy = std::env::temp_dir().join(format!(
        "isobox-unsigned-copy-{}-{nonce}.exe",
        std::process::id()
    ));
    std::fs::copy(&source, &copy).unwrap();
    let sig = verify_signature(&copy).unwrap();
    let _ = std::fs::remove_file(&copy);
    assert_eq!(sig.status, SignatureStatus::Unsigned, "{sig:?}");
    assert_eq!(sig.signer, None);
    assert!(sig.failure_code.is_some());
}
