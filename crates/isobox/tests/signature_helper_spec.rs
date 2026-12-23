use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use isobox::api::Isobox;
use isobox::elevated_helper::{ElevatedHelper, LaunchMode};
use isobox::helper::{
    HelperClient, HelperCommand, HelperError, HelperResponse, VerifyProcessRequest,
};
use isobox::signature::{ProcessSignature, SignatureStatus};
use isobox::{BoxId, Policy};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("isobox-sighelper-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample_signature() -> ProcessSignature {
    ProcessSignature {
        path: PathBuf::from(r"C:\Windows\System32\cmd.exe"),
        status: SignatureStatus::Unsigned,
        signer: None,
        issuer: None,
        failure_code: Some(0x800b_0100),
        failure_reason: Some("no signature".to_string()),
    }
}

#[test]
fn verify_process_request_uses_stable_json() {
    let request = VerifyProcessRequest::new(NONCE.to_string(), 812);
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["v"], 1);
    assert_eq!(value["nonce"], NONCE);
    assert_eq!(value["pid"], 812);
    let line = request.to_line().unwrap();
    assert_eq!(VerifyProcessRequest::from_line(&line).unwrap(), request);
}

#[test]
fn verify_process_response_roundtrips_signature() {
    let response = HelperResponse::ok_with_signature(NONCE, sample_signature());
    let value = serde_json::to_value(&response).unwrap();
    assert_eq!(value["status"], "ok");
    assert_eq!(value["signature"]["status"], "unsigned");
    assert_eq!(value["signature"]["signer"], serde_json::Value::Null);
    let line = response.to_line().unwrap();
    let parsed = HelperResponse::from_line(&line, NONCE).unwrap();
    assert_eq!(parsed, response);
    assert_eq!(parsed.signature(), Some(&sample_signature()));
    assert_eq!(HelperResponse::ok(NONCE).signature(), None);
}

#[test]
fn helper_ops_verifies_current_process_signature() {
    let pid = std::process::id();
    let sig = isobox::helper_ops::verify_process_signature(pid).unwrap();
    let expected = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let actual = std::fs::canonicalize(&sig.path).unwrap();
    assert_eq!(actual, expected);
    assert!(matches!(
        sig.status,
        SignatureStatus::Valid
            | SignatureStatus::Unsigned
            | SignatureStatus::Untrusted
            | SignatureStatus::Invalid
    ));
    let err = isobox::helper_ops::verify_process_signature(u32::MAX).unwrap_err();
    assert!(err.contains("open process"), "{err}");
}

#[test]
fn elevated_helper_verifies_process_signature_through_helper_bin() {
    let client = ElevatedHelper::new(
        PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")),
        LaunchMode::Direct,
    );
    let sig = client.verify_process_signature(std::process::id()).unwrap();
    let expected = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let actual = std::fs::canonicalize(&sig.path).unwrap();
    assert_eq!(actual, expected);
}

struct FakeSignatureHelper {
    signature: ProcessSignature,
    seen_pid: Mutex<Option<u32>>,
}

impl HelperClient for FakeSignatureHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }

    fn verify_process_signature(&self, pid: u32) -> Result<ProcessSignature, HelperError> {
        *self.seen_pid.lock().unwrap() = Some(pid);
        Ok(self.signature.clone())
    }
}

#[test]
fn isobox_falls_back_to_helper_when_process_is_unavailable_locally() {
    let tmp = TempRoot::new();
    let fake = Arc::new(FakeSignatureHelper {
        signature: sample_signature(),
        seen_pid: Mutex::new(None),
    });
    let api = Isobox::with_helper(&tmp.0, fake.clone());
    api.store().create("A", &Policy::default()).unwrap();
    let sig = api.verify_process_signature(u32::MAX).unwrap();
    assert_eq!(sig, sample_signature());
    assert_eq!(*fake.seen_pid.lock().unwrap(), Some(u32::MAX));
}
