use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use isobox::api::{Isobox, IsoboxError};
use isobox::elevated_helper::{ElevatedHelper, LaunchMode};
use isobox::helper::{
    HelperClient, HelperCommand, HelperError, HelperResponse, ProcessAction,
    ProcessListControlRequest,
};
use isobox::platform::crypto::generate_nonce;
use isobox::platform::pipe::listen_once;
use isobox::runtime::{BoxState, SessionState};
use isobox::{BoxId, Policy};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-freeze-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn box_id() -> BoxId {
    BoxId::parse("ibx_0123456789ab").unwrap()
}

#[test]
fn freeze_and_unfreeze_require_active_session() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    assert!(matches!(
        api.freeze_box(&rec.id),
        Err(IsoboxError::SessionNotActive(_))
    ));
    assert!(matches!(
        api.unfreeze_box(&rec.id),
        Err(IsoboxError::SessionNotActive(_))
    ));
}

#[test]
fn process_list_control_request_uses_stable_json() {
    let request = ProcessListControlRequest::new(
        NONCE.to_string(),
        box_id(),
        vec![101, 202, 303],
        ProcessAction::Suspend,
    );
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["v"], 1);
    assert_eq!(value["nonce"], NONCE);
    assert_eq!(value["box_id"], "ibx_0123456789ab");
    assert_eq!(value["pids"], serde_json::json!([101, 202, 303]));
    assert_eq!(value["action"], "suspend");

    let line = request.to_line().unwrap();
    assert_eq!(
        ProcessListControlRequest::from_line(&line).unwrap(),
        request
    );

    let resume =
        ProcessListControlRequest::new(NONCE.to_string(), box_id(), vec![7], ProcessAction::Resume);
    assert_eq!(serde_json::to_value(&resume).unwrap()["action"], "resume");
}

#[test]
fn helper_rejects_invalid_process_list_requests() {
    let box_id = box_id();
    let err =
        isobox::helper_ops::control_processes(&box_id, &[], ProcessAction::Suspend).unwrap_err();
    assert!(err.contains("empty"), "{err}");
    let err =
        isobox::helper_ops::control_processes(&box_id, &[0], ProcessAction::Suspend).unwrap_err();
    assert!(err.contains("pid"), "{err}");
    let err = isobox::helper_ops::control_processes(
        &box_id,
        &[std::process::id()],
        ProcessAction::Terminate,
    )
    .unwrap_err();
    assert!(err.contains("suspend"), "{err}");
    let err = isobox::helper_ops::control_processes(
        &box_id,
        &[std::process::id()],
        ProcessAction::Suspend,
    )
    .unwrap_err();
    assert!(err.contains("account not found"), "{err}");
}

#[test]
fn direct_helper_client_process_list_uses_dedicated_protocol() {
    let client = ElevatedHelper::new(
        PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")),
        LaunchMode::Direct,
    );
    let err = client
        .control_processes(&box_id(), &[std::process::id()], ProcessAction::Suspend)
        .unwrap_err();
    match err {
        HelperError::Rejected(msg) => assert!(msg.contains("account not found"), "{msg}"),
        other => panic!("expected Rejected, got {other:?}"),
    }
}

#[test]
fn helper_bin_handles_process_list_request_over_pipe() {
    let nonce = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
    let server_name = pipe_name.clone();
    let server_nonce = nonce.clone();

    let server = thread::spawn(move || {
        let mut conn = listen_once(&server_name, Duration::from_secs(10)).unwrap();
        let req = ProcessListControlRequest::new(
            server_nonce.clone(),
            box_id(),
            vec![std::process::id()],
            ProcessAction::Suspend,
        );
        conn.write_line(&req.to_line().unwrap()).unwrap();
        let line = conn.read_line(65536).unwrap();
        HelperResponse::from_line(&line, &server_nonce).unwrap()
    });

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_isobox-helper"))
        .arg("--pipe")
        .arg(&pipe_name)
        .arg("--control-processes")
        .status()
        .unwrap();
    assert!(status.success());
    match server.join().unwrap() {
        HelperResponse::Err { message, .. } => {
            assert!(message.contains("account not found"), "{message}")
        }
        other => panic!("expected error response, got {other:?}"),
    }
}

#[test]
fn frozen_runtime_states_serialize_as_ui_contract() {
    assert_eq!(serde_json::to_value(BoxState::Frozen).unwrap(), "frozen");
    assert_eq!(
        serde_json::to_value(SessionState::Frozen).unwrap(),
        "frozen"
    );
}
