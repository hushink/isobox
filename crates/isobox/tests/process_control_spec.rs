use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use isobox::BoxId;
use isobox::api::{Isobox, IsoboxError};
use isobox::elevated_helper::{ElevatedHelper, LaunchMode};
use isobox::helper::{
    HelperClient, HelperError, HelperResponse, ProcessAction, ProcessControlRequest,
};
use isobox::platform::crypto::generate_nonce;
use isobox::platform::pipe::listen_once;
use isobox::platform::process::{resume_process, suspend_process, terminate_process};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

struct RecordingHelper {
    actions: Mutex<Vec<(BoxId, u32, ProcessAction)>>,
}

impl RecordingHelper {
    fn new() -> Self {
        RecordingHelper {
            actions: Mutex::new(Vec::new()),
        }
    }

    fn actions(&self) -> Vec<(BoxId, u32, ProcessAction)> {
        self.actions.lock().unwrap().clone()
    }
}

impl HelperClient for RecordingHelper {
    fn execute(&self, _command: isobox::helper::HelperCommand) -> Result<(), HelperError> {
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

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-process-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn box_id() -> BoxId {
    BoxId::parse("ibx_0123456789ab").unwrap()
}

#[test]
fn process_control_request_uses_stable_json() {
    let box_id = box_id();
    let request = ProcessControlRequest::new(
        NONCE.to_string(),
        box_id.clone(),
        4242,
        ProcessAction::Terminate,
    );
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["v"], 1);
    assert_eq!(value["nonce"], NONCE);
    assert_eq!(value["box_id"], "ibx_0123456789ab");
    assert_eq!(value["pid"], 4242);
    assert_eq!(value["action"], "terminate");

    let line = request.to_line().unwrap();
    let parsed = ProcessControlRequest::from_line(&line).unwrap();
    assert_eq!(parsed, request);

    let suspend =
        ProcessControlRequest::new(NONCE.to_string(), box_id.clone(), 7, ProcessAction::Suspend);
    assert_eq!(serde_json::to_value(&suspend).unwrap()["action"], "suspend");
    let resume = ProcessControlRequest::new(NONCE.to_string(), box_id, 8, ProcessAction::Resume);
    assert_eq!(serde_json::to_value(&resume).unwrap()["action"], "resume");
}

#[test]
fn process_controls_require_active_session() {
    let tmp = TempRoot::new();
    let helper = Arc::new(RecordingHelper::new());
    let api = Isobox::with_helper(&tmp.0, helper.clone());
    let id = box_id();

    for result in [
        api.terminate_process(&id, 4242),
        api.suspend_process(&id, 4242),
        api.resume_process(&id, 4242),
    ] {
        let err = result.unwrap_err();
        assert!(matches!(err, IsoboxError::SessionNotActive(_)), "{err:?}");
    }
    assert!(helper.actions().is_empty());
}

#[test]
fn helper_rejects_invalid_process_control_requests() {
    let box_id = box_id();
    let err =
        isobox::helper_ops::control_process(&box_id, 0, ProcessAction::Terminate).unwrap_err();
    assert!(err.contains("pid"), "{err}");

    let err =
        isobox::helper_ops::control_process(&box_id, std::process::id(), ProcessAction::Suspend)
            .unwrap_err();
    assert!(err.contains("account not found"), "{err}");
}

#[test]
fn direct_helper_client_control_process_uses_dedicated_protocol() {
    let client = ElevatedHelper::new(
        PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")),
        LaunchMode::Direct,
    );
    let err = client
        .control_process(&box_id(), 0, ProcessAction::Terminate)
        .unwrap_err();
    match err {
        HelperError::Rejected(msg) => assert!(msg.contains("pid"), "{msg}"),
        other => panic!("expected Rejected, got {other:?}"),
    }
}

#[test]
fn helper_bin_handles_control_process_request_over_pipe() {
    let nonce = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
    let server_name = pipe_name.clone();
    let server_nonce = nonce.clone();

    let server = thread::spawn(move || {
        let mut conn = listen_once(&server_name, Duration::from_secs(10)).unwrap();
        let req = ProcessControlRequest::new(
            server_nonce.clone(),
            box_id(),
            std::process::id(),
            ProcessAction::Suspend,
        );
        conn.write_line(&req.to_line().unwrap()).unwrap();
        let line = conn.read_line(65536).unwrap();
        HelperResponse::from_line(&line, &server_nonce).unwrap()
    });

    let status = Command::new(env!("CARGO_BIN_EXE_isobox-helper"))
        .arg("--pipe")
        .arg(&pipe_name)
        .arg("--control-process")
        .status()
        .unwrap();
    assert!(status.success());
    let response = server.join().unwrap();
    match response {
        HelperResponse::Err { message, .. } => {
            assert!(message.contains("account not found"), "{message}")
        }
        other => panic!("expected error response, got {other:?}"),
    }
}

#[test]
fn platform_process_control_suspends_resumes_and_terminates_owned_child() {
    let child = ChildGuard(
        Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ping"),
    );
    let pid = child.0.id();

    suspend_process(pid).unwrap();
    resume_process(pid).unwrap();
    terminate_process(pid).unwrap();

    let mut child = child;
    let status = child.0.wait().unwrap();
    assert!(!status.success());
    assert!(terminate_process(u32::MAX).is_err());
}
