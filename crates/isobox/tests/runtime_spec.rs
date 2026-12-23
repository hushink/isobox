use isobox::BoxId;
use isobox::api::{Isobox, IsoboxError};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::runtime::{ProcessInfo, SessionInfo, SessionState};
use std::path::PathBuf;
use std::sync::Arc;

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-runtime-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn fresh_store_reports_no_active_session_or_processes() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let id = BoxId::parse("ibx_0123456789ab").unwrap();

    assert!(api.list_sessions().is_empty());
    assert!(api.get_session(&id).is_none());
    let err = api.list_processes(&id).unwrap_err();
    assert!(matches!(err, IsoboxError::SessionNotActive(_)), "{err:?}");
}

#[test]
fn runtime_models_serialize_as_ui_contract_json() {
    let session = SessionInfo {
        box_id: BoxId::parse("ibx_0123456789ab").unwrap(),
        session_id: 7,
        root_pid: 812,
        started_at_ms: 1_700_000_000_000,
        exe_path: PathBuf::from(r"C:\Windows\System32\notepad.exe"),
        state: SessionState::Running,
    };
    let value = serde_json::to_value(&session).unwrap();
    assert_eq!(value["box_id"], "ibx_0123456789ab");
    assert_eq!(value["session_id"], 7);
    assert_eq!(value["root_pid"], 812);
    assert_eq!(value["started_at_ms"], 1_700_000_000_000u64);
    assert_eq!(value["exe_path"], r"C:\Windows\System32\notepad.exe");
    assert_eq!(value["state"], "running");

    let process = ProcessInfo {
        pid: 812,
        ppid: 400,
        name: "notepad.exe".to_string(),
        exe_path: Some(PathBuf::from(r"C:\Windows\System32\notepad.exe")),
        command_line: Some(r"C:\Windows\System32\notepad.exe".to_string()),
        started_at_ms: Some(1_700_000_000_100),
        thread_count: 4,
        handle_count: Some(128),
        cpu_time_ms: Some(12),
        working_set_bytes: Some(8_388_608),
        private_bytes: Some(4_194_304),
    };
    let value = serde_json::to_value(&process).unwrap();
    assert_eq!(value["pid"], 812);
    assert_eq!(value["ppid"], 400);
    assert_eq!(value["name"], "notepad.exe");
    assert_eq!(value["exe_path"], r"C:\Windows\System32\notepad.exe");
    assert_eq!(value["command_line"], r"C:\Windows\System32\notepad.exe");
    assert_eq!(value["started_at_ms"], 1_700_000_000_100u64);
    assert_eq!(value["thread_count"], 4);
    assert_eq!(value["handle_count"], 128);
    assert_eq!(value["cpu_time_ms"], 12);
    assert_eq!(value["working_set_bytes"], 8_388_608u64);
    assert_eq!(value["private_bytes"], 4_194_304u64);
}
