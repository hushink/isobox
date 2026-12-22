use isobox::api::{Isobox, IsoboxError};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::platform::crypto::generate_nonce;
use isobox::platform::pipe::listen_once;
use isobox::BoxId;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

fn helper_exe() -> &'static str {
    env!("CARGO_BIN_EXE_isobox-helper")
}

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

struct UninstallHelper {
    called: Arc<AtomicBool>,
    fail: bool,
}

impl HelperClient for UninstallHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }

    fn uninstall_driver(&self) -> Result<(), HelperError> {
        self.called.store(true, Ordering::SeqCst);
        if self.fail {
            Err(HelperError::Rejected("uninstall failed".to_string()))
        } else {
            Ok(())
        }
    }
}

#[test]
fn uninstall_driver_forwards_to_helper_and_surfaces_failure() {
    let tmp = TempRoot::new();
    let called = Arc::new(AtomicBool::new(false));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(UninstallHelper {
            called: called.clone(),
            fail: false,
        }),
    );
    api.uninstall_driver().unwrap();
    assert!(called.load(Ordering::SeqCst));

    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(UninstallHelper {
            called: called.clone(),
            fail: true,
        }),
    );
    let err = api.uninstall_driver().unwrap_err();
    match err {
        IsoboxError::Helper(HelperError::Rejected(msg)) => {
            assert!(msg.contains("uninstall failed"), "{msg}")
        }
        other => panic!("expected helper rejection, got {other:?}"),
    }
}

#[test]
fn uninstall_driver_cli_reports_elevation_requirement_over_pipe() {
    let nonce = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
    let server_name = pipe_name.clone();
    let server = std::thread::spawn(move || {
        let mut conn = listen_once(&server_name, Duration::from_secs(10)).unwrap();
        conn.read_line(65536).unwrap()
    });
    let status = Command::new(helper_exe())
        .arg("--pipe")
        .arg(&pipe_name)
        .arg("--uninstall-driver")
        .status()
        .unwrap();
    let line = server.join().unwrap();
    assert!(!status.success(), "{line}");
    assert!(line.starts_with("err:"), "{line}");
    assert!(line.contains("elevated"), "{line}");
}
