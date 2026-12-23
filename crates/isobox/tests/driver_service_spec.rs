use isobox::helper_ops::{
    DRIVER_SERVICE_NAME, DRIVER_SYS_FILE_NAME, driver_source_path, validate_driver_source,
};
use isobox::platform::crypto::generate_nonce;
use isobox::platform::pipe::listen_once;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn helper_exe() -> &'static str {
    env!("CARGO_BIN_EXE_isobox-helper")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-test-{}", generate_nonce().unwrap()));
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
fn driver_service_constants_and_source_path() {
    assert_eq!(DRIVER_SERVICE_NAME, "isobox-fs");
    assert_eq!(DRIVER_SYS_FILE_NAME, "isobox-fs.sys");
    let helper = Path::new(r"C:\Program Files\isobox\isobox-helper.exe");
    assert_eq!(
        driver_source_path(helper),
        PathBuf::from(r"C:\Program Files\isobox\isobox-fs.sys")
    );
}

#[test]
fn validate_driver_source_requires_regular_nonempty_file() {
    let tmp = TempDir::new();
    let missing = tmp.0.join("missing.sys");
    assert!(validate_driver_source(&missing).is_err());

    assert!(validate_driver_source(&tmp.0).is_err());

    let empty = tmp.0.join("empty.sys");
    std::fs::write(&empty, b"").unwrap();
    assert!(validate_driver_source(&empty).is_err());

    let valid = tmp.0.join("isobox-fs.sys");
    std::fs::write(&valid, b"fake-driver-image").unwrap();
    assert!(validate_driver_source(&valid).is_ok());
}

#[test]
fn install_driver_cli_reports_missing_sibling_driver_over_pipe() {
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
        .arg("--install-driver")
        .status()
        .unwrap();
    let line = server.join().unwrap();
    assert!(!status.success(), "missing driver must fail: {line}");
    assert!(
        line.starts_with("err:"),
        "expected error line, got {line:?}"
    );
    assert!(
        line.contains("isobox-fs.sys") || line.contains("driver"),
        "error must be diagnosable: {line:?}"
    );
}
