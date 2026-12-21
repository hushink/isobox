use isobox::helper::{HelperCommand, HelperRequest, HelperResponse};
use isobox::platform::crypto::generate_nonce;
use isobox::platform::pipe::listen_once;
use isobox::{BoxId, NetworkPolicy};
use std::process::Command;
use std::time::Duration;

fn helper_exe() -> &'static str {
    env!("CARGO_BIN_EXE_isobox-helper")
}

fn box_id() -> BoxId {
    BoxId::parse("ibx_0123456789ab").unwrap()
}

#[test]
fn helper_handles_allow_all_network_policy_over_pipe() {
    let nonce = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
    let server_name = pipe_name.clone();
    let server_nonce = nonce.clone();

    let server = std::thread::spawn(move || {
        let mut conn = listen_once(&server_name, Duration::from_secs(10)).unwrap();
        let req = HelperRequest::new(
            server_nonce.clone(),
            HelperCommand::ApplyNetworkPolicy {
                box_id: box_id(),
                policy: NetworkPolicy::default(),
            },
        );
        conn.write_line(&req.to_line().unwrap()).unwrap();
        let line = conn.read_line(65536).unwrap();
        HelperResponse::from_line(&line, &server_nonce).unwrap()
    });

    let status = Command::new(helper_exe())
        .arg("--pipe")
        .arg(&pipe_name)
        .status()
        .unwrap();
    assert!(status.success());
    let resp = server.join().unwrap();
    assert!(matches!(resp, HelperResponse::Ok { .. }), "{resp:?}");
}

#[test]
fn helper_rejects_nonce_mismatch() {
    let nonce = generate_nonce().unwrap();
    let other = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-{nonce}");
    let server_name = pipe_name.clone();

    let server = std::thread::spawn(move || {
        let mut conn = listen_once(&server_name, Duration::from_secs(10)).unwrap();
        let req = HelperRequest::new(
            other.clone(),
            HelperCommand::ApplyNetworkPolicy {
                box_id: box_id(),
                policy: NetworkPolicy::default(),
            },
        );
        conn.write_line(&req.to_line().unwrap()).unwrap();
        let line = conn.read_line(65536).unwrap();
        HelperResponse::from_line(&line, &other).unwrap()
    });

    let status = Command::new(helper_exe())
        .arg("--pipe")
        .arg(&pipe_name)
        .status()
        .unwrap();
    assert!(!status.success());
    let resp = server.join().unwrap();
    match resp {
        HelperResponse::Err { message, .. } => assert!(message.contains("nonce"), "{message}"),
        other => panic!("expected error response, got {other:?}"),
    }
}

#[test]
fn helper_requires_pipe_argument() {
    let output = Command::new(helper_exe()).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
}
