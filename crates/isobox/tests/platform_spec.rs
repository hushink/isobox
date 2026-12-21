use isobox::BoxId;
use isobox::helper::{HelperCommand, HelperRequest, HelperResponse, is_valid_nonce};
use isobox::platform::PlatformError;
use isobox::platform::crypto::{
    generate_nonce, generate_password, hex_decode, hex_encode, protect_secret, unprotect_secret,
};
use isobox::platform::net::resolve_domains;
use isobox::platform::pipe::{connect, listen_once};
use std::path::PathBuf;
use std::time::Duration;

#[test]
fn resolve_domains_handles_localhost_and_errors() {
    assert!(resolve_domains(&[]).unwrap().is_empty());
    let ips = resolve_domains(&["localhost".to_string()]).unwrap();
    assert!(ips.iter().any(|ip| ip.is_loopback()), "{ips:?}");
    assert!(resolve_domains(&["".to_string()]).is_err());
}

#[test]
fn password_is_random_alphanumeric_with_all_categories() {
    let a = generate_password().unwrap();
    let b = generate_password().unwrap();
    assert_eq!(a.len(), 32);
    assert!(a.bytes().all(|c| c.is_ascii_alphanumeric()), "{a}");
    assert!(a.bytes().any(|c| c.is_ascii_uppercase()), "{a}");
    assert!(a.bytes().any(|c| c.is_ascii_lowercase()), "{a}");
    assert!(a.bytes().any(|c| c.is_ascii_digit()), "{a}");
    assert_ne!(a, b);
}

#[test]
fn nonce_is_valid_and_random() {
    let a = generate_nonce().unwrap();
    let b = generate_nonce().unwrap();
    assert!(is_valid_nonce(&a), "{a}");
    assert!(is_valid_nonce(&b), "{b}");
    assert_ne!(a, b);
}

#[test]
fn dpapi_roundtrip_and_tamper_detection() {
    let secret = b"correct horse battery staple";
    let blob = protect_secret(secret).unwrap();
    assert_ne!(blob.as_slice(), secret);
    assert_eq!(unprotect_secret(&blob).unwrap(), secret);
    let mut tampered = blob.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xFF;
    assert!(unprotect_secret(&tampered).is_err());
}

#[test]
fn hex_roundtrip_and_validation() {
    let bytes = [0x00, 0x0f, 0xa5, 0xff];
    assert_eq!(hex_encode(&bytes), "000fa5ff");
    assert_eq!(hex_decode("000fa5ff").unwrap(), bytes);
    assert!(hex_decode("0fA5").is_err());
    assert!(hex_decode("abc").is_err());
    assert!(hex_decode("zz").is_err());
}

#[test]
fn pipe_exchanges_helper_lines() {
    let nonce = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-test-{nonce}");
    let server_name = pipe_name.clone();
    let server_nonce = nonce.clone();

    let server = std::thread::spawn(move || {
        let mut conn = listen_once(&server_name, Duration::from_secs(5)).unwrap();
        let line = conn.read_line(4096).unwrap();
        let req = HelperRequest::from_line(&line).unwrap();
        assert_eq!(req.nonce, server_nonce);
        let resp = HelperResponse::ok(&req.nonce);
        conn.write_line(&resp.to_line().unwrap()).unwrap();
    });

    let mut client = connect(&pipe_name, Duration::from_secs(5)).unwrap();
    let req = HelperRequest::new(
        nonce.clone(),
        HelperCommand::RevokeMapping {
            box_id: BoxId::parse("ibx_0123456789ab").unwrap(),
            host_path: PathBuf::from(r"C:\Data"),
        },
    );
    client.write_line(&req.to_line().unwrap()).unwrap();
    let line = client.read_line(4096).unwrap();
    assert_eq!(
        HelperResponse::from_line(&line, &nonce).unwrap(),
        HelperResponse::ok(&nonce)
    );
    server.join().unwrap();
}

#[test]
fn listen_times_out_without_client() {
    let nonce = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-test-{nonce}");
    let err = listen_once(&pipe_name, Duration::from_millis(100)).unwrap_err();
    assert!(matches!(err, PlatformError::Timeout), "{err:?}");
}

#[test]
fn pipe_names_are_validated() {
    for bad in [r"C:\not-a-pipe", r"\\.\pipe\", r"\\.\pipe\bad\name"] {
        let err = listen_once(bad, Duration::from_millis(10)).unwrap_err();
        assert!(
            matches!(err, PlatformError::InvalidPipeName(_)),
            "{bad:?}: {err:?}"
        );
    }
}

#[test]
fn read_line_rejects_oversized_line() {
    let nonce = generate_nonce().unwrap();
    let pipe_name = format!(r"\\.\pipe\isobox-test-{nonce}");
    let server_name = pipe_name.clone();
    let server = std::thread::spawn(move || {
        let mut conn = listen_once(&server_name, Duration::from_secs(5)).unwrap();
        let _ = conn.write_line(&"x".repeat(100));
        std::thread::sleep(Duration::from_millis(50));
    });
    let mut client = connect(&pipe_name, Duration::from_secs(5)).unwrap();
    assert!(client.read_line(10).is_err());
    let _ = server.join();
}
