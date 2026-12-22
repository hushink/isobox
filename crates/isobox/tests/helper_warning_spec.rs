use isobox::helper::{HelperResponse, is_valid_nonce};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn helper_response_warning_roundtrips_without_changing_plain_ok() {
    assert!(is_valid_nonce(NONCE));
    let plain = HelperResponse::ok(NONCE);
    assert_eq!(plain.warning(), None);
    let plain_line = plain.to_line().unwrap();
    assert!(!plain_line.contains("warning"), "{plain_line}");
    assert_eq!(
        HelperResponse::from_line(&plain_line, NONCE).unwrap(),
        plain
    );

    let warned = HelperResponse::ok_with_warning(NONCE, "ICMP echo policy not enforced");
    assert_eq!(
        warned.warning(),
        Some("ICMP echo policy not enforced")
    );
    let line = warned.to_line().unwrap();
    let parsed = HelperResponse::from_line(&line, NONCE).unwrap();
    assert_eq!(parsed, warned);
    assert_eq!(parsed.warning(), Some("ICMP echo policy not enforced"));
}
