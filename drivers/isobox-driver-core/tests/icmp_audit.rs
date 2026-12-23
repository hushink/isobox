use isobox_driver_core::icmp_rules::audit_path;

fn text(units: &[u16]) -> String {
    String::from_utf16(units).unwrap()
}

#[test]
fn formats_icmp_audit_paths_for_v4_and_v6() {
    assert_eq!(
        text(&audit_path(false, 8, Some(0), &[203, 0, 113, 9]).unwrap()),
        "icmp:8:0->203.0.113.9"
    );
    assert_eq!(
        text(&audit_path(false, 3, None, &[10, 0, 0, 1]).unwrap()),
        "icmp:3->10.0.0.1"
    );
    let v6_loopback = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(
        text(&audit_path(true, 128, Some(0), &v6_loopback).unwrap()),
        "icmp6:128:0->::1"
    );
    let v6_doc = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(
        text(&audit_path(true, 135, Some(1), &v6_doc).unwrap()),
        "icmp6:135:1->2001:db8::1"
    );
    let v6_all_zero = [0u8; 16];
    assert_eq!(
        text(&audit_path(true, 128, Some(0), &v6_all_zero).unwrap()),
        "icmp6:128:0->::"
    );
    let v6_full = [
        0xfe, 0x80, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7,
    ];
    assert_eq!(
        text(&audit_path(true, 128, Some(0), &v6_full).unwrap()),
        "icmp6:128:0->fe80:1:2:3:4:5:6:7"
    );
}

#[test]
fn rejects_wrong_address_lengths() {
    assert!(audit_path(false, 8, Some(0), &[1, 2, 3]).is_none());
    assert!(audit_path(false, 8, Some(0), &[0u8; 16]).is_none());
    assert!(audit_path(true, 128, Some(0), &[1, 2, 3, 4]).is_none());
}
