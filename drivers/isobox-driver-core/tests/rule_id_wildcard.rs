use isobox_driver_core::rules::rule_id;

fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[test]
fn wildcard_process_wire_pattern_matches_omitted_process_id() {
    let path = units(r"HKLM\Software\Example");
    let wildcard = units("*");
    assert_eq!(rule_id(0, 2, &[], &path), rule_id(0, 2, &wildcard, &path));
    assert_ne!(
        rule_id(0, 2, &units("msedge.exe"), &path),
        rule_id(0, 2, &wildcard, &path)
    );
}
