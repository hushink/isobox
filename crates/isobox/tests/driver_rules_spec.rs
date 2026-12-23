use isobox::BoxId;
use isobox::driver::{DRIVER_RULE_PROTOCOL_VERSION, IOCTL_ISOBOX_SET_BOX_RULES, encode_box_rules};
use isobox::rules::{FileRule, RuleAccess, RuleAction, RuleSet};

fn take_u32(bytes: &[u8], pos: &mut usize) -> u32 {
    let value = u32::from_le_bytes(bytes[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    value
}

fn take_str(bytes: &[u8], pos: &mut usize) -> String {
    let len = take_u32(bytes, pos) as usize;
    let units: Vec<u16> = bytes[*pos..*pos + len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    *pos += len;
    String::from_utf16(&units).unwrap()
}

#[test]
fn box_rules_wire_encoding_matches_kernel_rule_format() {
    assert_eq!(DRIVER_RULE_PROTOCOL_VERSION, 1);
    assert_eq!(IOCTL_ISOBOX_SET_BOX_RULES, 0x0022_A018);

    let box_id = BoxId::parse("ibx_0123456789ab").unwrap();
    let rules = RuleSet {
        rules: vec![
            FileRule {
                enabled: true,
                action: RuleAction::Block,
                access: RuleAccess::Write,
                path: r"C:\Windows\System32\**".to_string(),
                process: None,
            },
            FileRule {
                enabled: false,
                action: RuleAction::Isolate,
                access: RuleAccess::Any,
                path: r"C:\Edge\**".to_string(),
                process: Some("msedge.exe".to_string()),
            },
        ],
    };
    let bytes = encode_box_rules(&box_id, &rules).unwrap();
    let mut pos = 0;
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_str(&bytes, &mut pos), "ibx_0123456789ab");
    assert_eq!(take_u32(&bytes, &mut pos), 2);

    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_u32(&bytes, &mut pos), 0);
    assert_eq!(take_u32(&bytes, &mut pos), 2);
    assert_eq!(take_str(&bytes, &mut pos), "*");
    assert_eq!(take_str(&bytes, &mut pos), r"C:\Windows\System32\**");

    assert_eq!(take_u32(&bytes, &mut pos), 0);
    assert_eq!(take_u32(&bytes, &mut pos), 1);
    assert_eq!(take_u32(&bytes, &mut pos), 7);
    assert_eq!(take_str(&bytes, &mut pos), "msedge.exe");
    assert_eq!(take_str(&bytes, &mut pos), r"C:\Edge\**");
    assert_eq!(pos, bytes.len());
}
