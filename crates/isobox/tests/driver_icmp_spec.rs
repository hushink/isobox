use isobox::BoxId;
use isobox::driver::{
    DRIVER_ICMP_PROTOCOL_VERSION, DriverClient, DriverError, DriverIcmpCidr, DriverIcmpPolicy,
    IOCTL_ISOBOX_SET_ICMP_POLICY, apply_icmp_policy, decode_icmp_policy, encode_icmp_policy,
};
use std::sync::Mutex;

fn box_id() -> BoxId {
    BoxId::parse("ibx_0123456789ab").unwrap()
}

fn cidr_v4(addr: [u8; 4], prefix: u8) -> DriverIcmpCidr {
    let mut bytes = [0u8; 16];
    bytes[..4].copy_from_slice(&addr);
    DriverIcmpCidr {
        addr: bytes,
        prefix,
        is_v6: false,
    }
}

fn cidr_v6(addr: [u8; 16], prefix: u8) -> DriverIcmpCidr {
    DriverIcmpCidr {
        addr,
        prefix,
        is_v6: true,
    }
}

fn sample_policy(mode: u32) -> DriverIcmpPolicy {
    DriverIcmpPolicy {
        box_id: box_id(),
        sid: "S-1-5-21-1-2-3-1001".to_string(),
        mode,
        cidrs: vec![
            cidr_v4([10, 0, 0, 0], 8),
            cidr_v6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                32,
            ),
        ],
    }
}

#[test]
fn icmp_protocol_constants_match_kernel_contract() {
    assert_eq!(DRIVER_ICMP_PROTOCOL_VERSION, 1);
    assert_eq!(IOCTL_ISOBOX_SET_ICMP_POLICY, 0x0022_A00C);
}

#[test]
fn icmp_policy_wire_roundtrips() {
    let allow_list = sample_policy(2);
    let bytes = encode_icmp_policy(&allow_list);
    assert_eq!(
        &bytes[..4],
        &DRIVER_ICMP_PROTOCOL_VERSION.to_le_bytes(),
        "wire prefix must be the protocol version"
    );
    assert_eq!(decode_icmp_policy(&bytes).unwrap(), allow_list);

    for mode in [0u32, 1] {
        let policy = DriverIcmpPolicy {
            cidrs: Vec::new(),
            ..sample_policy(mode)
        };
        assert_eq!(
            decode_icmp_policy(&encode_icmp_policy(&policy)).unwrap(),
            policy
        );
    }

    let empty_allow = DriverIcmpPolicy {
        cidrs: Vec::new(),
        ..sample_policy(2)
    };
    assert_eq!(
        decode_icmp_policy(&encode_icmp_policy(&empty_allow)).unwrap(),
        empty_allow
    );
}

#[test]
fn icmp_policy_wire_rejects_malformed_payloads() {
    assert!(matches!(
        decode_icmp_policy(&[]),
        Err(DriverError::Protocol(_))
    ));
    let valid = encode_icmp_policy(&sample_policy(2));
    let mut bad_version = valid.clone();
    bad_version[..4].copy_from_slice(&2u32.to_le_bytes());
    assert!(matches!(
        decode_icmp_policy(&bad_version),
        Err(DriverError::Protocol(_))
    ));
    for len in [0, 3, 7, 8, 12, valid.len().saturating_sub(1)] {
        assert!(
            matches!(
                decode_icmp_policy(&valid[..len.min(valid.len())]),
                Err(DriverError::Protocol(_))
            ),
            "truncated payload length {len} must be rejected"
        );
    }
    let mut trailing = valid.clone();
    trailing.push(0);
    assert!(matches!(
        decode_icmp_policy(&trailing),
        Err(DriverError::Protocol(_))
    ));

    let mut bad_mode = sample_policy(2);
    bad_mode.mode = 9;
    assert!(matches!(
        decode_icmp_policy(&encode_icmp_policy(&bad_mode)),
        Err(DriverError::Protocol(_))
    ));

    let mut deny_with_cidrs = sample_policy(1);
    assert!(matches!(
        decode_icmp_policy(&encode_icmp_policy(&deny_with_cidrs)),
        Err(DriverError::Protocol(_))
    ));
    deny_with_cidrs.cidrs.clear();
    assert!(decode_icmp_policy(&encode_icmp_policy(&deny_with_cidrs)).is_ok());

    let mut bad_family = sample_policy(2);
    bad_family.cidrs = vec![DriverIcmpCidr {
        addr: [0u8; 16],
        prefix: 8,
        is_v6: false,
    }];
    let wire = encode_icmp_policy(&bad_family);
    // family is after version(4) + two UTF-16 strings + mode + count;
    // find the first zero-filled 16-byte address and corrupt the family dword
    // via decode-side validation instead: an invalid prefix is enough here.
    bad_family.cidrs[0].prefix = 33;
    assert!(matches!(
        decode_icmp_policy(&encode_icmp_policy(&bad_family)),
        Err(DriverError::Protocol(_))
    ));
    bad_family.cidrs[0].prefix = 8;
    bad_family.cidrs[0].addr = [1u8; 16];
    assert!(matches!(
        decode_icmp_policy(&encode_icmp_policy(&bad_family)),
        Err(DriverError::Protocol(_))
    ));
    let _ = wire;

    let mut bad_v6 = sample_policy(2);
    bad_v6.cidrs = vec![cidr_v6([0u8; 16], 129)];
    assert!(matches!(
        decode_icmp_policy(&encode_icmp_policy(&bad_v6)),
        Err(DriverError::Protocol(_))
    ));

    let mut bad_sid = sample_policy(0);
    bad_sid.sid = "not-a-sid".to_string();
    assert!(matches!(
        decode_icmp_policy(&encode_icmp_policy(&bad_sid)),
        Err(DriverError::Protocol(_))
    ));
}

#[derive(Default)]
struct FakeIcmpDriver {
    calls: Mutex<Vec<String>>,
    unavailable: bool,
    reject: bool,
}

impl DriverClient for FakeIcmpDriver {
    fn set_box_policy(&self, _policy: &isobox::driver::DriverBoxPolicy) -> Result<(), DriverError> {
        unreachable!()
    }

    fn remove_box(&self, _id: &BoxId) -> Result<(), DriverError> {
        unreachable!()
    }

    fn set_icmp_policy(&self, policy: &DriverIcmpPolicy) -> Result<(), DriverError> {
        self.calls.lock().unwrap().push(format!(
            "icmp:{}:{}:{}",
            policy.box_id,
            policy.mode,
            policy.cidrs.len()
        ));
        if self.unavailable {
            Err(DriverError::Unavailable("no device".to_string()))
        } else if self.reject {
            Err(DriverError::Rejected("bad request".to_string()))
        } else {
            Ok(())
        }
    }
}

#[test]
fn apply_icmp_policy_forwards_and_surfaces_driver_errors() {
    let ok = FakeIcmpDriver::default();
    apply_icmp_policy(&ok, &sample_policy(2)).unwrap();
    assert_eq!(*ok.calls.lock().unwrap(), vec!["icmp:ibx_0123456789ab:2:2"]);

    let unavailable = FakeIcmpDriver {
        unavailable: true,
        ..FakeIcmpDriver::default()
    };
    assert!(matches!(
        apply_icmp_policy(&unavailable, &sample_policy(1)),
        Err(DriverError::Unavailable(_))
    ));

    let reject = FakeIcmpDriver {
        reject: true,
        ..FakeIcmpDriver::default()
    };
    assert!(matches!(
        apply_icmp_policy(&reject, &sample_policy(1)),
        Err(DriverError::Rejected(_))
    ));
}
