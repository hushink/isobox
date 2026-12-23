use isobox::driver::{
    DRIVER_CAPABILITY_STATUS_QUERY, DRIVER_ICMP_PROTOCOL_VERSION, DRIVER_PROTOCOL_VERSION,
    DRIVER_STATUS_DEVICE_PATH, DriverBoxPolicy, DriverClient, DriverError, DriverStatus,
    IOCTL_ISOBOX_QUERY_STATUS, decode_driver_status, query_driver_status,
};

#[test]
fn driver_status_wire_contract_and_decode() {
    assert_eq!(DRIVER_STATUS_DEVICE_PATH, r"\\.\IsoboxStatus");
    assert_eq!(IOCTL_ISOBOX_QUERY_STATUS, 0x0022_6014);
    assert_eq!(DRIVER_CAPABILITY_STATUS_QUERY, 1);

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&DRIVER_PROTOCOL_VERSION.to_le_bytes());
    bytes.extend_from_slice(&DRIVER_ICMP_PROTOCOL_VERSION.to_le_bytes());
    bytes.extend_from_slice(&DRIVER_CAPABILITY_STATUS_QUERY.to_le_bytes());
    let status = decode_driver_status(&bytes).unwrap();
    assert_eq!(
        status,
        DriverStatus {
            protocol: DRIVER_PROTOCOL_VERSION,
            icmp_protocol: DRIVER_ICMP_PROTOCOL_VERSION,
            capabilities: DRIVER_CAPABILITY_STATUS_QUERY,
        }
    );
    assert!(status.compatible());

    let value = serde_json::to_value(&status).unwrap();
    assert_eq!(value["protocol"], DRIVER_PROTOCOL_VERSION);
    assert_eq!(value["icmp_protocol"], DRIVER_ICMP_PROTOCOL_VERSION);
    assert_eq!(value["capabilities"], DRIVER_CAPABILITY_STATUS_QUERY);

    let mismatch = DriverStatus {
        protocol: 99,
        icmp_protocol: DRIVER_ICMP_PROTOCOL_VERSION,
        capabilities: 0,
    };
    assert!(!mismatch.compatible());
    let mismatch_icmp = DriverStatus {
        protocol: DRIVER_PROTOCOL_VERSION,
        icmp_protocol: 99,
        capabilities: 0,
    };
    assert!(!mismatch_icmp.compatible());
    for len in [0, 4, 8, 11, 13] {
        assert!(matches!(
            decode_driver_status(&vec![0u8; len]),
            Err(DriverError::Protocol(_))
        ));
    }
}

struct FakeStatusDriver {
    unavailable: bool,
}

impl DriverClient for FakeStatusDriver {
    fn set_box_policy(&self, _policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        unreachable!()
    }

    fn remove_box(&self, _box_id: &isobox::BoxId) -> Result<(), DriverError> {
        unreachable!()
    }

    fn query_status(&self) -> Result<DriverStatus, DriverError> {
        if self.unavailable {
            Err(DriverError::Unavailable("no device".to_string()))
        } else {
            Ok(DriverStatus {
                protocol: DRIVER_PROTOCOL_VERSION,
                icmp_protocol: DRIVER_ICMP_PROTOCOL_VERSION,
                capabilities: DRIVER_CAPABILITY_STATUS_QUERY,
            })
        }
    }
}

#[test]
fn query_driver_status_uses_client_and_surfaces_errors() {
    let ok = query_driver_status(&FakeStatusDriver { unavailable: false }).unwrap();
    assert!(ok.compatible());
    let err = query_driver_status(&FakeStatusDriver { unavailable: true }).unwrap_err();
    assert!(matches!(err, DriverError::Unavailable(_)), "{err:?}");
}
