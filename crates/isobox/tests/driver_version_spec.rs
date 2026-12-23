use isobox::BoxId;
use isobox::driver::{
    DRIVER_ICMP_PROTOCOL_VERSION, DRIVER_PROTOCOL_VERSION, DriverBoxPolicy, DriverClient,
    DriverError, DriverVersion, IOCTL_ISOBOX_QUERY_DRIVER_VERSION, decode_driver_version,
    driver_version_compatible, query_driver_version,
};
use std::sync::Mutex;

#[test]
fn query_version_constant_and_decode_contract() {
    assert_eq!(IOCTL_ISOBOX_QUERY_DRIVER_VERSION, 0x0022_A010);
    let bytes = [
        DRIVER_PROTOCOL_VERSION.to_le_bytes(),
        DRIVER_ICMP_PROTOCOL_VERSION.to_le_bytes(),
    ]
    .concat();
    assert_eq!(
        decode_driver_version(&bytes).unwrap(),
        DriverVersion {
            protocol: DRIVER_PROTOCOL_VERSION,
            icmp_protocol: DRIVER_ICMP_PROTOCOL_VERSION,
        }
    );
    for bad in [
        &b""[..],
        &b"\x02\x00\x00"[..],
        &bytes[..7],
        &b"\x02\x00\x00\x00\x01\x00\x00\x00\x00"[..],
    ] {
        assert!(
            matches!(decode_driver_version(bad), Err(DriverError::Protocol(_))),
            "bad length {} must be rejected",
            bad.len()
        );
    }
}

#[test]
fn version_compatibility_rejects_protocol_mismatch() {
    assert!(
        driver_version_compatible(DriverVersion {
            protocol: 2,
            icmp_protocol: 1,
        })
        .is_ok()
    );
    let err = driver_version_compatible(DriverVersion {
        protocol: 1,
        icmp_protocol: 1,
    })
    .unwrap_err();
    assert!(err.contains("protocol"), "{err}");
    assert!(err.contains("expected"), "{err}");
    let err = driver_version_compatible(DriverVersion {
        protocol: 2,
        icmp_protocol: 0,
    })
    .unwrap_err();
    assert!(err.contains("ICMP") || err.contains("icmp"), "{err}");
}

#[derive(Default)]
struct MinimalDriver {
    calls: Mutex<Vec<String>>,
}

impl DriverClient for MinimalDriver {
    fn set_box_policy(&self, _policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        self.calls.lock().unwrap().push("set".to_string());
        Ok(())
    }

    fn remove_box(&self, id: &BoxId) -> Result<(), DriverError> {
        self.calls.lock().unwrap().push(format!("remove:{id}"));
        Ok(())
    }
}

struct VersionDriver {
    version: Result<DriverVersion, DriverError>,
}

impl DriverClient for VersionDriver {
    fn set_box_policy(&self, _policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        unreachable!()
    }

    fn remove_box(&self, _id: &BoxId) -> Result<(), DriverError> {
        unreachable!()
    }

    fn query_version(&self) -> Result<DriverVersion, DriverError> {
        match &self.version {
            Ok(v) => Ok(*v),
            Err(DriverError::Unavailable(m)) => Err(DriverError::Unavailable(m.clone())),
            Err(DriverError::Rejected(m)) => Err(DriverError::Rejected(m.clone())),
            Err(DriverError::Protocol(m)) => Err(DriverError::Protocol(m.clone())),
        }
    }
}

#[test]
fn query_driver_version_forwards_and_defaults_to_unavailable() {
    assert!(matches!(
        query_driver_version(&MinimalDriver::default()),
        Err(DriverError::Unavailable(_))
    ));
    let expected = DriverVersion {
        protocol: 2,
        icmp_protocol: 1,
    };
    let driver = VersionDriver {
        version: Ok(expected),
    };
    assert_eq!(query_driver_version(&driver).unwrap(), expected);
    let driver = VersionDriver {
        version: Err(DriverError::Rejected("old driver".to_string())),
    };
    assert!(matches!(
        query_driver_version(&driver),
        Err(DriverError::Rejected(_))
    ));
}
