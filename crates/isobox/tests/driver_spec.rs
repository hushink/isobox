use isobox::driver::{
    DRIVER_PROTOCOL_VERSION, DriverBoxPolicy, DriverClient, DriverError, IOCTL_ISOBOX_REMOVE_BOX,
    IOCTL_ISOBOX_SET_BOX_POLICY, apply_virtualization_policy, decode_box_policy, decode_remove_box,
    encode_box_policy, encode_remove_box, remove_box,
};
use isobox::{BoxId, Mapping, MappingAccess, RegistryMapping, VirtualizationPolicy, WriteStrategy};
use std::path::PathBuf;
use std::sync::Mutex;

fn box_id() -> BoxId {
    BoxId::parse("ibx_0123456789ab").unwrap()
}

fn sample_policy(files_enabled: bool) -> DriverBoxPolicy {
    DriverBoxPolicy {
        box_id: box_id(),
        sid: "S-1-5-21-1-2-3-1001".to_string(),
        box_dir: PathBuf::from(r"C:\isobox-root\boxes\ibx_0123456789ab"),
        profile_dir: PathBuf::from(r"C:\isobox-root\boxes\ibx_0123456789ab\profile"),
        files_enabled,
        write_strategy: WriteStrategy::Virtualize,
        mappings: vec![
            Mapping {
                host_path: PathBuf::from(r"C:\Data\输入"),
                access: MappingAccess::ReadOnly,
            },
            Mapping {
                host_path: PathBuf::from(r"D:\Out"),
                access: MappingAccess::ReadWrite,
            },
        ],
        registry_mappings: vec![
            RegistryMapping {
                key: r"HKLM\SOFTWARE\IsBoxTest\One".to_string(),
                access: MappingAccess::ReadOnly,
            },
            RegistryMapping {
                key: r"HKLM\SOFTWARE\IsBoxTest\Two".to_string(),
                access: MappingAccess::ReadWrite,
            },
        ],
    }
}

#[test]
fn driver_protocol_constants_match_kernel_contract() {
    assert_eq!(DRIVER_PROTOCOL_VERSION, 2);
    assert_eq!(IOCTL_ISOBOX_SET_BOX_POLICY, 0x0022_A004);
    assert_eq!(IOCTL_ISOBOX_REMOVE_BOX, 0x0022_A008);
}

#[test]
fn box_policy_wire_roundtrips() {
    for files_enabled in [false, true] {
        let policy = sample_policy(files_enabled);
        let bytes = encode_box_policy(&policy);
        assert_eq!(
            &bytes[..4],
            &DRIVER_PROTOCOL_VERSION.to_le_bytes(),
            "wire prefix must be the protocol version"
        );
        let flags = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        assert_eq!(flags, u32::from(files_enabled));
        assert_eq!(decode_box_policy(&bytes).unwrap(), policy);
    }

    let empty = DriverBoxPolicy {
        mappings: Vec::new(),
        registry_mappings: Vec::new(),
        ..sample_policy(true)
    };
    assert_eq!(
        decode_box_policy(&encode_box_policy(&empty)).unwrap(),
        empty
    );

    let deny = DriverBoxPolicy {
        write_strategy: WriteStrategy::Deny,
        ..sample_policy(true)
    };
    let deny_bytes = encode_box_policy(&deny);
    assert_eq!(u32::from_le_bytes(deny_bytes[4..8].try_into().unwrap()), 3);
    assert_eq!(decode_box_policy(&deny_bytes).unwrap(), deny);
}

#[test]
fn box_policy_wire_rejects_malformed_payloads() {
    assert!(matches!(
        decode_box_policy(&[]),
        Err(DriverError::Protocol(_))
    ));
    let valid = encode_box_policy(&sample_policy(true));
    let mut bad_version = valid.clone();
    bad_version[..4].copy_from_slice(&3u32.to_le_bytes());
    assert!(matches!(
        decode_box_policy(&bad_version),
        Err(DriverError::Protocol(_))
    ));
    let mut bad_flags = valid.clone();
    bad_flags[4..8].copy_from_slice(&2u32.to_le_bytes());
    assert!(matches!(
        decode_box_policy(&bad_flags),
        Err(DriverError::Protocol(_))
    ));
    for len in [0, 3, 7, 8, 12, 16, valid.len().saturating_sub(1)] {
        assert!(
            matches!(
                decode_box_policy(&valid[..len.min(valid.len())]),
                Err(DriverError::Protocol(_))
            ),
            "truncated payload length {len} must be rejected"
        );
    }
    let mut trailing = valid.clone();
    trailing.push(0);
    assert!(matches!(
        decode_box_policy(&trailing),
        Err(DriverError::Protocol(_))
    ));
    // First string length field is at offset 8; odd byte length is invalid UTF-16.
    let mut odd_string = valid.clone();
    odd_string[8..12].copy_from_slice(&3u32.to_le_bytes());
    assert!(matches!(
        decode_box_policy(&odd_string),
        Err(DriverError::Protocol(_))
    ));
}

#[test]
fn remove_box_wire_roundtrips_and_rejects_malformed() {
    let id = box_id();
    let bytes = encode_remove_box(&id);
    assert_eq!(decode_remove_box(&bytes).unwrap(), id);
    assert!(matches!(
        decode_remove_box(&[]),
        Err(DriverError::Protocol(_))
    ));
    let mut bad_id = bytes.clone();
    // Corrupt the box id text to invalid characters.
    let tail = bad_id.len() - 2;
    bad_id[tail] = b'x';
    bad_id[tail + 1] = 0;
    assert!(matches!(
        decode_remove_box(&bad_id),
        Err(DriverError::Protocol(_))
    ));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        decode_remove_box(&trailing),
        Err(DriverError::Protocol(_))
    ));
    assert!(matches!(
        decode_remove_box(&bytes[..bytes.len() - 1]),
        Err(DriverError::Protocol(_))
    ));
}

#[derive(Default)]
struct FakeDriver {
    calls: Mutex<Vec<String>>,
    unavailable: bool,
    reject: bool,
}

impl DriverClient for FakeDriver {
    fn set_box_policy(&self, policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("set:{}:{}", policy.box_id, policy.files_enabled));
        if self.unavailable {
            Err(DriverError::Unavailable("no device".to_string()))
        } else if self.reject {
            Err(DriverError::Rejected("bad request".to_string()))
        } else {
            Ok(())
        }
    }

    fn remove_box(&self, id: &BoxId) -> Result<(), DriverError> {
        self.calls.lock().unwrap().push(format!("remove:{id}"));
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
fn apply_virtualization_fails_closed_when_driver_missing() {
    let driver = FakeDriver {
        unavailable: true,
        ..FakeDriver::default()
    };
    let enabled = apply_virtualization_policy(
        &driver,
        &box_id(),
        "S-1-5-21-1-2-3-1001",
        std::path::Path::new(r"C:\box"),
        std::path::Path::new(r"C:\box\profile"),
        &VirtualizationPolicy {
            files: true,
            ..VirtualizationPolicy::default()
        },
        &[],
        &[],
    );
    assert!(
        enabled.unwrap_err().contains("unavailable"),
        "enabled virtualization must fail when the driver is missing"
    );
    assert_eq!(
        *driver.calls.lock().unwrap(),
        vec!["set:ibx_0123456789ab:true"]
    );

    let disabled = apply_virtualization_policy(
        &driver,
        &box_id(),
        "S-1-5-21-1-2-3-1001",
        std::path::Path::new(r"C:\box"),
        std::path::Path::new(r"C:\box\profile"),
        &VirtualizationPolicy::default(),
        &[],
        &[],
    );
    assert!(disabled.is_ok(), "disabling without a driver is a no-op");
    assert!(remove_box(&driver, &box_id()).is_ok());
}

#[test]
fn apply_virtualization_propagates_driver_rejection() {
    let driver = FakeDriver {
        reject: true,
        ..FakeDriver::default()
    };
    let err = apply_virtualization_policy(
        &driver,
        &box_id(),
        "S-1-5-21-1-2-3-1001",
        std::path::Path::new(r"C:\box"),
        std::path::Path::new(r"C:\box\profile"),
        &VirtualizationPolicy {
            files: true,
            ..VirtualizationPolicy::default()
        },
        &[],
        &[],
    )
    .unwrap_err();
    assert!(err.contains("bad request"), "{err}");
    let err = apply_virtualization_policy(
        &driver,
        &box_id(),
        "S-1-5-21-1-2-3-1001",
        std::path::Path::new(r"C:\box"),
        std::path::Path::new(r"C:\box\profile"),
        &VirtualizationPolicy::default(),
        &[],
        &[],
    )
    .unwrap_err();
    assert!(err.contains("bad request"), "{err}");
    let err = remove_box(&driver, &box_id()).unwrap_err();
    assert!(err.contains("bad request"), "{err}");
}

#[test]
fn apply_virtualization_sends_enabled_policy() {
    let driver = FakeDriver::default();
    let mappings = vec![Mapping {
        host_path: PathBuf::from(r"C:\Data"),
        access: MappingAccess::ReadWrite,
    }];
    apply_virtualization_policy(
        &driver,
        &box_id(),
        "S-1-5-21-1-2-3-1001",
        std::path::Path::new(r"C:\box"),
        std::path::Path::new(r"C:\box\profile"),
        &VirtualizationPolicy {
            files: true,
            ..VirtualizationPolicy::default()
        },
        &mappings,
        &[RegistryMapping {
            key: r"HKLM\SOFTWARE\IsBoxTest\One".to_string(),
            access: MappingAccess::ReadOnly,
        }],
    )
    .unwrap();
    assert_eq!(
        *driver.calls.lock().unwrap(),
        vec!["set:ibx_0123456789ab:true"]
    );
}
