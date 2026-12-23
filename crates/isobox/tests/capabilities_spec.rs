use std::sync::Arc;

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::capabilities::{Capabilities, ErrorDetail, LIBRARY_FEATURES};
use isobox::driver::{
    DRIVER_ICMP_PROTOCOL_VERSION, DRIVER_PROTOCOL_VERSION, DriverBoxPolicy, DriverClient,
    DriverError, DriverStatus, IOCTL_ISOBOX_QUERY_STATUS,
};
use isobox::helper::{HELPER_PROTOCOL_VERSION, HelperClient, HelperCommand, HelperError};
use isobox::{BoxId, Policy};

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

struct FakeStatusDriver {
    result: Result<DriverStatus, DriverError>,
}

impl DriverClient for FakeStatusDriver {
    fn set_box_policy(&self, _policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        unreachable!()
    }

    fn remove_box(&self, _box_id: &BoxId) -> Result<(), DriverError> {
        unreachable!()
    }

    fn query_status(&self) -> Result<DriverStatus, DriverError> {
        self.result.clone()
    }
}

#[test]
fn capabilities_reports_versions_driver_status_and_features() {
    let root = std::env::temp_dir().join(format!("isobox-caps-{}", BoxId::generate()));
    std::fs::create_dir_all(&root).unwrap();
    let status = DriverStatus {
        protocol: DRIVER_PROTOCOL_VERSION,
        icmp_protocol: DRIVER_ICMP_PROTOCOL_VERSION,
        capabilities: 255,
    };
    let api = Isobox::with_helper(&root, Arc::new(NoopHelper)).with_driver_client(Arc::new(
        FakeStatusDriver {
            result: Ok(status),
        },
    ));
    let caps = api.capabilities();
    assert_eq!(caps.library_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(caps.helper_protocol, HELPER_PROTOCOL_VERSION);
    assert_eq!(caps.driver_protocol, DRIVER_PROTOCOL_VERSION);
    assert_eq!(caps.icmp_protocol, DRIVER_ICMP_PROTOCOL_VERSION);
    assert_eq!(caps.driver, Some(status));
    assert_eq!(caps.driver_error, None);
    for feature in [
        "icmp-rules",
        "rule-simulation",
        "templates",
        "snapshot-archive",
        "box-archive",
        "audit-log",
        "storage-report",
        "virtual-layer",
    ] {
        assert!(caps.features.iter().any(|f| f == feature), "{feature}");
    }
    assert_eq!(
        caps.features,
        LIBRARY_FEATURES
            .iter()
            .map(|feature| feature.to_string())
            .collect::<Vec<_>>()
    );
    let value = serde_json::to_value(&caps).unwrap();
    assert_eq!(value["library_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(value["helper_protocol"], HELPER_PROTOCOL_VERSION);
    assert_eq!(value["driver"]["capabilities"], 255);

    let unavailable = Isobox::with_helper(&root, Arc::new(NoopHelper)).with_driver_client(
        Arc::new(FakeStatusDriver {
            result: Err(DriverError::Unavailable("no device".to_string())),
        }),
    );
    let caps = unavailable.capabilities();
    assert_eq!(caps.driver, None);
    assert!(caps.driver_error.unwrap().contains("no device"));
    assert!(Capabilities::compatible_with_driver(&status));
    assert!(!Capabilities::compatible_with_driver(&DriverStatus {
        protocol: 1,
        icmp_protocol: DRIVER_ICMP_PROTOCOL_VERSION,
        capabilities: 0,
    }));
    let _ = IOCTL_ISOBOX_QUERY_STATUS;
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn error_codes_and_details_are_stable() {
    let root = std::env::temp_dir().join(format!("isobox-errcode-{}", BoxId::generate()));
    std::fs::create_dir_all(&root).unwrap();
    let api = Isobox::with_helper(&root, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();

    let missing = api.get_box(&BoxId::generate()).unwrap_err();
    assert_eq!(missing.error_code(), "box.not_found");
    let detail = missing.detail();
    assert_eq!(detail.code, "box.not_found");
    assert!(detail.message.contains("not found"));
    let json = serde_json::to_value(&detail).unwrap();
    assert_eq!(json["code"], "box.not_found");

    let relative = api
        .start_session(&rec.id, &StartSpec::new("relative.exe"))
        .unwrap_err();
    assert_eq!(relative.error_code(), "session.invalid_start");

    let unassigned = api.reset_box_to_template(&rec.id).unwrap_err();
    assert_eq!(unassigned.error_code(), "template.not_assigned");

    let missing_template = api.get_template("nope").unwrap_err();
    assert_eq!(missing_template.error_code(), "template.not_found");

    let audit = api.query_audit(&rec.id, 0).unwrap_err();
    assert_eq!(audit.error_code(), "audit.not_configured");
    let detail = audit.detail();
    assert_eq!(detail.code, "audit.not_configured");
    assert_eq!(
        detail,
        ErrorDetail {
            code: "audit.not_configured".to_string(),
            message: audit.to_string(),
        }
    );

    assert_eq!(
        IsoboxError::SessionActive(rec.id.clone()).error_code(),
        "session.active"
    );
    assert_eq!(
        IsoboxError::BoxArchived(rec.id.clone()).error_code(),
        "box.archived"
    );
    let _ = std::fs::remove_dir_all(&root);
}
