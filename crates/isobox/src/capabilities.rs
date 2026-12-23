//! Library/driver/helper capability negotiation and structured error details.

use serde::{Deserialize, Serialize};

use crate::driver::DriverStatus;

pub const LIBRARY_FEATURES: &[&str] = &[
    "rules",
    "registry-rules",
    "registry-value-rules",
    "process-rules",
    "network-rules",
    "inbound-rules",
    "icmp-rules",
    "audit-detail",
    "audit-log",
    "audit-export",
    "dns-policy",
    "socks5-proxy",
    "connections",
    "snapshot-policy",
    "snapshot-archive",
    "online-snapshot",
    "storage-report",
    "virtual-layer",
    "box-archive",
    "rule-pack",
    "rule-simulation",
    "templates",
    "signature-verification",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub library_version: String,
    pub helper_protocol: u32,
    pub driver_protocol: u32,
    pub icmp_protocol: u32,
    pub driver: Option<DriverStatus>,
    pub driver_error: Option<String>,
    pub features: Vec<String>,
}

impl Capabilities {
    pub fn compatible_with_driver(status: &DriverStatus) -> bool {
        status.compatible()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
}
