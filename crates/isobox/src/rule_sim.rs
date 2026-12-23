//! Pure rule simulator for UI drafts and saved boxes.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::inbound_rules::InboundRule;
use crate::net_rules::{NetworkProtocol, NetworkRule, NetworkRuleAction, NetworkRuleMode};
use crate::policy::Cidr;
use crate::process_rules::ProcessRuleAction;
use crate::rule_pack::{RulePack, RulePackError};
use crate::rules::{rule_access_code, FileRule, RuleAccess, RuleAction};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SimulationAction {
    Allow,
    Block,
    Isolate,
    Unmatched,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SimulationCategory {
    File,
    Registry,
    RegistryValue,
    Process,
    Network,
    Inbound,
    Icmp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SimulationRequest {
    File {
        path: String,
        access: RuleAccess,
        #[serde(default)]
        process: Option<String>,
    },
    Registry {
        path: String,
        access: RuleAccess,
        #[serde(default)]
        process: Option<String>,
    },
    RegistryValue {
        path: String,
        value: String,
        access: RuleAccess,
        #[serde(default)]
        process: Option<String>,
    },
    Process {
        image: String,
    },
    Network {
        #[serde(default)]
        protocol: NetworkProtocol,
        #[serde(default)]
        remote_port: Option<u16>,
        #[serde(default)]
        remote: Option<IpAddr>,
        #[serde(default)]
        domain: Option<String>,
    },
    Inbound {
        #[serde(default)]
        protocol: NetworkProtocol,
        #[serde(default)]
        local_port: Option<u16>,
        #[serde(default)]
        remote: Option<IpAddr>,
    },
    Icmp {
        icmp_type: u8,
        #[serde(default)]
        icmp_code: Option<u8>,
        #[serde(default)]
        remote: Option<IpAddr>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationDecision {
    pub action: SimulationAction,
    pub category: SimulationCategory,
    pub matched_rule_index: Option<u32>,
    pub matched_rule_id: Option<u64>,
    pub reason: String,
}

#[derive(Debug)]
pub enum SimulationError {
    InvalidRequest(String),
    Rules(RulePackError),
}

impl fmt::Display for SimulationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SimulationError::InvalidRequest(msg) => write!(f, "invalid simulation request: {msg}"),
            SimulationError::Rules(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SimulationError {}

impl From<RulePackError> for SimulationError {
    fn from(e: RulePackError) -> Self {
        SimulationError::Rules(e)
    }
}

fn fold(unit: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&unit) {
        unit - (b'a' as u16) + (b'A' as u16)
    } else {
        unit
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<u16> = pattern.encode_utf16().collect();
    let text: Vec<u16> = text.encode_utf16().collect();
    let mut dp = vec![false; text.len() + 1];
    dp[0] = true;
    let mut i = 0;
    while i < pattern.len() {
        let c = pattern[i];
        let mut next = vec![false; text.len() + 1];
        if c == b'*' as u16 {
            if i + 1 < pattern.len() && pattern[i + 1] == b'*' as u16 {
                let mut reachable = false;
                for j in 0..=text.len() {
                    if dp[j] {
                        reachable = true;
                    }
                    next[j] = reachable;
                }
                i += 2;
            } else {
                for j in 0..=text.len() {
                    if dp[j] {
                        next[j] = true;
                    } else if j > 0 && next[j - 1] && text[j - 1] != b'\\' as u16 {
                        next[j] = true;
                    }
                }
                i += 1;
            }
        } else if c == b'\\' as u16
            && i + 3 == pattern.len()
            && pattern[i + 1] == b'*' as u16
            && pattern[i + 2] == b'*' as u16
        {
            for k in 0..=text.len() {
                if dp[k] {
                    next[k] = true;
                    if k < text.len() && text[k] == b'\\' as u16 {
                        for j in k + 1..=text.len() {
                            next[j] = true;
                        }
                    }
                }
            }
            i += 3;
        } else {
            for j in 1..=text.len() {
                let tc = text[j - 1];
                let matched = if c == b'?' as u16 {
                    tc != b'\\' as u16
                } else {
                    fold(c) == fold(tc)
                };
                if matched {
                    next[j] = dp[j - 1];
                }
            }
            i += 1;
        }
        dp = next;
    }
    dp[text.len()]
}

fn process_matches(pattern: Option<&str>, process: Option<&str>) -> bool {
    let Some(pattern) = pattern else {
        return true;
    };
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    glob_match(pattern, process.unwrap_or(""))
}

fn cidr_contains(cidr: &Cidr, addr: IpAddr) -> bool {
    match (cidr.addr(), addr) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            let bits = u32::from(cidr.prefix());
            if bits == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - bits);
            (u32::from(net) & mask) == (u32::from(ip) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            let bits = cidr.prefix();
            let net = u128::from(net);
            let ip = u128::from(ip);
            if bits == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - bits);
            (net & mask) == (ip & mask)
        }
        _ => false,
    }
}

fn file_matches(
    rule: &FileRule,
    path: &str,
    access: RuleAccess,
    process: Option<&str>,
) -> bool {
    if !rule.enabled {
        return false;
    }
    if rule_access_code(rule.access) & rule_access_code(access) == 0 {
        return false;
    }
    if rule.path.is_empty() {
        return false;
    }
    process_matches(rule.process.as_deref(), process) && glob_match(&rule.path, path)
}

fn registry_matches(
    rule: &crate::registry_rules::RegistryRule,
    path: &str,
    access: RuleAccess,
    process: Option<&str>,
) -> bool {
    if !rule.enabled || rule_access_code(rule.access) & rule_access_code(access) == 0 {
        return false;
    }
    process_matches(rule.process.as_deref(), process) && glob_match(&rule.path, path)
}

fn value_name_matches(pattern: &str, value: &str) -> bool {
    if pattern.eq_ignore_ascii_case("(Default)") {
        return value.is_empty();
    }
    glob_match(pattern, value)
}

fn protocol_matches(rule: NetworkProtocol, request: NetworkProtocol) -> bool {
    rule == NetworkProtocol::Any || request == NetworkProtocol::Any || rule == request
}

fn network_rule_matches(rule: &NetworkRule, request: &SimulationRequest) -> bool {
    let SimulationRequest::Network {
        protocol,
        remote_port,
        remote,
        domain,
    } = request
    else {
        return false;
    };
    if !rule.enabled || !protocol_matches(rule.protocol, *protocol) {
        return false;
    }
    if let Some(port) = rule.port {
        if *remote_port != Some(port) {
            return false;
        }
    }
    if let Some(rule_domain) = &rule.domain {
        let Some(request_domain) = domain else {
            return false;
        };
        if !rule_domain.eq_ignore_ascii_case(request_domain) {
            return false;
        }
    }
    if let Some(cidr) = &rule.cidr {
        let Some(remote) = remote else {
            return false;
        };
        if !cidr_contains(cidr, *remote) {
            return false;
        }
    }
    true
}

fn inbound_rule_matches(rule: &InboundRule, request: &SimulationRequest) -> bool {
    let SimulationRequest::Inbound {
        protocol,
        local_port,
        remote,
    } = request
    else {
        return false;
    };
    if !rule.enabled || !protocol_matches(rule.protocol, *protocol) {
        return false;
    }
    if let Some(start) = rule.port {
        let end = rule.port_end.unwrap_or(start);
        let Some(port) = local_port else {
            return false;
        };
        if *port < start || *port > end {
            return false;
        }
    }
    if let Some(cidr) = &rule.cidr {
        let Some(remote) = remote else {
            return false;
        };
        if !cidr_contains(cidr, *remote) {
            return false;
        }
    }
    true
}

fn icmp_rule_matches(
    rule: &crate::icmp_rules::IcmpRule,
    icmp_type: u8,
    icmp_code: Option<u8>,
    remote: Option<IpAddr>,
) -> bool {
    if !rule.enabled {
        return false;
    }
    if let Some(expected) = rule.icmp_type {
        if expected != icmp_type {
            return false;
        }
    }
    if let Some(expected) = rule.icmp_code {
        if icmp_code != Some(expected) {
            return false;
        }
    }
    if let Some(cidr) = &rule.cidr {
        let Some(remote) = remote else {
            return false;
        };
        if !cidr_contains(cidr, remote) {
            return false;
        }
    }
    true
}

fn rule_action(action: RuleAction) -> SimulationAction {
    match action {
        RuleAction::Allow => SimulationAction::Allow,
        RuleAction::Block => SimulationAction::Block,
        RuleAction::Isolate => SimulationAction::Isolate,
    }
}

fn network_action(action: NetworkRuleAction) -> SimulationAction {
    match action {
        NetworkRuleAction::Allow => SimulationAction::Allow,
        NetworkRuleAction::Block => SimulationAction::Block,
    }
}

pub fn simulate_rules(
    pack: &RulePack,
    request: &SimulationRequest,
) -> Result<SimulationDecision, SimulationError> {
    let pack = pack
        .clone()
        .validate_and_expand()
        .map_err(SimulationError::Rules)?;
    let decision = |action, category, index, rule_id, reason: &str| SimulationDecision {
        action,
        category,
        matched_rule_index: index,
        matched_rule_id: rule_id,
        reason: reason.to_string(),
    };
    match request {
        SimulationRequest::File {
            path,
            access,
            process,
        } => {
            for (index, rule) in pack.rules.rules.iter().enumerate() {
                if file_matches(rule, path, *access, process.as_deref()) {
                    let rule_id = rule.rule_id().ok();
                    return Ok(decision(
                        rule_action(rule.action),
                        SimulationCategory::File,
                        Some(index as u32),
                        rule_id,
                        "file-rule",
                    ));
                }
            }
            Ok(decision(
                SimulationAction::Unmatched,
                SimulationCategory::File,
                None,
                None,
                "file-no-rule",
            ))
        }
        SimulationRequest::Registry {
            path,
            access,
            process,
        } => {
            let path = crate::registry_rules::normalize_registry_path(path)
                .map_err(|e| SimulationError::InvalidRequest(e.to_string()))?;
            for (index, rule) in pack.registry_rules.rules.iter().enumerate() {
                if registry_matches(rule, &path, *access, process.as_deref()) {
                    let rule_id = rule.rule_id().ok();
                    return Ok(decision(
                        rule_action(rule.action),
                        SimulationCategory::Registry,
                        Some(index as u32),
                        rule_id,
                        "registry-rule",
                    ));
                }
            }
            Ok(decision(
                SimulationAction::Unmatched,
                SimulationCategory::Registry,
                None,
                None,
                "registry-no-rule",
            ))
        }
        SimulationRequest::RegistryValue {
            path,
            value,
            access,
            process,
        } => {
            let path = crate::registry_rules::normalize_registry_path(path)
                .map_err(|e| SimulationError::InvalidRequest(e.to_string()))?;
            let value = if value.eq_ignore_ascii_case("(Default)") {
                ""
            } else {
                value.as_str()
            };
            for (index, rule) in pack.registry_value_rules.rules.iter().enumerate() {
                if !rule.enabled
                    || rule_access_code(rule.access) & rule_access_code(*access) == 0
                    || !process_matches(rule.process.as_deref(), process.as_deref())
                    || !glob_match(&rule.path, &path)
                    || !value_name_matches(&rule.value, value)
                {
                    continue;
                }
                return Ok(decision(
                    rule_action(rule.action),
                    SimulationCategory::RegistryValue,
                    Some(index as u32),
                    None,
                    "registry-value-rule",
                ));
            }
            Ok(decision(
                SimulationAction::Unmatched,
                SimulationCategory::RegistryValue,
                None,
                None,
                "registry-value-no-rule",
            ))
        }
        SimulationRequest::Process { image } => {
            let image_name = image
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(image.as_str());
            for (index, rule) in pack.process_rules.rules.iter().enumerate() {
                if !rule.enabled || !glob_match(&rule.image, image_name) {
                    continue;
                }
                let action = match rule.action {
                    ProcessRuleAction::Block => SimulationAction::Block,
                    ProcessRuleAction::Allow => SimulationAction::Allow,
                };
                return Ok(decision(
                    action,
                    SimulationCategory::Process,
                    Some(index as u32),
                    None,
                    "process-rule",
                ));
            }
            Ok(decision(
                SimulationAction::Unmatched,
                SimulationCategory::Process,
                None,
                None,
                "process-no-rule",
            ))
        }
        SimulationRequest::Network { .. } => {
            for (index, rule) in pack.network_rules.rules.iter().enumerate() {
                if network_rule_matches(rule, request) {
                    return Ok(decision(
                        network_action(rule.action),
                        SimulationCategory::Network,
                        Some(index as u32),
                        None,
                        "network-rule",
                    ));
                }
            }
            if pack.network_rules.mode == NetworkRuleMode::AllowList {
                return Ok(decision(
                    SimulationAction::Block,
                    SimulationCategory::Network,
                    None,
                    None,
                    "network-allow-list-default",
                ));
            }
            Ok(decision(
                SimulationAction::Unmatched,
                SimulationCategory::Network,
                None,
                None,
                "network-extend",
            ))
        }
        SimulationRequest::Inbound { .. } => {
            for (index, rule) in pack.inbound_rules.rules.iter().enumerate() {
                if inbound_rule_matches(rule, request) {
                    return Ok(decision(
                        network_action(rule.action),
                        SimulationCategory::Inbound,
                        Some(index as u32),
                        None,
                        "inbound-rule",
                    ));
                }
            }
            Ok(decision(
                SimulationAction::Unmatched,
                SimulationCategory::Inbound,
                None,
                None,
                "inbound-no-rule",
            ))
        }
        SimulationRequest::Icmp {
            icmp_type,
            icmp_code,
            remote,
        } => {
            for (index, rule) in pack.icmp_rules.rules.iter().enumerate() {
                if icmp_rule_matches(rule, *icmp_type, *icmp_code, *remote) {
                    return Ok(decision(
                        network_action(rule.action),
                        SimulationCategory::Icmp,
                        Some(index as u32),
                        None,
                        "icmp-rule",
                    ));
                }
            }
            Ok(decision(
                SimulationAction::Unmatched,
                SimulationCategory::Icmp,
                None,
                None,
                "icmp-no-rule",
            ))
        }
    }
}
