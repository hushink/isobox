//! Pure translation of a network policy into WFP filter rules.

use std::net::IpAddr;

use crate::policy::{Cidr, InboundPolicy, NetworkMode, NetworkPolicy};

const BLOCK_WEIGHT: u8 = 1;
const PERMIT_WEIGHT: u8 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteAddr {
    /// Host byte order IPv4 network address and mask.
    V4 {
        addr: u32,
        mask: u32,
    },
    V6 {
        addr: [u8; 16],
        prefix: u8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterRule {
    pub ipv6: bool,
    /// True for ALE_AUTH_RECV_ACCEPT (inbound) filters.
    pub inbound: bool,
    pub permit: bool,
    pub weight: u8,
    pub remote: Option<RemoteAddr>,
}

pub fn plan_network_filters(policy: &NetworkPolicy) -> Vec<FilterRule> {
    plan_network_filters_resolved(policy, &[])
}

/// Like [`plan_network_filters`], adding one permit rule per resolved domain
/// address (already expanded to host addresses by the caller).
pub fn plan_network_filters_resolved(
    policy: &NetworkPolicy,
    resolved_domains: &[IpAddr],
) -> Vec<FilterRule> {
    let mut rules = match policy.mode {
        NetworkMode::AllowAll => Vec::new(),
        NetworkMode::DenyAll => base_block_rules(false),
        NetworkMode::AllowList => {
            let mut rules = base_block_rules(false);
            for cidr in &policy.cidrs {
                rules.push(permit_rule(addr_from_cidr(cidr), false));
            }
            for ip in resolved_domains {
                rules.push(permit_rule(addr_from_ip(*ip), false));
            }
            rules
        }
    };
    rules.extend(plan_inbound_rules(&policy.inbound));
    rules
}

fn plan_inbound_rules(inbound: &InboundPolicy) -> Vec<FilterRule> {
    match inbound.mode {
        NetworkMode::AllowAll => Vec::new(),
        NetworkMode::DenyAll => base_block_rules(true),
        NetworkMode::AllowList => {
            let mut rules = base_block_rules(true);
            for cidr in &inbound.cidrs {
                rules.push(permit_rule(addr_from_cidr(cidr), true));
            }
            rules
        }
    }
}

fn permit_rule(remote: RemoteAddr, inbound: bool) -> FilterRule {
    let ipv6 = matches!(remote, RemoteAddr::V6 { .. });
    FilterRule {
        ipv6,
        inbound,
        permit: true,
        weight: PERMIT_WEIGHT,
        remote: Some(remote),
    }
}

fn addr_from_ip(ip: IpAddr) -> RemoteAddr {
    match ip {
        IpAddr::V4(a) => RemoteAddr::V4 {
            addr: u32::from(a),
            mask: u32::MAX,
        },
        IpAddr::V6(a) => RemoteAddr::V6 {
            addr: a.octets(),
            prefix: 128,
        },
    }
}

fn base_block_rules(inbound: bool) -> Vec<FilterRule> {
    vec![
        FilterRule {
            ipv6: false,
            inbound,
            permit: false,
            weight: BLOCK_WEIGHT,
            remote: None,
        },
        FilterRule {
            ipv6: true,
            inbound,
            permit: false,
            weight: BLOCK_WEIGHT,
            remote: None,
        },
    ]
}

fn addr_from_cidr(cidr: &Cidr) -> RemoteAddr {
    let prefix = cidr.prefix();
    match cidr.addr() {
        IpAddr::V4(a) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            RemoteAddr::V4 {
                addr: u32::from(a) & mask,
                mask,
            }
        }
        IpAddr::V6(a) => {
            let mut octets = a.octets();
            let bits = prefix as usize;
            for (i, byte) in octets.iter_mut().enumerate() {
                let start = i * 8;
                if start >= bits {
                    *byte = 0;
                } else if start + 8 > bits {
                    let keep = bits - start;
                    *byte &= 0xFFu8 << (8 - keep);
                }
            }
            RemoteAddr::V6 {
                addr: octets,
                prefix,
            }
        }
    }
}

/// ICMP echo policy forwarded to the kernel callout driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcmpPlan {
    AllowAll,
    DenyAll,
    AllowList(Vec<IcmpCidr>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpCidr {
    /// 4 bytes for IPv4 (zero padded), 16 bytes for IPv6.
    pub addr: [u8; 16],
    pub prefix: u8,
    pub is_v6: bool,
}

impl IcmpCidr {
    fn from_ip(ip: IpAddr, prefix: u8) -> Self {
        let mut addr = [0u8; 16];
        let is_v6 = match ip {
            IpAddr::V4(a) => {
                addr[..4].copy_from_slice(&a.octets());
                false
            }
            IpAddr::V6(a) => {
                addr = a.octets();
                true
            }
        };
        IcmpCidr {
            addr,
            prefix,
            is_v6,
        }
    }
}

pub fn plan_icmp_policy(policy: &NetworkPolicy, resolved_domains: &[IpAddr]) -> IcmpPlan {
    match policy.mode {
        NetworkMode::AllowAll => IcmpPlan::AllowAll,
        NetworkMode::DenyAll => IcmpPlan::DenyAll,
        NetworkMode::AllowList => {
            let mut cidrs: Vec<IcmpCidr> = policy
                .cidrs
                .iter()
                .map(|c| IcmpCidr::from_ip(c.addr(), c.prefix()))
                .collect();
            for ip in resolved_domains {
                let prefix = if ip.is_ipv6() { 128 } else { 32 };
                cidrs.push(IcmpCidr::from_ip(*ip, prefix));
            }
            IcmpPlan::AllowList(cidrs)
        }
    }
}
