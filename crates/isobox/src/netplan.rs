//! Pure translation of a network policy into WFP filter rules.

use std::net::IpAddr;

use crate::dns_policy::{DnsPolicy, DnsPolicyMode};
use crate::inbound_rules::InboundRuleSet;
use crate::net_rules::{NetworkProtocol, NetworkRuleAction, NetworkRuleMode, NetworkRuleSet};
use crate::policy::{Cidr, InboundPolicy, NetworkMode, NetworkPolicy};
use crate::proxy::{ProxyPolicy, ProxyPolicyMode};

const BLOCK_WEIGHT: u8 = 1;
const PERMIT_WEIGHT: u8 = 10;
const RULE_DEFAULT_BLOCK_WEIGHT: u8 = 15;
const RULE_PERMIT_WEIGHT: u8 = 20;
const INBOUND_RULE_PERMIT_WEIGHT: u8 = 20;
const DNS_BLOCK_WEIGHT: u8 = 25;
const DNS_ALLOW_WEIGHT: u8 = 27;
const PROXY_BLOCK_WEIGHT: u8 = 28;
const PROXY_ALLOW_WEIGHT: u8 = 29;
const RULE_BLOCK_WEIGHT: u8 = 30;
const INBOUND_RULE_BLOCK_WEIGHT: u8 = 30;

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
    /// IP protocol number (6 TCP, 17 UDP); None matches any protocol.
    pub protocol: Option<u8>,
    /// Exact destination port; None matches any port.
    pub remote_port: Option<u16>,
    /// Inclusive local (listening) port range for inbound filters.
    pub local_port_range: Option<(u16, u16)>,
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

/// Plans outbound filters for explicit network rule extensions. Explicit
/// blocks carry a higher weight than permits so they override both base and
/// rule-level allows.
pub fn plan_network_rule_filters(
    rules: &NetworkRuleSet,
    resolved_domains: &[(String, Vec<IpAddr>)],
) -> Vec<FilterRule> {
    let mut out = Vec::new();
    if rules.mode == NetworkRuleMode::AllowList {
        for ipv6 in [false, true] {
            out.push(FilterRule {
                ipv6,
                inbound: false,
                permit: false,
                weight: RULE_DEFAULT_BLOCK_WEIGHT,
                remote: None,
                protocol: None,
                remote_port: None,
                local_port_range: None,
            });
        }
    }
    for rule in rules.rules.iter().filter(|rule| rule.enabled) {
        let (permit, weight) = match rule.action {
            NetworkRuleAction::Allow => (true, RULE_PERMIT_WEIGHT),
            NetworkRuleAction::Block => (false, RULE_BLOCK_WEIGHT),
        };
        let protocol = match rule.protocol {
            NetworkProtocol::Any => None,
            NetworkProtocol::Tcp => Some(6),
            NetworkProtocol::Udp => Some(17),
        };
        let mut push = |ipv6: bool, remote: Option<RemoteAddr>| {
            out.push(FilterRule {
                ipv6,
                inbound: false,
                permit,
                weight,
                remote,
                protocol,
                remote_port: rule.port,
                local_port_range: None,
            });
        };
        if let Some(cidr) = &rule.cidr {
            let remote = addr_from_cidr(cidr);
            let ipv6 = matches!(remote, RemoteAddr::V6 { .. });
            push(ipv6, Some(remote));
        } else if let Some(domain) = &rule.domain {
            if let Some((_, ips)) = resolved_domains
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(domain))
            {
                for ip in ips {
                    let remote = addr_from_ip(*ip);
                    let ipv6 = matches!(remote, RemoteAddr::V6 { .. });
                    push(ipv6, Some(remote));
                }
            }
        } else {
            push(false, None);
            push(true, None);
        }
    }
    out
}

/// Plans inbound filters for explicit inbound rule extensions. Explicit blocks
/// carry a higher weight than allows so blocks override allows and base
/// inbound permits; explicit inbound allows override base inbound blocks.
pub fn plan_inbound_rule_filters(rules: &InboundRuleSet) -> Vec<FilterRule> {
    let mut out = Vec::new();
    for rule in rules.rules.iter().filter(|rule| rule.enabled) {
        let (permit, weight) = match rule.action {
            NetworkRuleAction::Allow => (true, INBOUND_RULE_PERMIT_WEIGHT),
            NetworkRuleAction::Block => (false, INBOUND_RULE_BLOCK_WEIGHT),
        };
        let protocol = match rule.protocol {
            NetworkProtocol::Any => None,
            NetworkProtocol::Tcp => Some(6),
            NetworkProtocol::Udp => Some(17),
        };
        let local_port_range = rule.port.map(|port| (port, rule.port_end.unwrap_or(port)));
        let mut push = |ipv6: bool, remote: Option<RemoteAddr>| {
            out.push(FilterRule {
                ipv6,
                inbound: true,
                permit,
                weight,
                remote,
                protocol,
                remote_port: None,
                local_port_range,
            });
        };
        if let Some(cidr) = &rule.cidr {
            let remote = addr_from_cidr(cidr);
            let ipv6 = matches!(remote, RemoteAddr::V6 { .. });
            push(ipv6, Some(remote));
        } else {
            push(false, None);
            push(true, None);
        }
    }
    out
}

/// Plans outbound WFP filters for a per-box DNS policy: plain DNS (TCP/UDP
/// 53) and, when `block_dot` is set, DNS-over-TLS (TCP 853). The block weight
/// sits above ordinary rule allows so DNS lockdown wins, while resolver
/// exceptions sit below explicit rule blocks so explicit blocks still win.
pub fn plan_dns_policy_filters(policy: &DnsPolicy) -> Vec<FilterRule> {
    let mut out = Vec::new();
    let block_dns = matches!(
        policy.mode,
        DnsPolicyMode::DenyAll | DnsPolicyMode::AllowList
    );
    let mut push_block = |protocol: u8, port: u16| {
        for ipv6 in [false, true] {
            out.push(FilterRule {
                ipv6,
                inbound: false,
                permit: false,
                weight: DNS_BLOCK_WEIGHT,
                remote: None,
                protocol: Some(protocol),
                remote_port: Some(port),
                local_port_range: None,
            });
        }
    };
    if block_dns {
        push_block(6, 53);
        push_block(17, 53);
    }
    if policy.block_dot {
        push_block(6, 853);
    }
    if policy.mode == DnsPolicyMode::AllowList {
        for server in &policy.servers {
            let remote = addr_from_ip(*server);
            let ipv6 = matches!(remote, RemoteAddr::V6 { .. });
            let mut ports: Vec<(u8, u16)> = vec![(6, 53), (17, 53)];
            if policy.block_dot {
                ports.push((6, 853));
            }
            for (protocol, port) in ports {
                out.push(FilterRule {
                    ipv6,
                    inbound: false,
                    permit: true,
                    weight: DNS_ALLOW_WEIGHT,
                    remote: Some(remote.clone()),
                    protocol: Some(protocol),
                    remote_port: Some(port),
                    local_port_range: None,
                });
            }
        }
    }
    out
}

/// Plans fail-closed outbound WFP filters for a forced local SOCKS5 proxy:
/// all outbound connects are blocked except TCP to the loopback proxy endpoint.
/// The block weight sits above base/DNS/rule allows and the proxy permit sits
/// below explicit rule blocks, so an explicit block still wins.
pub fn plan_proxy_policy_filters(policy: &ProxyPolicy) -> Vec<FilterRule> {
    if policy.mode != ProxyPolicyMode::LocalSocks5 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for ipv6 in [false, true] {
        out.push(FilterRule {
            ipv6,
            inbound: false,
            permit: false,
            weight: PROXY_BLOCK_WEIGHT,
            remote: None,
            protocol: None,
            remote_port: None,
            local_port_range: None,
        });
    }
    out.push(FilterRule {
        ipv6: false,
        inbound: false,
        permit: true,
        weight: PROXY_ALLOW_WEIGHT,
        remote: Some(RemoteAddr::V4 {
            addr: u32::from(std::net::Ipv4Addr::LOCALHOST),
            mask: u32::MAX,
        }),
        protocol: Some(6),
        remote_port: Some(policy.port),
        local_port_range: None,
    });
    out
}

fn permit_rule(remote: RemoteAddr, inbound: bool) -> FilterRule {
    let ipv6 = matches!(remote, RemoteAddr::V6 { .. });
    FilterRule {
        ipv6,
        inbound,
        permit: true,
        weight: PERMIT_WEIGHT,
        remote: Some(remote),
        protocol: None,
        remote_port: None,
        local_port_range: None,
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
            protocol: None,
            remote_port: None,
            local_port_range: None,
        },
        FilterRule {
            ipv6: true,
            inbound,
            permit: false,
            weight: BLOCK_WEIGHT,
            remote: None,
            protocol: None,
            remote_port: None,
            local_port_range: None,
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
