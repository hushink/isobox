//! ICMP type/code/remote rule wire format and callout matching.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::icmp::{cidr_matches, Cidr};
use crate::wire::{read_string, read_u32, valid_box_id};

pub const ICMP_RULE_WIRE_VERSION: u32 = 1;
pub const MAX_ICMP_RULES: usize = 256;
pub const ICMP_RULE_ACTION_BLOCK: u32 = 0;
pub const ICMP_RULE_ACTION_ALLOW: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxIcmpRulesView<'a> {
    pub box_id: &'a [u8],
    pub sid: &'a [u8],
    pub rules: &'a [u8],
    pub rule_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireIcmpRule {
    pub enabled: u32,
    pub action: u32,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub cidr: Option<Cidr>,
}

pub fn next_icmp_rule(cursor: &mut &[u8]) -> Option<WireIcmpRule> {
    let buf = *cursor;
    let mut pos = 0;
    let enabled = read_u32(buf, &mut pos)?;
    if enabled > 1 {
        return None;
    }
    let action = read_u32(buf, &mut pos)?;
    if action > ICMP_RULE_ACTION_ALLOW {
        return None;
    }
    let type_raw = read_u32(buf, &mut pos)?;
    let icmp_type = match type_raw {
        u32::MAX => None,
        0..=255 => Some(type_raw as u8),
        _ => return None,
    };
    let code_raw = read_u32(buf, &mut pos)?;
    let icmp_code = match code_raw {
        u32::MAX => None,
        0..=255 => Some(code_raw as u8),
        _ => return None,
    };
    if icmp_code.is_some() && icmp_type.is_none() {
        return None;
    }
    let family = read_u32(buf, &mut pos)?;
    let prefix = read_u32(buf, &mut pos)?;
    let end = pos.checked_add(16)?;
    if end > buf.len() {
        return None;
    }
    let mut addr = [0u8; 16];
    addr.copy_from_slice(&buf[pos..end]);
    pos = end;
    let cidr = match family {
        0 => {
            if prefix != 0 || addr.iter().any(|&b| b != 0) {
                return None;
            }
            None
        }
        4 => {
            if prefix > 32 || addr[4..].iter().any(|&b| b != 0) {
                return None;
            }
            Some(Cidr {
                addr,
                prefix: prefix as u8,
                is_v6: false,
            })
        }
        6 => {
            if prefix > 128 {
                return None;
            }
            Some(Cidr {
                addr,
                prefix: prefix as u8,
                is_v6: true,
            })
        }
        _ => return None,
    };
    *cursor = &buf[pos..];
    Some(WireIcmpRule {
        enabled,
        action,
        icmp_type,
        icmp_code,
        cidr,
    })
}

pub fn parse_box_icmp_rules(buf: &[u8]) -> Option<BoxIcmpRulesView<'_>> {
    if buf.len() < 8 || buf.len() > crate::wire::MAX_PAYLOAD_BYTES {
        return None;
    }
    let mut pos = 0;
    if read_u32(buf, &mut pos)? != ICMP_RULE_WIRE_VERSION {
        return None;
    }
    let box_id = read_string(buf, &mut pos)?;
    if !valid_box_id(box_id) {
        return None;
    }
    let sid = read_string(buf, &mut pos)?;
    crate::sid::parse_sid_utf16(sid)?;
    let rule_count = read_u32(buf, &mut pos)?;
    if rule_count as usize > MAX_ICMP_RULES {
        return None;
    }
    let rules_start = pos;
    let mut cursor = &buf[pos..];
    for _ in 0..rule_count {
        next_icmp_rule(&mut cursor)?;
    }
    if !cursor.is_empty() {
        return None;
    }
    Some(BoxIcmpRulesView {
        box_id,
        sid,
        rules: &buf[rules_start..],
        rule_count,
    })
}

fn push_ipv6(out: &mut String, bytes: &[u8]) {
    let mut groups = [0u16; 8];
    for (index, group) in groups.iter_mut().enumerate() {
        *group = u16::from_be_bytes([bytes[index * 2], bytes[index * 2 + 1]]);
    }
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut i = 0usize;
    while i < 8 {
        if groups[i] == 0 {
            let start = i;
            while i < 8 && groups[i] == 0 {
                i += 1;
            }
            let len = i - start;
            if len > best_len {
                best_len = len;
                best_start = start;
            }
        } else {
            i += 1;
        }
    }
    let mut i = 0usize;
    let mut need_colon = false;
    while i < 8 {
        if best_len >= 2 && i == best_start {
            out.push_str("::");
            i += best_len;
            need_colon = false;
            continue;
        }
        if need_colon {
            out.push(':');
        }
        let _ = write!(out, "{:x}", groups[i]);
        need_colon = true;
        i += 1;
    }
}

/// Formats a network audit target such as `icmp:8:0->203.0.113.9`.
pub fn audit_path(
    is_v6: bool,
    icmp_type: u8,
    icmp_code: Option<u8>,
    remote: &[u8],
) -> Option<Vec<u16>> {
    let expected = if is_v6 { 16 } else { 4 };
    if remote.len() != expected {
        return None;
    }
    let mut out = String::new();
    out.push_str(if is_v6 { "icmp6:" } else { "icmp:" });
    let _ = write!(out, "{icmp_type}");
    if let Some(code) = icmp_code {
        let _ = write!(out, ":{code}");
    }
    out.push_str("->");
    if is_v6 {
        push_ipv6(&mut out, remote);
    } else {
        let _ = write!(out, "{}.{}.{}.{}", remote[0], remote[1], remote[2], remote[3]);
    }
    Some(out.encode_utf16().collect())
}

pub fn icmp_rule_matches(
    enabled: u32,
    rule_type: Option<u8>,
    rule_code: Option<u8>,
    cidr: Option<&Cidr>,
    packet_type: u8,
    packet_code: Option<u8>,
    remote: &[u8],
) -> bool {
    if enabled != 1 {
        return false;
    }
    if let Some(expected) = rule_type {
        if expected != packet_type {
            return false;
        }
    }
    if let Some(expected) = rule_code {
        if packet_code != Some(expected) {
            return false;
        }
    }
    if let Some(cidr) = cidr {
        if !cidr_matches(cidr, remote) {
            return false;
        }
    }
    true
}
