//! ICMP type/code/remote rule wire format and callout matching.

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
