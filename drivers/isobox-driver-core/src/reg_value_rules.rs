//! Registry value-level rule wire format and matching.

use crate::rules::{glob_match, rule_matches};
use crate::wire::{read_string, read_u32, valid_box_id};

pub const VALUE_RULE_WIRE_VERSION: u32 = 1;
pub const MAX_VALUE_RULES: usize = 1024;
pub const VALUE_RULE_ACTION_BLOCK: u32 = 0;
pub const VALUE_RULE_ACTION_ISOLATE: u32 = 1;
pub const VALUE_RULE_ACTION_ALLOW: u32 = 2;
pub const VALUE_RULE_ACCESS_READ: u32 = 1;
pub const VALUE_RULE_ACCESS_WRITE: u32 = 2;
pub const VALUE_RULE_ACCESS_DELETE: u32 = 4;
pub const VALUE_RULE_ACCESS_ANY: u32 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxValueRulesView<'a> {
    pub box_id: &'a [u8],
    pub rules: &'a [u8],
    pub rule_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireValueRule<'a> {
    pub enabled: u32,
    pub action: u32,
    pub access: u32,
    pub process: &'a [u8],
    pub path: &'a [u8],
    pub value: &'a [u8],
}

pub fn next_value_rule<'a>(cursor: &mut &'a [u8]) -> Option<WireValueRule<'a>> {
    let buf = *cursor;
    let mut pos = 0;
    let enabled = read_u32(buf, &mut pos)?;
    if enabled > 1 {
        return None;
    }
    let action = read_u32(buf, &mut pos)?;
    if action > VALUE_RULE_ACTION_ALLOW {
        return None;
    }
    let access = read_u32(buf, &mut pos)?;
    if access == 0 || access & !VALUE_RULE_ACCESS_ANY != 0 {
        return None;
    }
    let process = read_string(buf, &mut pos)?;
    let path = read_string(buf, &mut pos)?;
    let value = read_string(buf, &mut pos)?;
    *cursor = &buf[pos..];
    Some(WireValueRule {
        enabled,
        action,
        access,
        process,
        path,
        value,
    })
}

pub fn parse_box_value_rules(buf: &[u8]) -> Option<BoxValueRulesView<'_>> {
    if buf.len() < 8 || buf.len() > crate::wire::MAX_PAYLOAD_BYTES {
        return None;
    }
    let mut pos = 0;
    if read_u32(buf, &mut pos)? != VALUE_RULE_WIRE_VERSION {
        return None;
    }
    let box_id = read_string(buf, &mut pos)?;
    if !valid_box_id(box_id) {
        return None;
    }
    let rule_count = read_u32(buf, &mut pos)?;
    if rule_count as usize > MAX_VALUE_RULES {
        return None;
    }
    let rules_start = pos;
    let mut cursor = &buf[pos..];
    for _ in 0..rule_count {
        next_value_rule(&mut cursor)?;
    }
    if !cursor.is_empty() {
        return None;
    }
    Some(BoxValueRulesView {
        box_id,
        rules: &buf[rules_start..],
        rule_count,
    })
}

pub const DEFAULT_VALUE_NAME: &str = "(Default)";

fn fold(unit: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&unit) {
        unit - (b'a' as u16) + (b'A' as u16)
    } else {
        unit
    }
}

fn is_default_pattern(pattern: &[u16]) -> bool {
    const LIT: &[u8] = b"(Default)";
    pattern.len() == LIT.len()
        && pattern
            .iter()
            .zip(LIT)
            .all(|(&unit, &byte)| fold(unit) == fold(u16::from(byte)))
}

pub fn value_name_matches(pattern: &[u16], value: &[u16]) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if is_default_pattern(pattern) {
        return value.is_empty();
    }
    glob_match(pattern, value)
}

pub fn value_hidden_from_enum(action: u32, is_virtual: bool) -> bool {
    match action {
        VALUE_RULE_ACTION_BLOCK => true,
        VALUE_RULE_ACTION_ISOLATE => !is_virtual,
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn value_rule_matches(
    enabled: u32,
    action: u32,
    access: u32,
    process: &[u16],
    path_pattern: &[u16],
    value_pattern: &[u16],
    path: &[u16],
    value: &[u16],
    process_name: &[u16],
    access_mask: u32,
) -> bool {
    rule_matches(
        enabled,
        action,
        access,
        process,
        path_pattern,
        path,
        process_name,
        access_mask,
    ) && value_name_matches(value_pattern, value)
}
