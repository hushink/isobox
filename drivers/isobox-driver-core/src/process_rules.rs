//! Kernel process-creation rule wire format and image-name matching.

use crate::rules::glob_match;
use crate::wire::{read_string, read_u32, valid_box_id};

pub const BOX_PROCESS_RULES_WIRE_VERSION: u32 = 1;
pub const MAX_PROCESS_RULES: usize = 1024;
pub const PROCESS_RULE_ACTION_BLOCK: u32 = 0;
pub const PROCESS_RULE_ACTION_ALLOW: u32 = 1;
const MAX_IMAGE_UNITS: usize = 260;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxProcessRulesView<'a> {
    pub box_id: &'a [u8],
    pub sid: &'a [u8],
    pub rules: &'a [u8],
    pub rule_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireProcessRule<'a> {
    pub enabled: u32,
    pub action: u32,
    pub image: &'a [u8],
}

fn valid_image_pattern(bytes: &[u8]) -> bool {
    if bytes.len() < 2 || bytes.len() % 2 != 0 || bytes.len() / 2 > MAX_IMAGE_UNITS {
        return false;
    }
    for chunk in bytes.chunks_exact(2) {
        let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
        if unit < 0x20
            || unit == 0x7F
            || (0x80..=0x9F).contains(&unit)
            || unit == b'\\' as u16
            || unit == b'/' as u16
            || unit == b':' as u16
        {
            return false;
        }
    }
    true
}

pub fn next_process_rule<'a>(cursor: &mut &'a [u8]) -> Option<WireProcessRule<'a>> {
    let buf = *cursor;
    let mut pos = 0;
    let enabled = read_u32(buf, &mut pos)?;
    if enabled > 1 {
        return None;
    }
    let action = read_u32(buf, &mut pos)?;
    if action > PROCESS_RULE_ACTION_ALLOW {
        return None;
    }
    let image = read_string(buf, &mut pos)?;
    if !valid_image_pattern(image) {
        return None;
    }
    *cursor = &buf[pos..];
    Some(WireProcessRule {
        enabled,
        action,
        image,
    })
}

pub fn parse_box_process_rules(buf: &[u8]) -> Option<BoxProcessRulesView<'_>> {
    if buf.len() < 8 || buf.len() > crate::wire::MAX_PAYLOAD_BYTES {
        return None;
    }
    let mut pos = 0;
    if read_u32(buf, &mut pos)? != BOX_PROCESS_RULES_WIRE_VERSION {
        return None;
    }
    let box_id = read_string(buf, &mut pos)?;
    if !valid_box_id(box_id) {
        return None;
    }
    let sid = read_string(buf, &mut pos)?;
    crate::sid::parse_sid_utf16(sid)?;
    let rule_count = read_u32(buf, &mut pos)?;
    if rule_count as usize > MAX_PROCESS_RULES {
        return None;
    }
    let rules_start = pos;
    let mut cursor = &buf[pos..];
    for _ in 0..rule_count {
        next_process_rule(&mut cursor)?;
    }
    if !cursor.is_empty() {
        return None;
    }
    Some(BoxProcessRulesView {
        box_id,
        sid,
        rules: &buf[rules_start..],
        rule_count,
    })
}

/// Final path component (supports both DOS and NT separators).
pub fn image_name_from_path(path: &[u16]) -> &[u16] {
    match path
        .iter()
        .rposition(|&unit| unit == b'\\' as u16 || unit == b'/' as u16)
    {
        Some(pos) => &path[pos + 1..],
        None => path,
    }
}

/// Returns the matching rule action when an enabled rule's image glob matches.
pub fn process_rule_action(
    enabled: u32,
    action: u32,
    image_pattern: &[u16],
    image_name: &[u16],
) -> Option<u32> {
    if enabled != 1
        || action > PROCESS_RULE_ACTION_ALLOW
        || image_pattern.is_empty()
        || image_name.is_empty()
    {
        return None;
    }
    glob_match(image_pattern, image_name).then_some(action)
}
