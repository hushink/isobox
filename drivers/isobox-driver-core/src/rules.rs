//! Kernel file-rule wire format and path/process matching.

use alloc::vec;

use crate::wire::{read_string, read_u32, valid_box_id};

pub const RULE_WIRE_VERSION: u32 = 1;
pub const MAX_RULES: usize = 1024;
pub const RULE_ACTION_BLOCK: u32 = 0;
pub const RULE_ACTION_ISOLATE: u32 = 1;
pub const RULE_ACTION_ALLOW: u32 = 2;
pub const RULE_ACCESS_READ: u32 = 1;
pub const RULE_ACCESS_WRITE: u32 = 2;
pub const RULE_ACCESS_DELETE: u32 = 4;
pub const RULE_ACCESS_ANY: u32 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxRulesView<'a> {
    pub box_id: &'a [u8],
    pub rules: &'a [u8],
    pub rule_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireRule<'a> {
    pub enabled: u32,
    pub action: u32,
    pub access: u32,
    pub process: &'a [u8],
    pub path: &'a [u8],
}

pub fn next_rule<'a>(cursor: &mut &'a [u8]) -> Option<WireRule<'a>> {
    let buf = *cursor;
    let mut pos = 0;
    let enabled = read_u32(buf, &mut pos)?;
    if enabled > 1 {
        return None;
    }
    let action = read_u32(buf, &mut pos)?;
    if action > RULE_ACTION_ALLOW {
        return None;
    }
    let access = read_u32(buf, &mut pos)?;
    if access == 0 || access & !RULE_ACCESS_ANY != 0 {
        return None;
    }
    let process = read_string(buf, &mut pos)?;
    let path = read_string(buf, &mut pos)?;
    *cursor = &buf[pos..];
    Some(WireRule {
        enabled,
        action,
        access,
        process,
        path,
    })
}

pub fn parse_box_rules(buf: &[u8]) -> Option<BoxRulesView<'_>> {
    if buf.len() < 8 {
        return None;
    }
    let mut pos = 0;
    if read_u32(buf, &mut pos)? != RULE_WIRE_VERSION {
        return None;
    }
    let box_id = read_string(buf, &mut pos)?;
    if !valid_box_id(box_id) {
        return None;
    }
    let rule_count = read_u32(buf, &mut pos)?;
    if rule_count as usize > MAX_RULES {
        return None;
    }
    let rules_start = pos;
    let mut cursor = &buf[pos..];
    for _ in 0..rule_count {
        next_rule(&mut cursor)?;
    }
    if !cursor.is_empty() {
        return None;
    }
    Some(BoxRulesView {
        box_id,
        rules: &buf[rules_start..],
        rule_count,
    })
}

fn fold(c: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&c) {
        c - (b'a' as u16) + (b'A' as u16)
    } else {
        c
    }
}

/// Case-insensitive Windows glob matching. `*` and `?` stay within one path
/// component; `**` may cross separators.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn fnv_u32(hash: u64, value: u32) -> u64 {
    fnv_bytes(hash, &value.to_le_bytes())
}

fn fnv_units(hash: u64, units: &[u16]) -> u64 {
    let mut hash = fnv_u32(hash, units.len() as u32);
    for &unit in units {
        hash = fnv_bytes(hash, &fold(unit).to_le_bytes());
    }
    hash
}

/// Stable content ID for a file/registry rule, independent of its position in
/// the rule set and of ASCII case. Zero means "no rule ID" on the wire.
pub fn rule_id(action: u32, access: u32, process: &[u16], path: &[u16]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    hash = fnv_u32(hash, action);
    hash = fnv_u32(hash, access);
    // Hosts encode an omitted process pattern as "*" while the content hash
    // treats "no process filter" as empty.
    let process = if process == [b'*' as u16] {
        &[][..]
    } else {
        process
    };
    hash = fnv_units(hash, process);
    hash = fnv_units(hash, path);
    if hash == 0 {
        1
    } else {
        hash
    }
}

pub fn glob_match(pattern: &[u16], text: &[u16]) -> bool {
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

pub fn process_matches(pattern: &[u16], process: &[u16]) -> bool {
    if pattern.is_empty() || pattern == [b'*' as u16] {
        return true;
    }
    glob_match(pattern, process)
}

pub fn rule_matches(
    enabled: u32,
    action: u32,
    access: u32,
    process: &[u16],
    pattern: &[u16],
    path: &[u16],
    process_name: &[u16],
    access_mask: u32,
) -> bool {
    if enabled == 0 || action > RULE_ACTION_ALLOW || access & access_mask == 0 {
        return false;
    }
    if pattern.is_empty() {
        return false;
    }
    process_matches(process, process_name) && glob_match(pattern, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn put_u32(buf: &mut Vec<u8>, value: u32) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn put_str(buf: &mut Vec<u8>, value: &str) {
        let units: Vec<u16> = value.encode_utf16().collect();
        put_u32(buf, (units.len() * 2) as u32);
        for unit in units {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
    }

    fn make_rules(rules: &[(u32, u32, u32, &str, &str)]) -> Vec<u8> {
        let mut buf = Vec::new();
        put_u32(&mut buf, RULE_WIRE_VERSION);
        put_str(&mut buf, "ibx_0123456789ab");
        put_u32(&mut buf, rules.len() as u32);
        for (enabled, action, access, process, path) in rules {
            put_u32(&mut buf, *enabled);
            put_u32(&mut buf, *action);
            put_u32(&mut buf, *access);
            put_str(&mut buf, process);
            put_str(&mut buf, path);
        }
        buf
    }

    #[test]
    fn parses_valid_rules_and_rejects_malformed_payloads() {
        let bytes = make_rules(&[
            (
                1,
                RULE_ACTION_BLOCK,
                RULE_ACCESS_WRITE,
                "*",
                r"C:\Windows\System32\**",
            ),
            (
                1,
                RULE_ACTION_ISOLATE,
                RULE_ACCESS_ANY,
                "msedge.exe",
                r"C:\Edge\**",
            ),
        ]);
        let view = parse_box_rules(&bytes).unwrap();
        assert_eq!(view.rule_count, 2);
        let mut cursor = view.rules;
        let first = next_rule(&mut cursor).unwrap();
        assert_eq!(first.action, RULE_ACTION_BLOCK);
        assert_eq!(first.access, RULE_ACCESS_WRITE);
        let second = next_rule(&mut cursor).unwrap();
        assert_eq!(second.action, RULE_ACTION_ISOLATE);
        assert_eq!(second.access, RULE_ACCESS_ANY);
        assert!(cursor.is_empty());

        assert!(parse_box_rules(&[]).is_none());
        assert!(parse_box_rules(&bytes[..bytes.len() - 1]).is_none());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(parse_box_rules(&trailing).is_none());

        let mut bad_version = bytes.clone();
        bad_version[..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse_box_rules(&bad_version).is_none());

        let bad_action = make_rules(&[(1, 9, RULE_ACCESS_ANY, "*", r"C:\x")]);
        assert!(parse_box_rules(&bad_action).is_none());
        let bad_access = make_rules(&[(1, RULE_ACTION_BLOCK, 0, "*", r"C:\x")]);
        assert!(parse_box_rules(&bad_access).is_none());
        let bad_enabled = make_rules(&[(2, RULE_ACTION_BLOCK, RULE_ACCESS_ANY, "*", r"C:\x")]);
        assert!(parse_box_rules(&bad_enabled).is_none());
        let bad_id = {
            let mut buf = Vec::new();
            put_u32(&mut buf, RULE_WIRE_VERSION);
            put_str(&mut buf, "ibx_bad");
            put_u32(&mut buf, 0);
            buf
        };
        assert!(parse_box_rules(&bad_id).is_none());
    }

    #[test]
    fn glob_matches_paths_case_insensitively_with_segment_wildcards() {
        assert!(glob_match(
            &w(r"C:\Windows\System32\**"),
            &w(r"c:\windows\system32\drivers\etc\hosts")
        ));
        assert!(glob_match(
            &w(r"C:\Windows\System32\**"),
            &w(r"C:\Windows\System32")
        ));
        assert!(glob_match(
            &w(r"C:\Windows\System32\drivers\etc\*"),
            &w(r"C:\Windows\System32\drivers\etc\hosts")
        ));
        assert!(!glob_match(
            &w(r"C:\Windows\System32\drivers\etc\*"),
            &w(r"C:\Windows\System32\drivers\etc\sub\hosts")
        ));
        assert!(glob_match(&w(r"C:\Temp\*.exe"), &w(r"C:\Temp\a.EXE")));
        assert!(!glob_match(&w(r"C:\Temp\*.exe"), &w(r"C:\Temp\sub\a.exe")));
        assert!(glob_match(&w(r"C:\Temp\a?.txt"), &w(r"C:\Temp\ab.txt")));
        assert!(!glob_match(&w(r"C:\Temp\a?.txt"), &w(r"C:\Temp\a\.txt")));
    }

    #[test]
    fn rule_matching_checks_access_process_and_enabled() {
        let path = w(r"C:\Windows\System32\drivers\etc\hosts");
        let pattern = w(r"C:\Windows\System32\**");
        let edge = w("msedge.exe");
        let any = w("*");
        let node = w("node.exe");

        assert!(rule_matches(
            1,
            RULE_ACTION_BLOCK,
            RULE_ACCESS_WRITE,
            &any,
            &pattern,
            &path,
            &edge,
            RULE_ACCESS_WRITE
        ));
        assert!(rule_matches(
            1,
            RULE_ACTION_BLOCK,
            RULE_ACCESS_ANY,
            &"*".encode_utf16().collect::<Vec<_>>(),
            &pattern,
            &path,
            &[],
            RULE_ACCESS_READ
        ));
        assert!(!rule_matches(
            1,
            RULE_ACTION_BLOCK,
            RULE_ACCESS_READ,
            &any,
            &pattern,
            &path,
            &edge,
            RULE_ACCESS_WRITE
        ));
        assert!(!rule_matches(
            1,
            RULE_ACTION_BLOCK,
            RULE_ACCESS_ANY,
            &w("msedge.exe"),
            &pattern,
            &path,
            &node,
            RULE_ACCESS_WRITE
        ));
        assert!(!rule_matches(
            0,
            RULE_ACTION_BLOCK,
            RULE_ACCESS_ANY,
            &any,
            &pattern,
            &path,
            &edge,
            RULE_ACCESS_WRITE
        ));
    }
}
