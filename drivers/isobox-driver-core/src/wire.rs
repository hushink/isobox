//! Wire protocol parser shared by the kernel driver and host tests.
//! Matches `crates/isobox/src/driver.rs` protocol version 2.

pub const WIRE_VERSION: u32 = 2;
pub const WIRE_FLAG_FILES: u32 = 1;
pub const WIRE_FLAG_DENY_WRITES: u32 = 2;
pub const MAX_MAPPINGS: usize = 4096;
pub const MAX_STRING_BYTES: usize = 32768;
pub const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxPolicyView<'a> {
    pub flags: u32,
    pub sid: &'a [u8],
    pub box_id: &'a [u8],
    pub box_dir: &'a [u8],
    pub profile_dir: &'a [u8],
    pub mappings: &'a [u8],
    pub mapping_count: u32,
    pub registry_mappings: &'a [u8],
    pub registry_mapping_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireMapping<'a> {
    pub access: u32,
    pub path: &'a [u8],
}

pub(crate) fn read_u32(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(u32::from_le_bytes(bytes))
}

fn valid_utf16(bytes: &[u8]) -> bool {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) || bytes.len() > MAX_STRING_BYTES {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let unit = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        i += 2;
        if unit == 0 {
            return false;
        }
        if (0xD800..=0xDBFF).contains(&unit) {
            if i >= bytes.len() {
                return false;
            }
            let low = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
            if !(0xDC00..=0xDFFF).contains(&low) {
                return false;
            }
            i += 2;
        } else if (0xDC00..=0xDFFF).contains(&unit) {
            return false;
        }
    }
    true
}

pub(crate) fn read_string<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = read_u32(buf, pos)? as usize;
    let end = pos.checked_add(len)?;
    let slice = buf.get(*pos..end)?;
    if !valid_utf16(slice) {
        return None;
    }
    *pos = end;
    Some(slice)
}

pub(crate) fn valid_box_id(bytes: &[u8]) -> bool {
    if bytes.len() != 32 {
        return false;
    }
    let units: [u16; 16] = core::array::from_fn(|i| u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]));
    if units[..4] != [b'i' as u16, b'b' as u16, b'x' as u16, b'_' as u16] {
        return false;
    }
    units[4..].iter().all(|&u| {
        (u >= b'0' as u16 && u <= b'9' as u16) || (u >= b'a' as u16 && u <= b'f' as u16)
    })
}

pub fn next_mapping<'a>(cursor: &mut &'a [u8]) -> Option<WireMapping<'a>> {
    let mut pos = 0;
    let buf = *cursor;
    let access = read_u32(buf, &mut pos)?;
    if access > 1 {
        return None;
    }
    let path = read_string(buf, &mut pos)?;
    *cursor = &buf[pos..];
    Some(WireMapping { access, path })
}

pub fn parse_box_policy(buf: &[u8]) -> Option<BoxPolicyView<'_>> {
    if buf.len() < 8 || buf.len() > MAX_PAYLOAD_BYTES {
        return None;
    }
    let mut pos = 0;
    if read_u32(buf, &mut pos)? != WIRE_VERSION {
        return None;
    }
    let flags = read_u32(buf, &mut pos)?;
    if flags & !(WIRE_FLAG_FILES | WIRE_FLAG_DENY_WRITES) != 0 {
        return None;
    }
    if flags & WIRE_FLAG_DENY_WRITES != 0 && flags & WIRE_FLAG_FILES == 0 {
        return None;
    }
    let sid = read_string(buf, &mut pos)?;
    let box_id = read_string(buf, &mut pos)?;
    if !valid_box_id(box_id) {
        return None;
    }
    let box_dir = read_string(buf, &mut pos)?;
    let profile_dir = read_string(buf, &mut pos)?;
    let mapping_count = read_u32(buf, &mut pos)?;
    if mapping_count as usize > MAX_MAPPINGS {
        return None;
    }
    let mappings_start = pos;
    let mut cursor = &buf[pos..];
    for _ in 0..mapping_count {
        next_mapping(&mut cursor)?;
    }
    let mappings_len = buf.len() - cursor.len() - mappings_start;
    let mut after = buf.len() - cursor.len();
    let registry_mapping_count = read_u32(buf, &mut after)?;
    if registry_mapping_count as usize > MAX_MAPPINGS {
        return None;
    }
    let registry_start = after;
    let mut reg_cursor = &buf[after..];
    for _ in 0..registry_mapping_count {
        next_mapping(&mut reg_cursor)?;
    }
    if !reg_cursor.is_empty() {
        return None;
    }
    Some(BoxPolicyView {
        flags,
        sid,
        box_id,
        box_dir,
        profile_dir,
        mappings: &buf[mappings_start..mappings_start + mappings_len],
        mapping_count,
        registry_mappings: &buf[registry_start..],
        registry_mapping_count,
    })
}

pub fn parse_remove_box(buf: &[u8]) -> Option<&[u8]> {
    if buf.len() < 8 || buf.len() > MAX_PAYLOAD_BYTES {
        return None;
    }
    let mut pos = 0;
    if read_u32(buf, &mut pos)? != WIRE_VERSION {
        return None;
    }
    let box_id = read_string(buf, &mut pos)?;
    if !valid_box_id(box_id) || pos != buf.len() {
        return None;
    }
    Some(box_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_str(buf: &mut Vec<u8>, s: &str) {
        let units: Vec<u16> = s.encode_utf16().collect();
        put_u32(buf, (units.len() * 2) as u32);
        for u in units {
            buf.extend_from_slice(&u.to_le_bytes());
        }
    }

    fn make_policy(flags: u32, mappings: &[(&str, u32)], regs: &[(&str, u32)]) -> Vec<u8> {
        let mut b = Vec::new();
        put_u32(&mut b, WIRE_VERSION);
        put_u32(&mut b, flags);
        put_str(&mut b, "S-1-5-21-1-2-3-1001");
        put_str(&mut b, "ibx_0123456789ab");
        put_str(&mut b, r"C:\isobox\boxes\ibx_0123456789ab");
        put_str(&mut b, r"C:\isobox\boxes\ibx_0123456789ab\profile");
        put_u32(&mut b, mappings.len() as u32);
        for (p, a) in mappings {
            put_u32(&mut b, *a);
            put_str(&mut b, p);
        }
        put_u32(&mut b, regs.len() as u32);
        for (p, a) in regs {
            put_u32(&mut b, *a);
            put_str(&mut b, p);
        }
        b
    }

    #[test]
    fn parses_valid_policy_and_registry_mappings() {
        let b = make_policy(
            WIRE_FLAG_FILES | WIRE_FLAG_DENY_WRITES,
            &[(r"C:\Data\Input", 0)],
            &[(r"HKLM\SOFTWARE\Test", 1)],
        );
        let v = parse_box_policy(&b).expect("valid policy");
        assert_eq!(v.flags, 3);
        assert_eq!(v.mapping_count, 1);
        assert_eq!(v.registry_mapping_count, 1);
        let mut c = v.registry_mappings;
        let m = next_mapping(&mut c).unwrap();
        assert_eq!(m.access, 1);
        assert!(c.is_empty());
        let b = make_policy(0, &[], &[]);
        let v = parse_box_policy(&b).unwrap();
        assert_eq!(v.mapping_count, 0);
        assert_eq!(v.registry_mapping_count, 0);
    }

    #[test]
    fn rejects_malformed_policy_payloads() {
        assert!(parse_box_policy(&[]).is_none());
        let mut b = make_policy(0, &[], &[]);
        let len = b.len();
        assert!(parse_box_policy(&b[..len - 1]).is_none());
        b.push(0);
        assert!(parse_box_policy(&b).is_none());
        let mut bad = make_policy(0, &[], &[]);
        bad[0..4].copy_from_slice(&3u32.to_le_bytes());
        assert!(parse_box_policy(&bad).is_none());
        let bad = make_policy(4, &[], &[]);
        assert!(parse_box_policy(&bad).is_none());
        let bad = make_policy(WIRE_FLAG_DENY_WRITES, &[], &[]);
        assert!(parse_box_policy(&bad).is_none());
        let bad = make_policy(WIRE_FLAG_FILES, &[(r"C:\x", 2)], &[]);
        assert!(parse_box_policy(&bad).is_none());
        // odd string length
        let mut bad = make_policy(0, &[], &[]);
        bad[8..12].copy_from_slice(&3u32.to_le_bytes());
        assert!(parse_box_policy(&bad).is_none());
        // non-canonical box id
        let mut bad = Vec::new();
        put_u32(&mut bad, WIRE_VERSION);
        put_u32(&mut bad, 0);
        put_str(&mut bad, "S-1-5-21-1");
        put_str(&mut bad, "ibx_0123456789AB");
        put_str(&mut bad, r"C:\box");
        put_str(&mut bad, r"C:\box\profile");
        put_u32(&mut bad, 0);
        put_u32(&mut bad, 0);
        assert!(parse_box_policy(&bad).is_none());
        // invalid UTF-16 lone high surrogate in SID
        let mut bad = Vec::new();
        put_u32(&mut bad, WIRE_VERSION);
        put_u32(&mut bad, 0);
        put_u32(&mut bad, 2);
        bad.extend_from_slice(&0xD800u16.to_le_bytes());
        put_str(&mut bad, "ibx_0123456789ab");
        put_str(&mut bad, r"C:\box");
        put_str(&mut bad, r"C:\box\profile");
        put_u32(&mut bad, 0);
        put_u32(&mut bad, 0);
        assert!(parse_box_policy(&bad).is_none());
    }

    #[test]
    fn parses_and_rejects_remove_box_payloads() {
        let mut b = Vec::new();
        put_u32(&mut b, WIRE_VERSION);
        put_str(&mut b, "ibx_0123456789ab");
        assert_eq!(parse_remove_box(&b).unwrap().len(), 32);
        let mut bad = b.clone();
        let len = bad.len();
        bad[len - 2] = b'x';
        assert!(parse_remove_box(&bad).is_none());
        let mut trailing = b.clone();
        trailing.push(0);
        assert!(parse_remove_box(&trailing).is_none());
        assert!(parse_remove_box(&b[..b.len() - 1]).is_none());
    }
}
