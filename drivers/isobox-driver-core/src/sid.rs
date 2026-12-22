//! SID string -> binary SID parser (UTF-16LE wire bytes input).

use alloc::vec::Vec;

pub const SID_MAX_BYTES: usize = 68;

fn parse_u64(text: &[u16], pos: &mut usize, max: u64) -> Option<u64> {
    let start = *pos;
    let mut value = 0u64;
    while *pos < text.len() {
        let c = text[*pos];
        if !(b'0' as u16..=b'9' as u16).contains(&c) {
            break;
        }
        let d = (c - b'0' as u16) as u64;
        if value > max / 10 {
            return None;
        }
        value *= 10;
        if value > max - d {
            return None;
        }
        value += d;
        *pos += 1;
    }
    if *pos == start {
        None
    } else {
        Some(value)
    }
}

pub fn parse_sid_utf16(bytes: &[u8]) -> Option<([u8; SID_MAX_BYTES], usize)> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    if units.len() < 4 || (units[0] != b'S' as u16 && units[0] != b's' as u16) || units[1] != b'-' as u16 {
        return None;
    }
    let mut pos = 2;
    let revision = parse_u64(&units, &mut pos, 0xFF)?;
    if pos >= units.len() || units[pos] != b'-' as u16 {
        return None;
    }
    pos += 1;
    let authority = parse_u64(&units, &mut pos, 0x0000_FFFF_FFFF_FFFF)?;
    let mut subauth = [0u32; 15];
    let mut count = 0usize;
    while pos < units.len() {
        if units[pos] != b'-' as u16 {
            return None;
        }
        pos += 1;
        if count >= 15 {
            return None;
        }
        subauth[count] = parse_u64(&units, &mut pos, 0xFFFF_FFFF)? as u32;
        count += 1;
    }
    let size = 8 + count * 4;
    let mut out = [0u8; SID_MAX_BYTES];
    out[0] = revision as u8;
    out[1] = count as u8;
    out[2] = ((authority >> 40) & 0xFF) as u8;
    out[3] = ((authority >> 32) & 0xFF) as u8;
    out[4] = ((authority >> 24) & 0xFF) as u8;
    out[5] = ((authority >> 16) & 0xFF) as u8;
    out[6] = ((authority >> 8) & 0xFF) as u8;
    out[7] = (authority & 0xFF) as u8;
    for (i, v) in subauth[..count].iter().enumerate() {
        let off = 8 + i * 4;
        out[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    Some((out, size))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn parses_standard_and_extended_sids() {
        let (out, size) = parse_sid_utf16(&wide("S-1-5-21-1-2-3-1001")).unwrap();
        assert_eq!(size, 28);
        assert_eq!(&out[..8], &[1, 5, 0, 0, 0, 0, 0, 5]);
        assert_eq!(&out[8..12], &21u32.to_le_bytes());
        assert_eq!(&out[24..28], &1001u32.to_le_bytes());

        let (out, size) = parse_sid_utf16(&wide("S-1-4294967301-7")).unwrap();
        assert_eq!(size, 12);
        assert_eq!(&out[..8], &[1, 1, 0, 1, 0, 0, 0, 5]);
        assert_eq!(&out[8..12], &7u32.to_le_bytes());

        let (_, size) = parse_sid_utf16(&wide("S-1-0")).unwrap();
        assert_eq!(size, 8);
        assert!(parse_sid_utf16(&wide("s-1-5-21-1")).is_some());
    }

    #[test]
    fn rejects_malformed_sids() {
        for bad in [
            "",
            "X-1-5-21-1",
            "S-1",
            "S-1-",
            "S-1-5-",
            "S-1-5--1",
            "S-1-5-+1",
            "S-256-5-21-1",
            "S-1-281474976710656",
            "S-1-5-4294967296",
            "S-1-5-21-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
            "S-1-5-21 trailing",
        ] {
            assert!(parse_sid_utf16(&wide(bad)).is_none(), "should reject {bad:?}");
        }
        assert!(parse_sid_utf16(&[b'S' as u8]).is_none());
    }
}
