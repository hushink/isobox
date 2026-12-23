//! ICMP echo policy core shared by the driver and host tests.

use crate::wire;

pub const NET_MODE_ALLOW_ALL: u32 = 0;
pub const NET_MODE_DENY_ALL: u32 = 1;
pub const NET_MODE_ALLOW_LIST: u32 = 2;

pub const ICMP_WIRE_VERSION: u32 = 1;
pub const MAX_ICMP_CIDRS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcmpPolicyView<'a> {
    pub box_id: &'a [u8],
    pub sid: &'a [u8],
    pub mode: u32,
    pub cidrs: &'a [u8],
    pub cidr_count: u32,
}

/// Parses one 24-byte wire CIDR (`u32 family`, `u32 prefix`, 16 address bytes).
pub fn next_icmp_cidr(cursor: &mut &[u8]) -> Option<Cidr> {
    let buf = *cursor;
    if buf.len() < 24 {
        return None;
    }
    let mut pos = 0;
    let family = wire::read_u32(buf, &mut pos)?;
    let prefix = wire::read_u32(buf, &mut pos)?;
    let mut addr = [0u8; 16];
    addr.copy_from_slice(&buf[pos..pos + 16]);
    let is_v6 = match family {
        4 => {
            if prefix > 32 || addr[4..].iter().any(|&b| b != 0) {
                return None;
            }
            false
        }
        6 => {
            if prefix > 128 {
                return None;
            }
            true
        }
        _ => return None,
    };
    *cursor = &buf[24..];
    Some(Cidr { addr, prefix: prefix as u8, is_v6 })
}

pub fn parse_icmp_policy(buf: &[u8]) -> Option<IcmpPolicyView<'_>> {
    if buf.len() < 8 || buf.len() > wire::MAX_PAYLOAD_BYTES {
        return None;
    }
    let mut pos = 0;
    if wire::read_u32(buf, &mut pos)? != ICMP_WIRE_VERSION {
        return None;
    }
    let box_id = wire::read_string(buf, &mut pos)?;
    if !wire::valid_box_id(box_id) {
        return None;
    }
    let sid = wire::read_string(buf, &mut pos)?;
    crate::sid::parse_sid_utf16(sid)?;
    let mode = wire::read_u32(buf, &mut pos)?;
    if mode > NET_MODE_ALLOW_LIST {
        return None;
    }
    let cidr_count = wire::read_u32(buf, &mut pos)?;
    if cidr_count as usize > MAX_ICMP_CIDRS {
        return None;
    }
    if mode != NET_MODE_ALLOW_LIST && cidr_count != 0 {
        return None;
    }
    let cidrs_start = pos;
    let mut cursor = &buf[pos..];
    for _ in 0..cidr_count {
        next_icmp_cidr(&mut cursor)?;
    }
    if !cursor.is_empty() {
        return None;
    }
    Some(IcmpPolicyView {
        box_id,
        sid,
        mode,
        cidrs: &buf[cidrs_start..],
        cidr_count,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    /// 4 bytes for IPv4, 16 bytes for IPv6.
    pub addr: [u8; 16],
    pub prefix: u8,
    pub is_v6: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct IcmpPolicy<'a> {
    pub mode: u32,
    pub cidrs: &'a [Cidr],
}

fn family_size(addr: &[u8]) -> usize {
    match addr.len() {
        4 => 4,
        16 => 16,
        _ => 0,
    }
}

pub fn cidr_matches(cidr: &Cidr, addr: &[u8]) -> bool {
    if family_size(addr) == 0 {
        return false;
    }
    let max_prefix: u8 = if cidr.is_v6 {
        if addr.len() != 16 {
            return false;
        }
        128
    } else {
        if addr.len() != 4 {
            return false;
        }
        32
    };
    if cidr.prefix > max_prefix {
        return false;
    }
    let full_bytes = (cidr.prefix / 8) as usize;
    let rem_bits = cidr.prefix % 8;
    for i in 0..full_bytes {
        if cidr.addr[i] != addr[i] {
            return false;
        }
    }
    if rem_bits != 0 {
        let mask = 0xFFu8 << (8 - rem_bits);
        if (cidr.addr[full_bytes] & mask) != (addr[full_bytes] & mask) {
            return false;
        }
    }
    true
}

pub fn icmp_permit(policy: &IcmpPolicy, remote_addr: &[u8]) -> bool {
    if family_size(remote_addr) == 0 {
        return false;
    }
    match policy.mode {
        NET_MODE_ALLOW_ALL => true,
        NET_MODE_DENY_ALL => false,
        NET_MODE_ALLOW_LIST => policy.cidrs.iter().any(|c| cidr_matches(c, remote_addr)),
        _ => false,
    }
}

pub fn is_policy_icmp_v4(icmp_type: u8) -> bool {
    matches!(icmp_type, 8 | 10 | 13 | 15 | 17)
}

pub fn is_policy_icmp_v6(icmp_type: u8) -> bool {
    matches!(icmp_type, 128 | 139)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(addr: &[u8], prefix: u8, is_v6: bool) -> Cidr {
        let mut bytes = [0u8; 16];
        bytes[..addr.len()].copy_from_slice(addr);
        Cidr { addr: bytes, prefix, is_v6 }
    }

    #[test]
    fn matches_cidrs_and_permit_modes() {
        let v4_a = [10u8, 1, 2, 3];
        let v4_b = [192u8, 168, 1, 7];
        let v6_a = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let v6_b = [0xfeu8, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let cidrs = [
            cidr(&[10, 0, 0, 0], 8, false),
            cidr(&[0x20, 0x01, 0x0d, 0xb8], 32, true),
            cidr(&[0], 33, false),
        ];

        assert!(cidr_matches(&cidrs[0], &v4_a));
        assert!(!cidr_matches(&cidrs[0], &v4_b));
        assert!(!cidr_matches(&cidrs[0], &v6_a));
        assert!(cidr_matches(&cidrs[1], &v6_a));
        assert!(!cidr_matches(&cidrs[1], &v6_b));
        assert!(!cidr_matches(&cidrs[2], &v4_a));
        assert!(!cidr_matches(&cidrs[0], &[]));

        let mut policy = IcmpPolicy { mode: NET_MODE_ALLOW_ALL, cidrs: &[] };
        assert!(icmp_permit(&policy, &v4_a));
        assert!(icmp_permit(&policy, &v6_a));
        assert!(!icmp_permit(&policy, &[10, 1, 2]));

        policy.mode = NET_MODE_DENY_ALL;
        assert!(!icmp_permit(&policy, &v4_a));
        assert!(!icmp_permit(&policy, &v6_a));

        policy.mode = NET_MODE_ALLOW_LIST;
        policy.cidrs = &cidrs;
        assert!(icmp_permit(&policy, &v4_a));
        assert!(!icmp_permit(&policy, &v4_b));
        assert!(icmp_permit(&policy, &v6_a));
        assert!(!icmp_permit(&policy, &v6_b));

        policy.cidrs = &[];
        assert!(!icmp_permit(&policy, &v4_a));
        policy.mode = 99;
        assert!(!icmp_permit(&policy, &v4_a));

        let any_v4 = cidr(&[10, 0, 0, 0], 0, false);
        assert!(cidr_matches(&any_v4, &v4_b));
        assert!(!cidr_matches(&any_v4, &v6_a));
    }

    #[test]
    fn classifies_policy_subject_icmp_types() {
        for icmp_type in [8u8, 10, 13, 15, 17] {
            assert!(is_policy_icmp_v4(icmp_type), "v4 type {icmp_type}");
        }
        for icmp_type in [0u8, 3, 4, 5, 11, 12, 14, 16, 18, 255] {
            assert!(!is_policy_icmp_v4(icmp_type), "v4 type {icmp_type}");
        }
        for icmp_type in [128u8, 139] {
            assert!(is_policy_icmp_v6(icmp_type), "v6 type {icmp_type}");
        }
        for icmp_type in [1u8, 2, 3, 4, 129, 130, 133, 134, 135, 136, 137, 138, 140, 255] {
            assert!(!is_policy_icmp_v6(icmp_type), "v6 type {icmp_type}");
        }
    }

    fn put_u32(buf: &mut alloc::vec::Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_str(buf: &mut alloc::vec::Vec<u8>, s: &str) {
        let units: alloc::vec::Vec<u16> = s.encode_utf16().collect();
        put_u32(buf, (units.len() * 2) as u32);
        for u in units {
            buf.extend_from_slice(&u.to_le_bytes());
        }
    }

    fn put_cidr(buf: &mut alloc::vec::Vec<u8>, family: u32, prefix: u32, addr: &[u8]) {
        put_u32(buf, family);
        put_u32(buf, prefix);
        let mut bytes = [0u8; 16];
        bytes[..addr.len()].copy_from_slice(addr);
        buf.extend_from_slice(&bytes);
    }

    fn make_wire(mode: u32, cidrs: &[(u32, u32, &[u8])]) -> alloc::vec::Vec<u8> {
        let mut b = alloc::vec::Vec::new();
        put_u32(&mut b, ICMP_WIRE_VERSION);
        put_str(&mut b, "ibx_0123456789ab");
        put_str(&mut b, "S-1-5-21-1-2-3-1001");
        put_u32(&mut b, mode);
        put_u32(&mut b, cidrs.len() as u32);
        for (family, prefix, addr) in cidrs {
            put_cidr(&mut b, *family, *prefix, addr);
        }
        b
    }

    #[test]
    fn parses_icmp_policy_wire() {
        let wire = make_wire(
            NET_MODE_ALLOW_LIST,
            &[
                (4, 8, &[10, 0, 0, 0]),
                (6, 32, &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ],
        );
        let view = parse_icmp_policy(&wire).expect("valid icmp policy");
        assert_eq!(view.mode, NET_MODE_ALLOW_LIST);
        assert_eq!(view.cidr_count, 2);
        let (_, sid_size) = crate::sid::parse_sid_utf16(view.sid).unwrap();
        assert_eq!(sid_size, 28);
        assert_eq!(view.box_id.len(), 32);
        let mut cursor = view.cidrs;
        let first = next_icmp_cidr(&mut cursor).unwrap();
        assert!(!first.is_v6);
        assert_eq!(first.prefix, 8);
        assert_eq!(&first.addr[..4], &[10, 0, 0, 0]);
        let second = next_icmp_cidr(&mut cursor).unwrap();
        assert!(second.is_v6);
        assert_eq!(second.prefix, 32);
        assert_eq!(&second.addr[..4], &[0x20, 0x01, 0x0d, 0xb8]);
        assert!(cursor.is_empty());

        let policy = IcmpPolicy { mode: view.mode, cidrs: &[first, second] };
        assert!(icmp_permit(&policy, &[10, 1, 2, 3]));
        assert!(!icmp_permit(&policy, &[192, 168, 1, 1]));
        let v6 = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        assert!(icmp_permit(&policy, &v6));

        for mode in [NET_MODE_ALLOW_ALL, NET_MODE_DENY_ALL] {
            let wire = make_wire(mode, &[]);
            let view = parse_icmp_policy(&wire).unwrap();
            assert_eq!(view.mode, mode);
            assert_eq!(view.cidr_count, 0);
        }
        let empty_allow = make_wire(NET_MODE_ALLOW_LIST, &[]);
        assert_eq!(parse_icmp_policy(&empty_allow).unwrap().cidr_count, 0);
    }

    #[test]
    fn rejects_malformed_icmp_policy_wire() {
        assert!(parse_icmp_policy(&[]).is_none());
        let valid = make_wire(NET_MODE_ALLOW_LIST, &[(4, 24, &[192, 168, 1, 0])]);
        assert!(parse_icmp_policy(&valid[..valid.len() - 1]).is_none());
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(parse_icmp_policy(&trailing).is_none());

        let mut bad = valid.clone();
        bad[..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse_icmp_policy(&bad).is_none());

        let bad_mode = make_wire(9, &[]);
        assert!(parse_icmp_policy(&bad_mode).is_none());

        let deny_with_cidr = make_wire(NET_MODE_DENY_ALL, &[(4, 32, &[1, 2, 3, 4])]);
        assert!(parse_icmp_policy(&deny_with_cidr).is_none());

        assert!(parse_icmp_policy(&make_wire(NET_MODE_ALLOW_LIST, &[(5, 8, &[1])])).is_none());
        assert!(parse_icmp_policy(&make_wire(NET_MODE_ALLOW_LIST, &[(4, 33, &[1])])).is_none());
        assert!(parse_icmp_policy(&make_wire(NET_MODE_ALLOW_LIST, &[(6, 129, &[1])])).is_none());
        assert!(parse_icmp_policy(&make_wire(
            NET_MODE_ALLOW_LIST,
            &[(4, 8, &[10, 0, 0, 0, 1])]
        ))
        .is_none());

        let mut too_many = make_wire(NET_MODE_ALLOW_LIST, &[]);
        let count_off = too_many.len() - 4;
        too_many[count_off..].copy_from_slice(&((MAX_ICMP_CIDRS as u32) + 1).to_le_bytes());
        assert!(parse_icmp_policy(&too_many).is_none());

        let mut bad_box = alloc::vec::Vec::new();
        put_u32(&mut bad_box, ICMP_WIRE_VERSION);
        put_str(&mut bad_box, "ibx_0123456789AB");
        put_str(&mut bad_box, "S-1-5-21-1");
        put_u32(&mut bad_box, NET_MODE_ALLOW_ALL);
        put_u32(&mut bad_box, 0);
        assert!(parse_icmp_policy(&bad_box).is_none());

        let mut bad_sid = alloc::vec::Vec::new();
        put_u32(&mut bad_sid, ICMP_WIRE_VERSION);
        put_str(&mut bad_sid, "ibx_0123456789ab");
        put_str(&mut bad_sid, "X-1-5-21-1");
        put_u32(&mut bad_sid, NET_MODE_ALLOW_ALL);
        put_u32(&mut bad_sid, 0);
        assert!(parse_icmp_policy(&bad_sid).is_none());

        let mut bad_utf16 = alloc::vec::Vec::new();
        put_u32(&mut bad_utf16, ICMP_WIRE_VERSION);
        put_u32(&mut bad_utf16, 2);
        bad_utf16.extend_from_slice(&0xD800u16.to_le_bytes());
        put_str(&mut bad_utf16, "S-1-5-21-1");
        put_u32(&mut bad_utf16, NET_MODE_ALLOW_ALL);
        put_u32(&mut bad_utf16, 0);
        assert!(parse_icmp_policy(&bad_utf16).is_none());
    }
}
