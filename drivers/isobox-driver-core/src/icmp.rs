//! ICMP echo policy core shared by the driver and host tests.

pub const NET_MODE_ALLOW_ALL: u32 = 0;
pub const NET_MODE_DENY_ALL: u32 = 1;
pub const NET_MODE_ALLOW_LIST: u32 = 2;

#[derive(Debug, Clone, Copy)]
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
}
