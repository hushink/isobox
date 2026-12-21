#include "icmp_policy.h"

static ibx_u32 family_size(const ibx_u8 *addr, ibx_u32 addr_len) {
    if (addr == 0) {
        return 0;
    }
    if (addr_len == 4) {
        return 4;
    }
    if (addr_len == 16) {
        return 16;
    }
    return 0;
}

static int prefix_bits_equal(const ibx_u8 *a, const ibx_u8 *b, ibx_u8 prefix) {
    ibx_u32 full_bytes = prefix / 8u;
    ibx_u32 rem_bits = prefix % 8u;
    ibx_u32 i;
    for (i = 0; i < full_bytes; ++i) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    if (rem_bits != 0) {
        ibx_u8 mask = (ibx_u8)(0xFFu << (8u - rem_bits));
        if ((a[full_bytes] & mask) != (b[full_bytes] & mask)) {
            return 0;
        }
    }
    return 1;
}

int ibx_cidr_matches(const IbxCidr *cidr, const ibx_u8 *addr, ibx_u32 addr_len) {
    ibx_u32 size = family_size(addr, addr_len);
    ibx_u32 max_prefix;
    if (cidr == 0 || size == 0) {
        return 0;
    }
    if (cidr->is_v6 != 0) {
        if (addr_len != 16) {
            return 0;
        }
        max_prefix = 128;
    } else {
        if (addr_len != 4) {
            return 0;
        }
        max_prefix = 32;
    }
    if (cidr->prefix > max_prefix) {
        return 0;
    }
    return prefix_bits_equal(cidr->addr, addr, cidr->prefix);
}

int ibx_icmp_permit(const IbxIcmpPolicy *policy, const ibx_u8 *remote_addr,
                    ibx_u32 addr_len) {
    ibx_u32 i;
    if (policy == 0 || family_size(remote_addr, addr_len) == 0) {
        return 0;
    }
    switch (policy->mode) {
    case IBX_NET_MODE_ALLOW_ALL:
        return 1;
    case IBX_NET_MODE_DENY_ALL:
        return 0;
    case IBX_NET_MODE_ALLOW_LIST:
        if (policy->cidr_count == 0 || policy->cidrs == 0) {
            return 0;
        }
        for (i = 0; i < policy->cidr_count; ++i) {
            if (ibx_cidr_matches(&policy->cidrs[i], remote_addr, addr_len)) {
                return 1;
            }
        }
        return 0;
    default:
        return 0;
    }
}
