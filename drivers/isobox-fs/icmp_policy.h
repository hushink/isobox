#ifndef ISOBOX_ICMP_POLICY_H
#define ISOBOX_ICMP_POLICY_H

/*
 * Pure C ICMP echo policy core (P5). Mirrors NetworkPolicy outbound
 * allow-all / deny-all / CIDR allow-list semantics for the future WFP
 * callout driver and is host-testable without WDK.
 */

#include "policy_wire.h"

#define IBX_NET_MODE_ALLOW_ALL 0u
#define IBX_NET_MODE_DENY_ALL 1u
#define IBX_NET_MODE_ALLOW_LIST 2u

typedef struct {
    /* 4 bytes for IPv4, 16 bytes for IPv6. */
    ibx_u8 addr[16];
    /* Prefix length (bytes in addr beyond family size are ignored). */
    ibx_u8 prefix;
    ibx_u8 is_v6;
} IbxCidr;

typedef struct {
    ibx_u32 mode;
    const IbxCidr *cidrs;
    ibx_u32 cidr_count;
} IbxIcmpPolicy;

/*
 * Returns 1 when an ICMP echo to remote_addr is permitted, 0 when blocked.
 * Malformed family/mode/payloads fail closed (blocked).
 */
int ibx_icmp_permit(const IbxIcmpPolicy *policy, const ibx_u8 *remote_addr,
                    ibx_u32 addr_len);

/* Exposed for host tests: CIDR match with prefix bit validation. */
int ibx_cidr_matches(const IbxCidr *cidr, const ibx_u8 *addr, ibx_u32 addr_len);

#endif
