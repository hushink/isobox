#include <stdio.h>

#include "../icmp_policy.h"

static int failures = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            failures++;                                                       \
        }                                                                     \
    } while (0)

int main(void) {
    const ibx_u8 v4_a[] = {10, 1, 2, 3};
    const ibx_u8 v4_b[] = {192, 168, 1, 7};
    const ibx_u8 v6_a[] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                           0,    0,    0,    0,    0, 0, 0, 1};
    const ibx_u8 v6_b[] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0,
                           0,    0,    0, 0, 0, 0, 0, 1};
    IbxCidr cidrs[3];
    IbxIcmpPolicy policy;

    cidrs[0].addr[0] = 10;
    cidrs[0].addr[1] = 0;
    cidrs[0].addr[2] = 0;
    cidrs[0].addr[3] = 0;
    cidrs[0].prefix = 8;
    cidrs[0].is_v6 = 0;

    cidrs[1].addr[0] = 0x20;
    cidrs[1].addr[1] = 0x01;
    cidrs[1].addr[2] = 0x0d;
    cidrs[1].addr[3] = 0xb8;
    cidrs[1].prefix = 32;
    cidrs[1].is_v6 = 1;

    cidrs[2].addr[0] = 0; /* invalid v4 prefix must never match */
    cidrs[2].prefix = 33;
    cidrs[2].is_v6 = 0;

    CHECK(ibx_cidr_matches(&cidrs[0], v4_a, 4) == 1);
    CHECK(ibx_cidr_matches(&cidrs[0], v4_b, 4) == 0);
    CHECK(ibx_cidr_matches(&cidrs[0], v6_a, 16) == 0);
    CHECK(ibx_cidr_matches(&cidrs[1], v6_a, 16) == 1);
    CHECK(ibx_cidr_matches(&cidrs[1], v6_b, 16) == 0);
    CHECK(ibx_cidr_matches(&cidrs[2], v4_a, 4) == 0);
    CHECK(ibx_cidr_matches(&cidrs[0], 0, 4) == 0);

    policy.mode = IBX_NET_MODE_ALLOW_ALL;
    policy.cidrs = 0;
    policy.cidr_count = 0;
    CHECK(ibx_icmp_permit(&policy, v4_a, 4) == 1);
    CHECK(ibx_icmp_permit(&policy, v6_a, 16) == 1);
    CHECK(ibx_icmp_permit(&policy, v4_a, 3) == 0);

    policy.mode = IBX_NET_MODE_DENY_ALL;
    CHECK(ibx_icmp_permit(&policy, v4_a, 4) == 0);
    CHECK(ibx_icmp_permit(&policy, v6_a, 16) == 0);

    policy.mode = IBX_NET_MODE_ALLOW_LIST;
    policy.cidrs = cidrs;
    policy.cidr_count = 3;
    CHECK(ibx_icmp_permit(&policy, v4_a, 4) == 1);
    CHECK(ibx_icmp_permit(&policy, v4_b, 4) == 0);
    CHECK(ibx_icmp_permit(&policy, v6_a, 16) == 1);
    CHECK(ibx_icmp_permit(&policy, v6_b, 16) == 0);

    policy.cidr_count = 0;
    CHECK(ibx_icmp_permit(&policy, v4_a, 4) == 0);
    policy.cidr_count = 2;
    policy.mode = 99;
    CHECK(ibx_icmp_permit(&policy, v4_a, 4) == 0);
    CHECK(ibx_icmp_permit(0, v4_a, 4) == 0);

    /* /0 matches every valid address of its family, not other family. */
    cidrs[0].prefix = 0;
    CHECK(ibx_cidr_matches(&cidrs[0], v4_b, 4) == 1);
    CHECK(ibx_cidr_matches(&cidrs[0], v6_a, 16) == 0);

    if (failures != 0) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("icmp_policy host tests passed\n");
    return 0;
}
