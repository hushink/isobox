#ifndef ISOBOX_POLICY_WIRE_H
#define ISOBOX_POLICY_WIRE_H

/*
 * Pure C wire parser shared by the kernel minifilter prototype and its
 * user-mode host tests. No libc/WDK headers so both environments can compile
 * the same translation unit.
 */

typedef unsigned char ibx_u8;
typedef unsigned short ibx_u16;
typedef unsigned int ibx_u32;

typedef char ibx_check_u8[(sizeof(ibx_u8) == 1) ? 1 : -1];
typedef char ibx_check_u16[(sizeof(ibx_u16) == 2) ? 1 : -1];
typedef char ibx_check_u32[(sizeof(ibx_u32) == 4) ? 1 : -1];

#define IBX_WIRE_VERSION 2u
#define IBX_WIRE_FLAG_FILES 1u
#define IBX_WIRE_FLAG_DENY_WRITES 2u
#define IBX_WIRE_MAX_MAPPINGS 4096u
#define IBX_WIRE_MAX_STRING_BYTES 32768u
#define IBX_WIRE_MAX_PAYLOAD_BYTES 1048576u

typedef struct {
    ibx_u32 flags;
    const ibx_u8 *sid;
    ibx_u32 sid_bytes;
    const ibx_u8 *box_id;
    ibx_u32 box_id_bytes;
    const ibx_u8 *box_dir;
    ibx_u32 box_dir_bytes;
    const ibx_u8 *profile_dir;
    ibx_u32 profile_dir_bytes;
    ibx_u32 mapping_count;
    const ibx_u8 *mappings;
    ibx_u32 mappings_bytes;
    ibx_u32 registry_mapping_count;
    const ibx_u8 *registry_mappings;
    ibx_u32 registry_mappings_bytes;
} IbxBoxPolicyWire;

/* Returns 1 on success, 0 on malformed input. */
int ibx_parse_box_policy(const ibx_u8 *buf, ibx_u32 len, IbxBoxPolicyWire *out);

/* Returns 1 when the payload is a valid remove-box request. */
int ibx_parse_remove_box(const ibx_u8 *buf, ibx_u32 len, const ibx_u8 **box_id,
                         ibx_u32 *box_id_bytes);

/*
 * Iterates one mapping entry from [*cursor, end), validating access (0/1) and
 * the UTF-16 path. Advances *cursor on success.
 */
int ibx_wire_next_mapping(const ibx_u8 **cursor, const ibx_u8 *end,
                          ibx_u32 *access, const ibx_u8 **path,
                          ibx_u32 *path_bytes);

#endif
