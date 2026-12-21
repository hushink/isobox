#include "policy_wire.h"

static int read_u32(const ibx_u8 *buf, ibx_u32 len, ibx_u32 *pos, ibx_u32 *out) {
    if (buf == 0 || pos == 0 || out == 0) {
        return 0;
    }
    if (*pos > len || len - *pos < 4) {
        return 0;
    }
    *out = (ibx_u32)buf[*pos] | ((ibx_u32)buf[*pos + 1] << 8) |
           ((ibx_u32)buf[*pos + 2] << 16) | ((ibx_u32)buf[*pos + 3] << 24);
    *pos += 4;
    return 1;
}

static int valid_utf16_string(const ibx_u8 *bytes, ibx_u32 byte_len) {
    ibx_u32 i = 0;
    if (byte_len == 0 || (byte_len & 1u) != 0 ||
        byte_len > IBX_WIRE_MAX_STRING_BYTES) {
        return 0;
    }
    while (i < byte_len) {
        ibx_u16 unit = (ibx_u16)((ibx_u16)bytes[i] | ((ibx_u16)bytes[i + 1] << 8));
        i += 2;
        if (unit == 0) {
            return 0;
        }
        if (unit >= 0xD800u && unit <= 0xDBFFu) {
            ibx_u16 low;
            if (i >= byte_len) {
                return 0;
            }
            low = (ibx_u16)((ibx_u16)bytes[i] | ((ibx_u16)bytes[i + 1] << 8));
            if (low < 0xDC00u || low > 0xDFFFu) {
                return 0;
            }
            i += 2;
        } else if (unit >= 0xDC00u && unit <= 0xDFFFu) {
            return 0;
        }
    }
    return 1;
}

static int read_string(const ibx_u8 *buf, ibx_u32 len, ibx_u32 *pos,
                       const ibx_u8 **out, ibx_u32 *out_bytes) {
    ibx_u32 byte_len;
    if (!read_u32(buf, len, pos, &byte_len)) {
        return 0;
    }
    if (byte_len == 0 || (byte_len & 1u) != 0 ||
        byte_len > IBX_WIRE_MAX_STRING_BYTES || *pos > len ||
        len - *pos < byte_len) {
        return 0;
    }
    if (!valid_utf16_string(buf + *pos, byte_len)) {
        return 0;
    }
    *out = buf + *pos;
    *out_bytes = byte_len;
    *pos += byte_len;
    return 1;
}

static int valid_box_id(const ibx_u8 *bytes, ibx_u32 byte_len) {
    static const ibx_u16 prefix[4] = {'i', 'b', 'x', '_'};
    ibx_u32 i;
    if (byte_len != 32) {
        return 0;
    }
    for (i = 0; i < 4; ++i) {
        ibx_u16 unit = (ibx_u16)((ibx_u16)bytes[i * 2] |
                                 ((ibx_u16)bytes[i * 2 + 1] << 8));
        if (unit != prefix[i]) {
            return 0;
        }
    }
    for (i = 4; i < 16; ++i) {
        ibx_u16 unit = (ibx_u16)((ibx_u16)bytes[i * 2] |
                                 ((ibx_u16)bytes[i * 2 + 1] << 8));
        if (!((unit >= '0' && unit <= '9') || (unit >= 'a' && unit <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

int ibx_wire_next_mapping(const ibx_u8 **cursor, const ibx_u8 *end,
                          ibx_u32 *access, const ibx_u8 **path,
                          ibx_u32 *path_bytes) {
    const ibx_u8 *p;
    ibx_u32 remaining;
    ibx_u32 pos = 0;
    ibx_u32 access_code;
    const ibx_u8 *path_ptr;
    ibx_u32 path_len;
    if (cursor == 0 || *cursor == 0 || end == 0 || *cursor > end ||
        access == 0 || path == 0 || path_bytes == 0) {
        return 0;
    }
    p = *cursor;
    remaining = (ibx_u32)(end - p);
    if (!read_u32(p, remaining, &pos, &access_code)) {
        return 0;
    }
    if (access_code != 0 && access_code != 1) {
        return 0;
    }
    if (!read_string(p, remaining, &pos, &path_ptr, &path_len)) {
        return 0;
    }
    *access = access_code;
    *path = path_ptr;
    *path_bytes = path_len;
    *cursor = p + pos;
    return 1;
}

int ibx_parse_box_policy(const ibx_u8 *buf, ibx_u32 len, IbxBoxPolicyWire *out) {
    ibx_u32 pos = 0;
    ibx_u32 version;
    ibx_u32 flags;
    IbxBoxPolicyWire parsed;
    ibx_u32 mapping_count;
    ibx_u32 registry_count;
    ibx_u32 i;
    const ibx_u8 *mappings_start;
    const ibx_u8 *registry_start;
    const ibx_u8 *cursor;
    const ibx_u8 *end;

    if (buf == 0 || out == 0 || len < 8 || len > IBX_WIRE_MAX_PAYLOAD_BYTES) {
        return 0;
    }
    if (!read_u32(buf, len, &pos, &version) || version != IBX_WIRE_VERSION) {
        return 0;
    }
    if (!read_u32(buf, len, &pos, &flags) ||
        (flags & ~(IBX_WIRE_FLAG_FILES | IBX_WIRE_FLAG_DENY_WRITES)) != 0 ||
        ((flags & IBX_WIRE_FLAG_DENY_WRITES) != 0 &&
         (flags & IBX_WIRE_FLAG_FILES) == 0)) {
        return 0;
    }
    if (!read_string(buf, len, &pos, &parsed.sid, &parsed.sid_bytes) ||
        !read_string(buf, len, &pos, &parsed.box_id, &parsed.box_id_bytes) ||
        !valid_box_id(parsed.box_id, parsed.box_id_bytes) ||
        !read_string(buf, len, &pos, &parsed.box_dir, &parsed.box_dir_bytes) ||
        !read_string(buf, len, &pos, &parsed.profile_dir, &parsed.profile_dir_bytes)) {
        return 0;
    }
    if (!read_u32(buf, len, &pos, &mapping_count) ||
        mapping_count > IBX_WIRE_MAX_MAPPINGS) {
        return 0;
    }
    mappings_start = buf + pos;
    end = buf + len;
    cursor = mappings_start;
    for (i = 0; i < mapping_count; ++i) {
        ibx_u32 access;
        const ibx_u8 *path;
        ibx_u32 path_bytes;
        if (!ibx_wire_next_mapping(&cursor, end, &access, &path, &path_bytes)) {
            return 0;
        }
    }
    if (cursor == end) {
        return 0; /* v2 requires the registry mapping count section */
    }
    pos = (ibx_u32)(cursor - buf);
    if (!read_u32(buf, len, &pos, &registry_count) ||
        registry_count > IBX_WIRE_MAX_MAPPINGS) {
        return 0;
    }
    registry_start = buf + pos;
    cursor = registry_start;
    for (i = 0; i < registry_count; ++i) {
        ibx_u32 access;
        const ibx_u8 *path;
        ibx_u32 path_bytes;
        if (!ibx_wire_next_mapping(&cursor, end, &access, &path, &path_bytes)) {
            return 0;
        }
    }
    if (cursor != end) {
        return 0;
    }
    parsed.flags = flags;
    parsed.mapping_count = mapping_count;
    parsed.mappings = mappings_start;
    parsed.mappings_bytes = (ibx_u32)((registry_start - 4) - mappings_start);
    parsed.registry_mapping_count = registry_count;
    parsed.registry_mappings = registry_start;
    parsed.registry_mappings_bytes = (ibx_u32)(end - registry_start);
    *out = parsed;
    return 1;
}

int ibx_parse_remove_box(const ibx_u8 *buf, ibx_u32 len, const ibx_u8 **box_id,
                         ibx_u32 *box_id_bytes) {
    ibx_u32 pos = 0;
    ibx_u32 version;
    const ibx_u8 *id;
    ibx_u32 id_bytes;
    if (buf == 0 || box_id == 0 || box_id_bytes == 0 || len < 8 ||
        len > IBX_WIRE_MAX_PAYLOAD_BYTES) {
        return 0;
    }
    if (!read_u32(buf, len, &pos, &version) || version != IBX_WIRE_VERSION) {
        return 0;
    }
    if (!read_string(buf, len, &pos, &id, &id_bytes) ||
        !valid_box_id(id, id_bytes) || pos != len) {
        return 0;
    }
    *box_id = id;
    *box_id_bytes = id_bytes;
    return 1;
}
