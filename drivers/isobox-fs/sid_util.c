#include "sid_util.h"

static int parse_u64(const ibx_wchar *text, ibx_u32 len, ibx_u32 *pos,
                     ibx_u64 *out, ibx_u64 max_value) {
    ibx_u32 start;
    ibx_u64 value = 0;
    if (text == 0 || pos == 0 || out == 0) {
        return 0;
    }
    if (*pos >= len) {
        return 0;
    }
    start = *pos;
    while (*pos < len && text[*pos] >= L'0' && text[*pos] <= L'9') {
        ibx_u32 d = (ibx_u32)(text[*pos] - L'0');
        if (value > max_value / 10u) {
            return 0;
        }
        value *= 10u;
        if (value > max_value - d) {
            return 0;
        }
        value += d;
        (*pos)++;
    }
    if (*pos == start) {
        return 0;
    }
    *out = value;
    return 1;
}

int ibx_sid_parse(const ibx_wchar *text, ibx_u32 len, ibx_u8 *out,
                  ibx_u32 cap, ibx_u32 *out_size) {
    ibx_u32 pos = 0;
    ibx_u64 revision;
    ibx_u64 authority;
    ibx_u32 subauth[15];
    ibx_u32 sub_count = 0;
    ibx_u32 i;
    ibx_u32 size;

    if (text == 0 || out == 0 || out_size == 0 || cap < 8 || len < 4) {
        return 0;
    }
    if ((text[0] != L'S' && text[0] != L's') || text[1] != L'-') {
        return 0;
    }
    pos = 2;
    if (!parse_u64(text, len, &pos, &revision, 0xFFu) || pos >= len ||
        text[pos] != L'-') {
        return 0;
    }
    pos++;
    if (!parse_u64(text, len, &pos, &authority, 0xFFFFFFFFFFFFULL)) {
        return 0;
    }
    while (pos < len) {
        ibx_u64 value;
        if (text[pos] != L'-') {
            return 0;
        }
        pos++;
        if (sub_count >= 15u) {
            return 0;
        }
        if (!parse_u64(text, len, &pos, &value, 0xFFFFFFFFULL)) {
            return 0;
        }
        subauth[sub_count++] = (ibx_u32)value;
    }
    size = 8u + sub_count * 4u;
    if (size > cap || size > IBX_SID_MAX_BYTES) {
        return 0;
    }
    out[0] = (ibx_u8)revision;
    out[1] = (ibx_u8)sub_count;
    out[2] = (ibx_u8)((authority >> 40) & 0xFFu);
    out[3] = (ibx_u8)((authority >> 32) & 0xFFu);
    out[4] = (ibx_u8)((authority >> 24) & 0xFFu);
    out[5] = (ibx_u8)((authority >> 16) & 0xFFu);
    out[6] = (ibx_u8)((authority >> 8) & 0xFFu);
    out[7] = (ibx_u8)(authority & 0xFFu);
    for (i = 0; i < sub_count; ++i) {
        ibx_u32 v = subauth[i];
        ibx_u32 off = 8u + i * 4u;
        out[off] = (ibx_u8)(v & 0xFFu);
        out[off + 1] = (ibx_u8)((v >> 8) & 0xFFu);
        out[off + 2] = (ibx_u8)((v >> 16) & 0xFFu);
        out[off + 3] = (ibx_u8)((v >> 24) & 0xFFu);
    }
    *out_size = size;
    return 1;
}
