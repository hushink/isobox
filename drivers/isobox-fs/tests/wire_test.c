#include <stdio.h>
#include <string.h>

#include "../policy_wire.h"

static int failures = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            failures++;                                                       \
        }                                                                     \
    } while (0)

typedef struct {
    ibx_u8 data[4096];
    ibx_u32 len;
} Buf;

static void put_u32(Buf *b, ibx_u32 v) {
    b->data[b->len++] = (ibx_u8)(v & 0xFF);
    b->data[b->len++] = (ibx_u8)((v >> 8) & 0xFF);
    b->data[b->len++] = (ibx_u8)((v >> 16) & 0xFF);
    b->data[b->len++] = (ibx_u8)((v >> 24) & 0xFF);
}

static void put_str(Buf *b, const char *ascii) {
    ibx_u32 n = (ibx_u32)strlen(ascii);
    ibx_u32 i;
    put_u32(b, n * 2);
    for (i = 0; i < n; ++i) {
        b->data[b->len++] = (ibx_u8)ascii[i];
        b->data[b->len++] = 0;
    }
}

static void put_u16(Buf *b, ibx_u16 v) {
    b->data[b->len++] = (ibx_u8)(v & 0xFF);
    b->data[b->len++] = (ibx_u8)((v >> 8) & 0xFF);
}

static void make_policy_full(Buf *b, ibx_u32 flags, ibx_u32 mapping_count,
                             ibx_u32 registry_count) {
    ibx_u32 i;
    memset(b, 0, sizeof(*b));
    put_u32(b, IBX_WIRE_VERSION);
    put_u32(b, flags);
    put_str(b, "S-1-5-21-1-2-3-1001");
    put_str(b, "ibx_0123456789ab");
    put_str(b, "C:\\isobox-root\\boxes\\ibx_0123456789ab");
    put_str(b, "C:\\isobox-root\\boxes\\ibx_0123456789ab\\profile");
    put_u32(b, mapping_count);
    for (i = 0; i < mapping_count; ++i) {
        put_u32(b, i % 2);
        put_str(b, i == 0 ? "C:\\Data\\Input" : "D:\\Out");
    }
    put_u32(b, registry_count);
    for (i = 0; i < registry_count; ++i) {
        put_u32(b, i % 2);
        put_str(b, i == 0 ? "HKLM\\SOFTWARE\\IsBoxTest\\One"
                          : "HKLM\\SOFTWARE\\IsBoxTest\\Two");
    }
}

static void make_policy(Buf *b, ibx_u32 flags, ibx_u32 mapping_count) {
    make_policy_full(b, flags, mapping_count, 0);
}

static void make_remove(Buf *b, const char *box_id) {
    memset(b, 0, sizeof(*b));
    put_u32(b, IBX_WIRE_VERSION);
    put_str(b, box_id);
}

int main(void) {
    Buf b;
    IbxBoxPolicyWire view;
    ibx_u32 i;

    make_policy(&b, IBX_WIRE_FLAG_FILES, 2);
    CHECK(ibx_parse_box_policy(b.data, b.len, &view) == 1);
    CHECK(view.flags == IBX_WIRE_FLAG_FILES);
    CHECK(view.mapping_count == 2);
    CHECK(view.sid_bytes == (ibx_u32)strlen("S-1-5-21-1-2-3-1001") * 2);
    CHECK(view.box_id_bytes == 16 * 2);
    {
        const ibx_u8 *cursor = view.mappings;
        const ibx_u8 *end = view.mappings + view.mappings_bytes;
        for (i = 0; i < view.mapping_count; ++i) {
            ibx_u32 access;
            const ibx_u8 *path;
            ibx_u32 path_bytes;
            CHECK(ibx_wire_next_mapping(&cursor, end, &access, &path, &path_bytes) == 1);
            CHECK(access == i % 2);
            CHECK(path_bytes ==
                  (ibx_u32)strlen(i == 0 ? "C:\\Data\\Input" : "D:\\Out") * 2);
        }
        CHECK(cursor == end);
    }

    make_policy(&b, 0, 0);
    CHECK(ibx_parse_box_policy(b.data, b.len, &view) == 1);
    CHECK(view.mapping_count == 0 && view.mappings_bytes == 0);
    CHECK(view.registry_mapping_count == 0);
    CHECK(view.registry_mappings_bytes == 0);

    make_policy_full(&b, IBX_WIRE_FLAG_FILES, 1, 2);
    CHECK(ibx_parse_box_policy(b.data, b.len, &view) == 1);
    CHECK(view.registry_mapping_count == 2);
    {
        const ibx_u8 *cursor = view.registry_mappings;
        const ibx_u8 *end = view.registry_mappings + view.registry_mappings_bytes;
        for (i = 0; i < view.registry_mapping_count; ++i) {
            ibx_u32 access;
            const ibx_u8 *path;
            ibx_u32 path_bytes;
            CHECK(ibx_wire_next_mapping(&cursor, end, &access, &path,
                                        &path_bytes) == 1);
            CHECK(access == i % 2);
            CHECK(path_bytes ==
                  (ibx_u32)strlen(i == 0 ? "HKLM\\SOFTWARE\\IsBoxTest\\One"
                                         : "HKLM\\SOFTWARE\\IsBoxTest\\Two") *
                      2);
        }
        CHECK(cursor == end);
    }

    make_policy(&b, IBX_WIRE_FLAG_FILES | IBX_WIRE_FLAG_DENY_WRITES, 0);
    CHECK(ibx_parse_box_policy(b.data, b.len, &view) == 1);
    CHECK(view.flags == (IBX_WIRE_FLAG_FILES | IBX_WIRE_FLAG_DENY_WRITES));
    make_policy(&b, IBX_WIRE_FLAG_DENY_WRITES, 0);
    CHECK(ibx_parse_box_policy(b.data, b.len, &view) == 0);

    /* Malformed policy payloads. */
    CHECK(ibx_parse_box_policy(0, 0, &view) == 0);
    CHECK(ibx_parse_box_policy(b.data, 7, &view) == 0);
    make_policy(&b, 0, 0);
    b.data[0] = 3; /* bad version */
    CHECK(ibx_parse_box_policy(b.data, b.len, &view) == 0);
    make_policy(&b, 4, 0); /* unknown flags */
    CHECK(ibx_parse_box_policy(b.data, b.len, &view) == 0);
    make_policy(&b, 0, 1);
    CHECK(ibx_parse_box_policy(b.data, b.len - 1, &view) == 0);
    CHECK(ibx_parse_box_policy(b.data, b.len + 1, &view) == 0);
    make_policy(&b, 0, 1);
    b.data[b.len++] = 0; /* trailing byte */
    CHECK(ibx_parse_box_policy(b.data, b.len, &view) == 0);

    make_policy(&b, 0, 1);
    /* First string length is at offset 8; odd length must be rejected. */
    b.data[8] = 3;
    b.data[9] = 0;
    b.data[10] = 0;
    b.data[11] = 0;
    CHECK(ibx_parse_box_policy(b.data, b.len, &view) == 0);

    make_policy(&b, 0, 1);
    /* Replace box_id with non-canonical id. */
    {
        Buf bad;
        memset(&bad, 0, sizeof(bad));
        put_u32(&bad, IBX_WIRE_VERSION);
        put_u32(&bad, 0);
        put_str(&bad, "S-1-5-21-1");
        put_str(&bad, "ibx_0123456789AB");
        put_str(&bad, "C:\\box");
        put_str(&bad, "C:\\box\\profile");
        put_u32(&bad, 0);
        CHECK(ibx_parse_box_policy(bad.data, bad.len, &view) == 0);
    }

    /* Invalid UTF-16: lone high surrogate in SID string. */
    {
        Buf bad;
        memset(&bad, 0, sizeof(bad));
        put_u32(&bad, IBX_WIRE_VERSION);
        put_u32(&bad, 0);
        put_u32(&bad, 2);
        put_u16(&bad, 0xD800);
        put_str(&bad, "ibx_0123456789ab");
        put_str(&bad, "C:\\box");
        put_str(&bad, "C:\\box\\profile");
        put_u32(&bad, 0);
        CHECK(ibx_parse_box_policy(bad.data, bad.len, &view) == 0);
    }

    /* Invalid mapping access code. */
    make_policy(&b, 0, 1);
    {
        /* Locate first mapping access: after header/strings. */
        ibx_u32 p = 8;
        int s;
        for (s = 0; s < 4; ++s) {
            ibx_u32 n = (ibx_u32)b.data[p] | ((ibx_u32)b.data[p + 1] << 8) |
                        ((ibx_u32)b.data[p + 2] << 16) | ((ibx_u32)b.data[p + 3] << 24);
            p += 4 + n;
        }
        p += 4; /* mapping count */
        b.data[p] = 2;
        CHECK(ibx_parse_box_policy(b.data, b.len, &view) == 0);
    }

    /* Remove-box payloads. */
    {
        const ibx_u8 *id;
        ibx_u32 id_bytes;
        make_remove(&b, "ibx_0123456789ab");
        CHECK(ibx_parse_remove_box(b.data, b.len, &id, &id_bytes) == 1);
        CHECK(id_bytes == 32);
        b.data[b.len - 1] = 1; /* corrupt last hex char high byte */
        CHECK(ibx_parse_remove_box(b.data, b.len, &id, &id_bytes) == 0);
        make_remove(&b, "ibx_0123456789ab");
        b.data[b.len++] = 0;
        CHECK(ibx_parse_remove_box(b.data, b.len, &id, &id_bytes) == 0);
        CHECK(ibx_parse_remove_box(b.data, b.len - 2, &id, &id_bytes) == 0);
    }

    if (failures != 0) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("policy_wire host tests passed\n");
    return 0;
}
