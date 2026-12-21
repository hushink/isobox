#include <stdio.h>
#include <string.h>

#include "../sid_util.h"

static int failures = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static ibx_wchar buf[256];

static int parse_str(const char *s) {
    ibx_u32 i = 0;
    ibx_u8 out[IBX_SID_MAX_BYTES];
    ibx_u32 size = 0;
    while (s[i] != 0 && i + 1 < 256) {
        buf[i] = (ibx_wchar)(unsigned char)s[i];
        i++;
    }
    buf[i] = 0;
    return ibx_sid_parse(buf, i, out, sizeof(out), &size);
}

static int parse_with_size(const char *s, ibx_u8 *out, ibx_u32 cap,
                           ibx_u32 *size) {
    ibx_u32 i = 0;
    while (s[i] != 0 && i + 1 < 256) {
        buf[i] = (ibx_wchar)(unsigned char)s[i];
        i++;
    }
    buf[i] = 0;
    return ibx_sid_parse(buf, i, out, cap, size);
}

int main(void) {
    ibx_u8 out[IBX_SID_MAX_BYTES];
    ibx_u32 size = 0;
    static const ibx_u8 expected[] = {
        1, 5, 0, 0, 0, 0, 0, 5,
        21, 0, 0, 0,
        1,  0, 0, 0,
        2,  0, 0, 0,
        3,  0, 0, 0,
        0xE9, 0x03, 0, 0,
    };

    CHECK(parse_with_size("S-1-5-21-1-2-3-1001", out, sizeof(out), &size) ==
          1);
    CHECK(size == sizeof(expected));
    CHECK(memcmp(out, expected, sizeof(expected)) == 0);

    /* Authority 2^32+5 exercises the upper two authority bytes. */
    CHECK(parse_with_size("S-1-4294967301-7", out, sizeof(out), &size) == 1);
    CHECK(size == 12);
    CHECK(out[2] == 0 && out[3] == 1 && out[4] == 0 && out[5] == 0 &&
          out[6] == 0 && out[7] == 5);
    CHECK(out[8] == 7 && out[9] == 0 && out[10] == 0 && out[11] == 0);

    /* No sub-authorities. */
    CHECK(parse_with_size("S-1-0", out, sizeof(out), &size) == 1);
    CHECK(size == 8);

    /* Case-insensitive S prefix. */
    CHECK(parse_with_size("s-1-5-21-1", out, sizeof(out), &size) == 1);

    /* Buffer too small. */
    CHECK(parse_with_size("S-1-5-21-1-2-3-1001", out, 20, &size) == 0);

    /* Malformed inputs. */
    CHECK(parse_str("") == 0);
    CHECK(parse_str("X-1-5-21-1") == 0);
    CHECK(parse_str("S-1") == 0);
    CHECK(parse_str("S-1-") == 0);
    CHECK(parse_str("S-1-5-") == 0);
    CHECK(parse_str("S-1-5--1") == 0);
    CHECK(parse_str("S-1-5-+1") == 0);
    CHECK(parse_str("S-256-5-21-1") == 0);
    CHECK(parse_str("S-1-281474976710656") == 0); /* 2^48 */
    CHECK(parse_str("S-1-5-4294967296") == 0);
    CHECK(parse_str("S-1-5-21-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16") == 0);
    CHECK(parse_str("S-1-5-21 trailing") == 0);
    CHECK(ibx_sid_parse(0, 0, out, sizeof(out), &size) == 0);

    if (failures != 0) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("sid_util host tests passed\n");
    return 0;
}
