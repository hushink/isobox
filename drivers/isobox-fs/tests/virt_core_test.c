#include <stdio.h>
#include <string.h>

#include "../virt_core.h"

static int failures = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* Tests only use ASCII paths; widen them into static UTF-16 buffers. */
static IbxWStr W(const char *ascii, ibx_wchar *buf, ibx_u32 cap) {
    IbxWStr s;
    ibx_u32 i;
    for (i = 0; ascii[i] != 0 && i + 1 < cap; ++i) {
        buf[i] = (ibx_wchar)(unsigned char)ascii[i];
    }
    buf[i] = 0;
    s.data = buf;
    s.len = i;
    return s;
}

static int streq_utf16(IbxWStr s, const char *ascii) {
    ibx_u32 i;
    for (i = 0; ascii[i] != 0; ++i) {
        if (i >= s.len || s.data[i] != (ibx_wchar)(unsigned char)ascii[i]) {
            return 0;
        }
    }
    return i == s.len;
}

static IbxWStr lit(const ibx_wchar *s) {
    IbxWStr out;
    ibx_u32 n = 0;
    while (s[n] != 0) {
        n++;
    }
    out.data = s;
    out.len = n;
    return out;
}

int main(void) {
    ibx_wchar p_buf[256];
    IbxVirtMapping mappings[3];
    IbxVirtConfig cfg;
    ibx_wchar out[512];
    ibx_u32 out_len = 0;

    mappings[0].path = lit(L"C:\\Data\\RW");
    mappings[0].access = 1;
    mappings[1].path = lit(L"C:\\Data\\RO");
    mappings[1].access = 0;
    mappings[2].path = lit(L"C:\\Users\\host\\Shared");
    mappings[2].access = 1;

    cfg.box_dir = lit(L"C:\\isobox\\boxes\\ibx_0123456789ab");
    cfg.profile_dir = lit(L"C:\\isobox\\boxes\\ibx_0123456789ab\\profile");
    cfg.system_drive = lit(L"C:");
    cfg.mappings = mappings;
    cfg.mapping_count = 3;
    cfg.files_enabled = 1;
    cfg.deny_writes = 0;

#define ROUTE(path, access)                                                   \
    ibx_route_path(&cfg, W(path, p_buf, 256), access)

    /* Box profile and box internal paths. */
    CHECK(ROUTE("C:\\isobox\\boxes\\ibx_0123456789ab\\profile\\a.txt",
                IBX_ACCESS_READ) == IBX_ROUTE_BOX);
    CHECK(ROUTE("C:\\ISOBOX\\BOXES\\ibx_0123456789ab\\PROFILE\\a.txt",
                IBX_ACCESS_WRITE) == IBX_ROUTE_BOX);
    CHECK(ROUTE("C:\\isobox\\boxes\\ibx_0123456789ab\\policy.toml",
                IBX_ACCESS_READ) == IBX_ROUTE_DENY_BOX_INTERNAL);
    CHECK(ROUTE("C:\\isobox\\boxes\\ibx_0123456789ab\\policy.toml",
                IBX_ACCESS_WRITE) == IBX_ROUTE_DENY_BOX_INTERNAL);

    /* Explicit mappings take precedence over virtualized roots. */
    CHECK(ROUTE("C:\\Data\\RW\\out.txt", IBX_ACCESS_WRITE) == IBX_ROUTE_HOST);
    CHECK(ROUTE("C:\\Data\\RW\\out.txt", IBX_ACCESS_READ) == IBX_ROUTE_HOST);
    CHECK(ROUTE("C:\\Data\\RO\\in.txt", IBX_ACCESS_READ) == IBX_ROUTE_HOST);
    CHECK(ROUTE("C:\\Data\\RO\\in.txt", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_DENY_READ_ONLY);
    CHECK(ROUTE("C:\\Data\\RO\\in.txt", IBX_ACCESS_DELETE) ==
          IBX_ROUTE_DENY_READ_ONLY);
    CHECK(ROUTE("C:\\Data\\RO\\in.txt", IBX_ACCESS_ENUM) == IBX_ROUTE_HOST);
    CHECK(ROUTE("C:\\Data\\RW2\\out.txt", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("C:\\Users\\host\\Shared\\x.txt", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_HOST);
    CHECK(ROUTE("C:\\Users\\host\\Shared\\x.txt", IBX_ACCESS_READ) ==
          IBX_ROUTE_HOST);
    CHECK(ROUTE("C:\\Users\\host\\Shared\\sub\\x.txt", IBX_ACCESS_ENUM) ==
          IBX_ROUTE_HOST);

    /* Default strategy: all unmapped writes/reads use the virtual layer. */
    CHECK(ROUTE("C:\\Users\\host\\Documents\\a.txt", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("c:/users/HOST/documents/a.txt", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("C:\\Users\\host\\Documents\\a.txt", IBX_ACCESS_DELETE) ==
          IBX_ROUTE_VIRTUAL_DELETE);
    CHECK(ROUTE("C:\\Users\\host\\Documents\\a.txt", IBX_ACCESS_READ) ==
          IBX_ROUTE_VIRTUAL_READ);
    CHECK(ROUTE("C:\\Users\\host\\Documents", IBX_ACCESS_ENUM) ==
          IBX_ROUTE_VIRTUAL_ENUM);
    CHECK(ROUTE("C:\\ProgramData\\App\\cfg", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("C:\\Program Files\\App\\cfg", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("C:\\PROGRAM FILES (X86)\\App\\cfg", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("C:\\Users", IBX_ACCESS_WRITE) == IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("C:\\Windows\\System32\\x.dll", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("C:\\WINDOWS\\x.dll", IBX_ACCESS_DELETE) ==
          IBX_ROUTE_VIRTUAL_DELETE);
    CHECK(ROUTE("C:\\Windows\\System32\\x.dll", IBX_ACCESS_READ) ==
          IBX_ROUTE_VIRTUAL_READ);
    CHECK(ROUTE("C:\\Windows\\System32", IBX_ACCESS_ENUM) ==
          IBX_ROUTE_VIRTUAL_ENUM);
    CHECK(ROUTE("D:\\Users\\host\\x", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("D:\\Users\\host\\x", IBX_ACCESS_READ) ==
          IBX_ROUTE_VIRTUAL_READ);
    CHECK(ROUTE("C:\\other\\x", IBX_ACCESS_WRITE) == IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("C:\\other\\x", IBX_ACCESS_READ) == IBX_ROUTE_VIRTUAL_READ);
    CHECK(ROUTE("C:\\Windows.old\\x", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("C:\\Program Files2\\x", IBX_ACCESS_WRITE) ==
          IBX_ROUTE_VIRTUAL_WRITE);
    CHECK(ROUTE("C:\\", IBX_ACCESS_WRITE) == IBX_ROUTE_DENY_SYSTEM_CRITICAL);

    /* Malformed paths fail closed. */
    CHECK(ROUTE("C:\\Users\\..\\Windows\\x", IBX_ACCESS_READ) ==
          IBX_ROUTE_INVALID);
    CHECK(ROUTE("C:\\Users\\.\\x", IBX_ACCESS_WRITE) == IBX_ROUTE_INVALID);
    CHECK(ROUTE("C:\\\\Users\\\\x", IBX_ACCESS_WRITE) == IBX_ROUTE_INVALID);
    CHECK(ROUTE("Users\\x", IBX_ACCESS_WRITE) == IBX_ROUTE_INVALID);
    CHECK(ROUTE("\\Users\\x", IBX_ACCESS_WRITE) == IBX_ROUTE_INVALID);
    CHECK(ROUTE("", IBX_ACCESS_WRITE) == IBX_ROUTE_INVALID);

    /* Virtual path construction (data + tombstone). */
    {
        IbxWStr host = W("c:/Users/host/a.txt", p_buf, 256);
        CHECK(ibx_build_virtual_path(&cfg, host, 0, out, 512, &out_len) == 1);
        CHECK(streq_utf16(
            (IbxWStr){out, out_len},
            "C:\\isobox\\boxes\\ibx_0123456789ab\\virtual\\C\\Users\\host\\a.txt"));
        CHECK(ibx_build_virtual_path(&cfg, host, 1, out, 512, &out_len) == 1);
        CHECK(streq_utf16(
            (IbxWStr){out, out_len},
            "C:\\isobox\\boxes\\ibx_0123456789ab\\virtual\\.tombstones\\C"
            "\\Users\\host\\a.txt"));
        CHECK(ibx_build_virtual_path(&cfg, host, 0, out, 20, &out_len) == 0);
        CHECK(ibx_build_virtual_path(&cfg, W("relative\\x", p_buf, 256), 0, out,
                                     512, &out_len) == 0);
    }

    /* Disabled: no virtual routing; writes outside mappings denied. */
    {
        IbxVirtConfig disabled = cfg;
        disabled.files_enabled = 0;
        CHECK(ibx_route_path(&disabled,
                             W("C:\\Users\\host\\a.txt", p_buf, 256),
                             IBX_ACCESS_WRITE) == IBX_ROUTE_DENY_UNMAPPED);
        CHECK(ibx_route_path(&disabled,
                             W("C:\\Users\\host\\a.txt", p_buf, 256),
                             IBX_ACCESS_READ) == IBX_ROUTE_HOST);
        CHECK(ibx_route_path(&disabled,
                             W("C:\\isobox\\boxes\\ibx_0123456789ab\\profile\\a",
                               p_buf, 256),
                             IBX_ACCESS_WRITE) == IBX_ROUTE_BOX);
    }

    /* Optional deny strategy: reject unmapped writes, keep host reads. */
    {
        IbxVirtConfig deny = cfg;
        deny.deny_writes = 1;
        CHECK(ibx_route_path(&deny, W("C:\\Users\\host\\a.txt", p_buf, 256),
                             IBX_ACCESS_WRITE) == IBX_ROUTE_DENY_UNMAPPED);
        CHECK(ibx_route_path(&deny, W("C:\\Users\\host\\a.txt", p_buf, 256),
                             IBX_ACCESS_DELETE) == IBX_ROUTE_DENY_UNMAPPED);
        CHECK(ibx_route_path(&deny, W("C:\\Users\\host\\a.txt", p_buf, 256),
                             IBX_ACCESS_READ) == IBX_ROUTE_HOST);
        CHECK(ibx_route_path(&deny, W("C:\\Users\\host", p_buf, 256),
                             IBX_ACCESS_ENUM) == IBX_ROUTE_HOST);
        CHECK(ibx_route_path(&deny, W("C:\\Windows\\System32\\x", p_buf, 256),
                             IBX_ACCESS_WRITE) == IBX_ROUTE_DENY_SYSTEM_CRITICAL);
        CHECK(ibx_route_path(&deny, W("C:\\Data\\RW\\x", p_buf, 256),
                             IBX_ACCESS_WRITE) == IBX_ROUTE_HOST);
        CHECK(ibx_route_path(&deny, W("C:\\Data\\RO\\x", p_buf, 256),
                             IBX_ACCESS_WRITE) == IBX_ROUTE_DENY_READ_ONLY);
        CHECK(ibx_route_path(&deny,
                             W("C:\\isobox\\boxes\\ibx_0123456789ab\\profile\\a",
                               p_buf, 256),
                             IBX_ACCESS_WRITE) == IBX_ROUTE_BOX);
    }

    if (failures != 0) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("virt_core host tests passed\n");
    return 0;
}
