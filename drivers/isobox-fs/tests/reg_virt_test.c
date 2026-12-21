#include <stdio.h>

#include "../reg_virt.h"

static int failures = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static ibx_wchar buf[256];

static IbxRegStr R(const char *ascii) {
    ibx_u32 i = 0;
    while (ascii[i] != 0 && i + 1 < 256) {
        buf[i] = (ibx_wchar)(unsigned char)ascii[i];
        i++;
    }
    buf[i] = 0;
    return (IbxRegStr){buf, i};
}

static ibx_u32 wlen(const ibx_wchar *s) {
    ibx_u32 n = 0;
    while (s[n] != 0) {
        n++;
    }
    return n;
}

static int streq_utf16(IbxRegStr s, const char *ascii) {
    ibx_u32 i;
    for (i = 0; ascii[i] != 0; ++i) {
        if (i >= s.len || s.data[i] != (ibx_wchar)(unsigned char)ascii[i]) {
            return 0;
        }
    }
    return i == s.len;
}

int main(void) {
    IbxRegMapping mappings[2];
    IbxRegVirtConfig cfg;
    ibx_wchar out[512];
    ibx_u32 out_len = 0;

    mappings[0].key = (IbxRegStr){L"HKLM\\SOFTWARE\\App\\RO",
                                  wlen(L"HKLM\\SOFTWARE\\App\\RO")};
    mappings[0].access = 0;
    mappings[1].key = (IbxRegStr){L"HKLM\\SOFTWARE\\App\\RW",
                                  wlen(L"HKLM\\SOFTWARE\\App\\RW")};
    mappings[1].access = 1;

    cfg.virtual_base =
        (IbxRegStr){L"HKCU\\Software\\IsoboxVirtualMachine",
                    wlen(L"HKCU\\Software\\IsoboxVirtualMachine")};
    cfg.mappings = mappings;
    cfg.mapping_count = 2;
    cfg.registry_enabled = 1;

    /* HKCU is the box account's own hive: direct access. */
    CHECK(ibx_reg_route_path(&cfg, R("HKCU\\Software\\Vendor"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_OWN_HIVE);
    CHECK(ibx_reg_route_path(&cfg, R("HKEY_CURRENT_USER\\Software\\Vendor"),
                             IBX_REG_ACCESS_READ) == IBX_REG_OWN_HIVE);

    /* Explicit mappings: host direct, RO rejects writes/deletes. */
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\App\\RO"),
                             IBX_REG_ACCESS_READ) == IBX_REG_HOST);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\App\\RO"),
                             IBX_REG_ACCESS_ENUM) == IBX_REG_HOST);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\App\\RO\\Sub"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_DENY_READ_ONLY);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\App\\RO\\Sub"),
                             IBX_REG_ACCESS_DELETE) == IBX_REG_DENY_READ_ONLY);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\App\\RW\\Sub"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_HOST);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\App\\RW\\Sub"),
                             IBX_REG_ACCESS_DELETE) == IBX_REG_HOST);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\App\\RW2"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_VIRTUAL_WRITE);
    CHECK(ibx_reg_route_path(&cfg, R("hklm\\software\\app\\rw"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_HOST);

    /* Unmapped HKLM/HKCR accesses use the virtual layer. */
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\Vendor\\App"),
                             IBX_REG_ACCESS_READ) == IBX_REG_VIRTUAL_READ);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\Vendor\\App"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_VIRTUAL_WRITE);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\Vendor\\App"),
                             IBX_REG_ACCESS_DELETE) == IBX_REG_VIRTUAL_DELETE);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\Vendor\\App"),
                             IBX_REG_ACCESS_ENUM) == IBX_REG_VIRTUAL_ENUM);
    CHECK(ibx_reg_route_path(&cfg, R("HKCR\\Vendor.File\\shell"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_VIRTUAL_WRITE);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\.NETFramework"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_VIRTUAL_WRITE);

    /* Root-only destructive ops and other hives are denied. */
    CHECK(ibx_reg_route_path(&cfg, R("HKLM"), IBX_REG_ACCESS_WRITE) ==
          IBX_REG_DENY_SYSTEM);
    CHECK(ibx_reg_route_path(&cfg, R("HKCR"), IBX_REG_ACCESS_DELETE) ==
          IBX_REG_DENY_SYSTEM);
    CHECK(ibx_reg_route_path(&cfg, R("HKU\\S-1-5-21-1\\Software\\X"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_DENY_SYSTEM);
    CHECK(ibx_reg_route_path(&cfg, R("HKU\\S-1-5-21-1\\Software\\X"),
                             IBX_REG_ACCESS_READ) == IBX_REG_HOST);
    CHECK(ibx_reg_route_path(&cfg, R("HKCC\\System\\CurrentControlSet"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_DENY_SYSTEM);

    /* Malformed paths fail closed. */
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\"), IBX_REG_ACCESS_READ) ==
          IBX_REG_HOST); /* trailing slash root trims to root-only */
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\\\SOFTWARE"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_INVALID);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_VIRTUAL_WRITE);
    CHECK(ibx_reg_route_path(&cfg, R("SOFTWARE\\App"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_INVALID);
    CHECK(ibx_reg_route_path(&cfg, R(""), IBX_REG_ACCESS_WRITE) ==
          IBX_REG_INVALID);
    CHECK(ibx_reg_route_path(&cfg, R("HKLM\\SOFTWARE\\Bad\nKey"),
                             IBX_REG_ACCESS_WRITE) == IBX_REG_INVALID);

    /* Disabled registry virtualization: reads host, writes denied. */
    {
        IbxRegVirtConfig disabled = cfg;
        disabled.registry_enabled = 0;
        CHECK(ibx_reg_route_path(&disabled, R("HKLM\\SOFTWARE\\Vendor"),
                                 IBX_REG_ACCESS_READ) == IBX_REG_HOST);
        CHECK(ibx_reg_route_path(&disabled, R("HKLM\\SOFTWARE\\Vendor"),
                                 IBX_REG_ACCESS_WRITE) ==
              IBX_REG_DENY_UNMAPPED);
    }

    /* Virtual key and tombstone path construction. */
    {
        IbxRegVirtConfig base_cfg = cfg;
        base_cfg.virtual_base = (IbxRegStr){L"HKCU\\Software\\IVM\\Box1",
                                            wlen(L"HKCU\\Software\\IVM\\Box1")};
        CHECK(ibx_reg_build_virtual_path(&base_cfg,
                                         R("HKLM\\SOFTWARE\\Vendor\\App"), 0,
                                         out, 512, &out_len) == 1);
        CHECK(streq_utf16(
            (IbxRegStr){out, out_len},
            "HKCU\\Software\\IVM\\Box1\\Keys\\HKLM\\SOFTWARE\\Vendor\\App"));
        CHECK(ibx_reg_build_virtual_path(&base_cfg, R("HKCR\\Vendor.File"), 1,
                                         out, 512, &out_len) == 1);
        CHECK(streq_utf16(
            (IbxRegStr){out, out_len},
            "HKCU\\Software\\IVM\\Box1\\.tombstones\\HKCR\\Vendor.File"));
        CHECK(ibx_reg_build_virtual_path(&base_cfg, R("HKLM\\SOFTWARE"), 0,
                                         out, 20, &out_len) == 0);
        CHECK(ibx_reg_build_virtual_path(&base_cfg, R("HKCU\\Software"), 0, out,
                                         512, &out_len) == 0);
        CHECK(ibx_reg_build_virtual_path(&base_cfg, R("bogus"), 0, out, 512,
                                         &out_len) == 0);
    }

    if (failures != 0) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("reg_virt host tests passed\n");
    return 0;
}
