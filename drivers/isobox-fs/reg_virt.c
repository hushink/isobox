#include "reg_virt.h"

typedef enum {
    ROOT_NONE = 0,
    ROOT_HKLM,
    ROOT_HKCU,
    ROOT_HKCR,
    ROOT_HKU,
    ROOT_HKCC
} RegRoot;

typedef struct {
    RegRoot root;
    const ibx_wchar *data;
    ibx_u32 len;
    /* Offset of the first subkey separator after the root alias. */
    ibx_u32 rest_offset;
} RegPathView;

static ibx_wchar reg_fold(ibx_wchar c) {
    if (c >= L'a' && c <= L'z') {
        return (ibx_wchar)(c - L'a' + L'A');
    }
    return c;
}

static int reg_chars_equal(ibx_wchar a, ibx_wchar b) {
    return reg_fold(a) == reg_fold(b);
}

static ibx_u32 wlen(const ibx_wchar *s) {
    ibx_u32 n = 0;
    while (s[n] != 0) {
        n++;
    }
    return n;
}

static int alias_matches(const ibx_wchar *data, ibx_u32 len,
                         const ibx_wchar *alias) {
    ibx_u32 alias_len = wlen(alias);
    ibx_u32 i;
    if (len < alias_len) {
        return 0;
    }
    for (i = 0; i < alias_len; ++i) {
        if (!reg_chars_equal(data[i], alias[i])) {
            return 0;
        }
    }
    return len == alias_len || data[alias_len] == L'\\';
}

static int parse_root(IbxRegStr raw, RegPathView *out) {
    struct root_alias {
        const ibx_wchar *name;
        RegRoot root;
    };
    static const struct root_alias aliases[] = {
        {L"HKLM", ROOT_HKLM},
        {L"HKEY_LOCAL_MACHINE", ROOT_HKLM},
        {L"HKCU", ROOT_HKCU},
        {L"HKEY_CURRENT_USER", ROOT_HKCU},
        {L"HKCR", ROOT_HKCR},
        {L"HKEY_CLASSES_ROOT", ROOT_HKCR},
        {L"HKU", ROOT_HKU},
        {L"HKEY_USERS", ROOT_HKU},
        {L"HKCC", ROOT_HKCC},
        {L"HKEY_CURRENT_CONFIG", ROOT_HKCC},
    };
    ibx_u32 i;
    for (i = 0; i < sizeof(aliases) / sizeof(aliases[0]); ++i) {
        if (alias_matches(raw.data, raw.len, aliases[i].name)) {
            out->root = aliases[i].root;
            out->data = raw.data;
            out->len = raw.len;
            out->rest_offset = wlen(aliases[i].name);
            return 1;
        }
    }
    return 0;
}

static int make_reg_path_view(IbxRegStr raw, RegPathView *out) {
    ibx_u32 len = raw.len;
    ibx_u32 i;
    ibx_u32 comp_start;
    if (raw.data == 0 || out == 0 || len == 0) {
        return 0;
    }
    while (len > 0 && raw.data[len - 1] == L'\\') {
        len--;
    }
    if (len == 0) {
        return 0;
    }
    for (i = 0; i < len; ++i) {
        if (raw.data[i] == 0 || raw.data[i] < 0x20) {
            return 0;
        }
    }
    {
        IbxRegStr trimmed;
        trimmed.data = raw.data;
        trimmed.len = len;
        if (!parse_root(trimmed, out)) {
            return 0;
        }
    }
    if (out->rest_offset >= len) {
        return 1; /* Root-only path; validated by routing. */
    }
    if (raw.data[out->rest_offset] != L'\\') {
        return 0;
    }
    comp_start = out->rest_offset + 1;
    i = comp_start;
    while (i <= len) {
        if (i == len || raw.data[i] == L'\\') {
            if (i == comp_start) {
                return 0;
            }
            comp_start = i + 1;
        }
        i++;
    }
    return 1;
}

static int reg_path_within(const RegPathView *prefix,
                           const RegPathView *path) {
    ibx_u32 i;
    if (prefix->root != path->root) {
        return 0;
    }
    if (prefix->len > path->len) {
        return 0;
    }
    for (i = 0; i < prefix->len; ++i) {
        if (!reg_chars_equal(prefix->data[i], path->data[i])) {
            return 0;
        }
    }
    if (path->len == prefix->len) {
        return 1;
    }
    return path->data[prefix->len] == L'\\';
}

IbxRegRoute ibx_reg_route_path(const IbxRegVirtConfig *config,
                               IbxRegStr host_key, IbxRegAccess access) {
    RegPathView path;
    ibx_u32 i;

    if (config == 0 || !make_reg_path_view(host_key, &path)) {
        return IBX_REG_INVALID;
    }
    if (config->mapping_count > IBX_REG_MAX_MAPPINGS ||
        (config->mapping_count != 0 && config->mappings == 0)) {
        return IBX_REG_INVALID;
    }
    for (i = 0; i < config->mapping_count; ++i) {
        RegPathView mapping_path;
        if (!make_reg_path_view(config->mappings[i].key, &mapping_path)) {
            continue;
        }
        if (reg_path_within(&mapping_path, &path)) {
            if (access == IBX_REG_ACCESS_READ ||
                access == IBX_REG_ACCESS_ENUM) {
                return IBX_REG_HOST;
            }
            return config->mappings[i].access == 1u ? IBX_REG_HOST
                                                    : IBX_REG_DENY_READ_ONLY;
        }
    }

    if (path.root == ROOT_HKCU) {
        return IBX_REG_OWN_HIVE;
    }
    if (path.root == ROOT_HKLM || path.root == ROOT_HKCR) {
        if (path.len == path.rest_offset) {
            return access == IBX_REG_ACCESS_READ ||
                           access == IBX_REG_ACCESS_ENUM
                       ? IBX_REG_HOST
                       : IBX_REG_DENY_SYSTEM;
        }
        if (config->registry_enabled == 0) {
            if (access == IBX_REG_ACCESS_READ ||
                access == IBX_REG_ACCESS_ENUM) {
                return IBX_REG_HOST;
            }
            return IBX_REG_DENY_UNMAPPED;
        }
        switch (access) {
        case IBX_REG_ACCESS_READ:
            return IBX_REG_VIRTUAL_READ;
        case IBX_REG_ACCESS_WRITE:
            return IBX_REG_VIRTUAL_WRITE;
        case IBX_REG_ACCESS_DELETE:
            return IBX_REG_VIRTUAL_DELETE;
        case IBX_REG_ACCESS_ENUM:
            return IBX_REG_VIRTUAL_ENUM;
        }
        return IBX_REG_INVALID;
    }
    if (access == IBX_REG_ACCESS_READ || access == IBX_REG_ACCESS_ENUM) {
        return IBX_REG_HOST;
    }
    return IBX_REG_DENY_SYSTEM;
}

static int append_segment(ibx_wchar *out, ibx_u32 cap, ibx_u32 *pos,
                          const ibx_wchar *text, ibx_u32 len) {
    ibx_u32 i;
    if (*pos + len > cap) {
        return 0;
    }
    for (i = 0; i < len; ++i) {
        ibx_wchar c = text[i] == L'/' ? L'\\' : text[i];
        out[(*pos)++] = c;
    }
    return 1;
}

int ibx_reg_build_virtual_path(const IbxRegVirtConfig *config,
                               IbxRegStr host_key, int tombstone,
                               ibx_wchar *out, ibx_u32 cap,
                               ibx_u32 *out_len) {
    RegPathView path;
    ibx_u32 pos = 0;
    ibx_u32 base_len;
    static const ibx_wchar keys_segment[] = L"\\Keys";
    static const ibx_wchar tomb_segment[] = L"\\.tombstones";
    const ibx_wchar *root_token;
    ibx_u32 root_len;

    if (config == 0 || out == 0 || out_len == 0 || cap == 0 ||
        config->virtual_base.data == 0 || config->virtual_base.len == 0 ||
        !make_reg_path_view(host_key, &path)) {
        return 0;
    }
    if (path.root != ROOT_HKLM && path.root != ROOT_HKCR) {
        return 0;
    }
    base_len = config->virtual_base.len;
    while (base_len > 0 && config->virtual_base.data[base_len - 1] == L'\\') {
        base_len--;
    }
    if (base_len == 0 ||
        !append_segment(out, cap, &pos, config->virtual_base.data, base_len)) {
        return 0;
    }
    if (tombstone) {
        if (!append_segment(out, cap, &pos, tomb_segment,
                            wlen(tomb_segment))) {
            return 0;
        }
    } else if (!append_segment(out, cap, &pos, keys_segment,
                               wlen(keys_segment))) {
        return 0;
    }
    root_token = path.root == ROOT_HKLM ? L"HKLM" : L"HKCR";
    root_len = 4;
    if (!append_segment(out, cap, &pos, L"\\", 1) ||
        !append_segment(out, cap, &pos, root_token, root_len)) {
        return 0;
    }
    if (path.rest_offset < path.len) {
        if (!append_segment(out, cap, &pos, path.data + path.rest_offset,
                            path.len - path.rest_offset)) {
            return 0;
        }
    }
    *out_len = pos;
    return 1;
}
