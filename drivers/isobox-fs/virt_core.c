#include "virt_core.h"

typedef struct {
    const ibx_wchar *data;
    ibx_u32 len;
} PathView;

static int is_sep(ibx_wchar c) { return c == L'\\' || c == L'/'; }

static ibx_wchar fold_char(ibx_wchar c) {
    if (c >= L'a' && c <= L'z') {
        return (ibx_wchar)(c - L'a' + L'A');
    }
    if (is_sep(c)) {
        return L'\\';
    }
    return c;
}

static int chars_equal(ibx_wchar a, ibx_wchar b) {
    return fold_char(a) == fold_char(b);
}

static int path_is_drive_letter(ibx_wchar c) {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

/*
 * Validates a DOS path and trims trailing separators (except the drive
 * separator). Returns 0 for malformed paths so callers fail closed.
 */
static int make_path_view(IbxWStr raw, PathView *out) {
    ibx_u32 len = raw.len;
    ibx_u32 i;
    if (raw.data == 0 || out == 0 || len < 3) {
        return 0;
    }
    if (!path_is_drive_letter(raw.data[0]) || raw.data[1] != L':' ||
        !is_sep(raw.data[2])) {
        return 0;
    }
    while (len > 3 && is_sep(raw.data[len - 1])) {
        len--;
    }
    if (len == 3) {
        /* Drive root: keep "C:\" as an explicit valid shape. */
    }
    for (i = 0; i < len; ++i) {
        if (raw.data[i] == 0) {
            return 0;
        }
    }
    /* Reject empty components ("C:\\foo") and "." / ".." components. */
    {
        ibx_u32 comp_start = 3;
        i = 3;
        while (i <= len) {
            if (i == len || is_sep(raw.data[i])) {
                ibx_u32 comp_len = i - comp_start;
                if (comp_len == 0) {
                    if (!(i == len && len == 3)) {
                        return 0;
                    }
                } else if ((comp_len == 1 && raw.data[comp_start] == L'.') ||
                           (comp_len == 2 && raw.data[comp_start] == L'.' &&
                            raw.data[comp_start + 1] == L'.')) {
                    return 0;
                }
                comp_start = i + 1;
            }
            i++;
        }
    }
    out->data = raw.data;
    out->len = len;
    return 1;
}

/*
 * True when path equals prefix or lies beneath it at a component boundary.
 */
static int path_within(PathView prefix, PathView path) {
    ibx_u32 i;
    if (prefix.len == 0 || path.len < prefix.len) {
        return 0;
    }
    for (i = 0; i < prefix.len; ++i) {
        if (!chars_equal(prefix.data[i], path.data[i])) {
            return 0;
        }
    }
    if (path.len == prefix.len) {
        return 1;
    }
    /* Special case: prefix is a drive root "C:\". */
    if (prefix.len == 3 && is_sep(prefix.data[2])) {
        return !is_sep(path.data[prefix.len]);
    }
    return is_sep(path.data[prefix.len]);
}

static int make_prefix(IbxWStr raw, PathView *out) {
    return make_path_view(raw, out);
}

static int same_drive(PathView prefix, PathView path) {
    return fold_char(prefix.data[0]) == fold_char(path.data[0]);
}

/*
 * Returns true when path is under system_drive plus one of the virtualized
 * roots: \Users, \ProgramData, \Program Files, \Program Files (x86).
 */
static int in_virtual_scope(const IbxVirtConfig *config, PathView path) {
    static const ibx_wchar users[] = L"\\Users";
    static const ibx_wchar program_data[] = L"\\ProgramData";
    static const ibx_wchar program_files[] = L"\\Program Files";
    static const ibx_wchar program_files_x86[] = L"\\Program Files (x86)";
    static const ibx_wchar *const roots[] = {
        users, program_data, program_files, program_files_x86
    };
    ibx_wchar prefix_buf[64];
    ibx_u32 r;
    if (!path_is_drive_letter(config->system_drive.data[0]) ||
        config->system_drive.len != 2 ||
        config->system_drive.data[1] != L':') {
        return 0;
    }
    if (!chars_equal(config->system_drive.data[0], path.data[0])) {
        return 0;
    }
    for (r = 0; r < sizeof(roots) / sizeof(roots[0]); ++r) {
        ibx_u32 root_len = 0;
        ibx_u32 j;
        PathView root_prefix;
        const ibx_wchar *root = roots[r];
        while (root[root_len] != 0) {
            root_len++;
        }
        if (2 + root_len > sizeof(prefix_buf) / sizeof(prefix_buf[0])) {
            continue;
        }
        prefix_buf[0] = path.data[0];
        prefix_buf[1] = L':';
        for (j = 0; j < root_len; ++j) {
            prefix_buf[2 + j] = root[j];
        }
        root_prefix.data = prefix_buf;
        root_prefix.len = 2 + root_len;
        if (path_within(root_prefix, path)) {
            return 1;
        }
    }
    return 0;
}

static int in_windows_dir(const IbxVirtConfig *config, PathView path) {
    ibx_wchar prefix_buf[32];
    PathView windows_prefix;
    ibx_u32 i;
    static const ibx_wchar windows[] = L"\\Windows";
    ibx_u32 root_len = 0;
    if (!path_is_drive_letter(config->system_drive.data[0]) ||
        config->system_drive.len != 2 ||
        config->system_drive.data[1] != L':') {
        return 0;
    }
    if (!same_drive(
            (PathView){config->system_drive.data, config->system_drive.len},
            path)) {
        return 0;
    }
    while (windows[root_len] != 0) {
        root_len++;
    }
    prefix_buf[0] = path.data[0];
    prefix_buf[1] = L':';
    for (i = 0; i < root_len; ++i) {
        prefix_buf[2 + i] = windows[i];
    }
    windows_prefix.data = prefix_buf;
    windows_prefix.len = 2 + root_len;
    return path_within(windows_prefix, path);
}

IbxRoute ibx_route_path(const IbxVirtConfig *config, IbxWStr host_path,
                        IbxAccess access) {
    PathView path;
    PathView profile;
    PathView box;
    ibx_u32 i;

    if (config == 0 || !make_path_view(host_path, &path)) {
        return IBX_ROUTE_INVALID;
    }
    if (!make_prefix(config->profile_dir, &profile) ||
        !make_prefix(config->box_dir, &box)) {
        return IBX_ROUTE_INVALID;
    }

    if (path_within(profile, path)) {
        return IBX_ROUTE_BOX;
    }
    if (path_within(box, path)) {
        return IBX_ROUTE_DENY_BOX_INTERNAL;
    }

    if (config->mapping_count > IBX_VIRT_MAX_MAPPINGS ||
        (config->mapping_count != 0 && config->mappings == 0)) {
        return IBX_ROUTE_INVALID;
    }
    for (i = 0; i < config->mapping_count; ++i) {
        PathView mapping_path;
        if (!make_prefix(config->mappings[i].path, &mapping_path)) {
            continue;
        }
        if (path_within(mapping_path, path)) {
            if (access == IBX_ACCESS_READ || access == IBX_ACCESS_ENUM) {
                return IBX_ROUTE_HOST;
            }
            if (config->mappings[i].access == 1u) {
                return IBX_ROUTE_HOST;
            }
            return IBX_ROUTE_DENY_READ_ONLY;
        }
    }

    if (access == IBX_ACCESS_READ) {
        if (config->files_enabled != 0 && in_virtual_scope(config, path)) {
            return IBX_ROUTE_VIRTUAL_READ;
        }
        return IBX_ROUTE_HOST;
    }
    if (access == IBX_ACCESS_ENUM) {
        if (config->files_enabled != 0 && in_virtual_scope(config, path)) {
            return IBX_ROUTE_VIRTUAL_ENUM;
        }
        return IBX_ROUTE_HOST;
    }

    /* Write or delete. */
    if (config->files_enabled != 0 && in_virtual_scope(config, path)) {
        return access == IBX_ACCESS_DELETE ? IBX_ROUTE_VIRTUAL_DELETE
                                           : IBX_ROUTE_VIRTUAL_WRITE;
    }
    if (in_windows_dir(config, path) || path.len == 3) {
        return IBX_ROUTE_DENY_SYSTEM_CRITICAL;
    }
    return IBX_ROUTE_DENY_UNMAPPED;
}

int ibx_build_virtual_path(const IbxVirtConfig *config, IbxWStr host_path,
                           int tombstone, ibx_wchar *out, ibx_u32 cap,
                           ibx_u32 *out_len) {
    PathView path;
    PathView box;
    ibx_u32 pos = 0;
    ibx_u32 rest_start;
    static const ibx_wchar virt[] = L"\\virtual";
    static const ibx_wchar tombs[] = L"\\.tombstones";
    ibx_u32 i;
    ibx_u32 virt_len = 0;
    ibx_u32 tombs_len = 0;

    if (config == 0 || out == 0 || out_len == 0 || cap == 0 ||
        !make_path_view(host_path, &path) ||
        !make_prefix(config->box_dir, &box)) {
        return 0;
    }
    while (virt[virt_len] != 0) {
        virt_len++;
    }
    while (tombs[tombs_len] != 0) {
        tombs_len++;
    }
    if (box.len + virt_len + (tombstone ? tombs_len : 0) + 1 + 1 > cap) {
        return 0;
    }
    for (i = 0; i < box.len; ++i) {
        out[pos++] = is_sep(box.data[i]) ? L'\\' : box.data[i];
    }
    for (i = 0; i < virt_len; ++i) {
        out[pos++] = virt[i];
    }
    if (tombstone) {
        for (i = 0; i < tombs_len; ++i) {
            out[pos++] = tombs[i];
        }
    }
    if (pos + 1 > cap) {
        return 0;
    }
    out[pos++] = L'\\';
    if (pos + 1 > cap) {
        return 0;
    }
    out[pos++] = fold_char(path.data[0]);
    rest_start = 3; /* after "C:\" */
    if (path.len > rest_start) {
        ibx_u32 rest_len = path.len - rest_start;
        if (pos + 1 + rest_len > cap) {
            return 0;
        }
        out[pos++] = L'\\';
        for (i = 0; i < rest_len; ++i) {
            ibx_wchar c = path.data[rest_start + i];
            out[pos++] = is_sep(c) ? L'\\' : c;
        }
    }
    *out_len = pos;
    return 1;
}
