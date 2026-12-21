#ifndef ISOBOX_VIRT_CORE_H
#define ISOBOX_VIRT_CORE_H

/*
 * Pure C file-virtualization routing core shared by the minifilter driver and
 * user-mode host tests. Paths are canonical absolute DOS paths in UTF-16
 * (e.g. L"C:\\Users\\alice\\file.txt"); '/' and '\\' are both accepted as
 * separators, ASCII comparison is case-insensitive, non-ASCII comparison is
 * exact. Malformed paths (relative, dot components, empty components) fail
 * closed as IBX_ROUTE_INVALID.
 */

#include "policy_wire.h"

typedef unsigned short ibx_wchar;

typedef struct {
    const ibx_wchar *data;
    ibx_u32 len;
} IbxWStr;

typedef enum {
    IBX_ACCESS_READ = 0,
    IBX_ACCESS_WRITE = 1,
    IBX_ACCESS_DELETE = 2,
    IBX_ACCESS_ENUM = 3
} IbxAccess;

typedef enum {
    IBX_ROUTE_INVALID = 0,
    /* Direct access to a path inside the box profile. */
    IBX_ROUTE_BOX,
    /* Direct access to a host path (read, or explicit read-write mapping). */
    IBX_ROUTE_HOST,
    /* Read inside a virtualized root: check virtual layer first, then host. */
    IBX_ROUTE_VIRTUAL_READ,
    /* Write must be redirected to the box virtual store. */
    IBX_ROUTE_VIRTUAL_WRITE,
    /* Delete must tombstone/remove only the virtual layer. */
    IBX_ROUTE_VIRTUAL_DELETE,
    /* Directory enumeration must merge virtual layer and host. */
    IBX_ROUTE_VIRTUAL_ENUM,
    /* Write/delete through a read-only explicit mapping. */
    IBX_ROUTE_DENY_READ_ONLY,
    /* Access to box metadata/store paths outside profile. */
    IBX_ROUTE_DENY_BOX_INTERNAL,
    /* Write/delete to system-critical paths. */
    IBX_ROUTE_DENY_SYSTEM_CRITICAL,
    /* Write/delete outside mapped and virtualized roots. */
    IBX_ROUTE_DENY_UNMAPPED
} IbxRoute;

typedef struct {
    /* Host path (directory or file). */
    IbxWStr path;
    /* 0 = read-only, 1 = read-write. */
    ibx_u32 access;
} IbxVirtMapping;

typedef struct {
    IbxWStr box_dir;
    IbxWStr profile_dir;
    /* Two characters, e.g. L"C:". */
    IbxWStr system_drive;
    const IbxVirtMapping *mappings;
    ibx_u32 mapping_count;
    ibx_u32 files_enabled;
    /* 0 = virtualize unmapped writes (default), 1 = deny them. */
    ibx_u32 deny_writes;
} IbxVirtConfig;

#define IBX_VIRT_MAX_MAPPINGS 4096u

/* Decide how a sandbox access to host_path should be routed. */
IbxRoute ibx_route_path(const IbxVirtConfig *config, IbxWStr host_path,
                        IbxAccess access);

/*
 * Build the box virtual store path for a valid host path:
 *   <box_dir>\virtual\<Drive>\<rest>
 * or, when tombstone != 0:
 *   <box_dir>\virtual\.tombstones\<Drive>\<rest>
 * Returns 1 on success and writes the UTF-16 length into *out_len.
 */
int ibx_build_virtual_path(const IbxVirtConfig *config, IbxWStr host_path,
                           int tombstone, ibx_wchar *out, ibx_u32 cap,
                           ibx_u32 *out_len);

#endif
