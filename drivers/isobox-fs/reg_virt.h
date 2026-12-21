#ifndef ISOBOX_REG_VIRT_H
#define ISOBOX_REG_VIRT_H

/*
 * Pure C registry-virtualization routing core (P4).
 *
 * Paths are canonical registry key paths in DOS form (e.g.
 * L"HKLM\\SOFTWARE\\Vendor\\App", L"HKCU\\Software\\Vendor",
 * L"HKCR\\Vendor.File"). Root aliases are normalized; ASCII comparison is
 * case-insensitive; malformed paths fail closed as IBX_REG_INVALID.
 */

#include "policy_wire.h"

typedef unsigned short ibx_wchar;

typedef struct {
    const ibx_wchar *data;
    ibx_u32 len;
} IbxRegStr;

typedef enum {
    IBX_REG_ACCESS_READ = 0,
    IBX_REG_ACCESS_WRITE = 1,
    IBX_REG_ACCESS_DELETE = 2,
    IBX_REG_ACCESS_ENUM = 3
} IbxRegAccess;

typedef enum {
    IBX_REG_INVALID = 0,
    /* Sandbox account's own HKCU hive (already isolated per box). */
    IBX_REG_OWN_HIVE,
    /* Explicit registry mapping: direct access to the host key. */
    IBX_REG_HOST,
    /* Read: check virtual key first, then fall back to the host key. */
    IBX_REG_VIRTUAL_READ,
    /* Write/create value/subkey redirected to the box virtual key store. */
    IBX_REG_VIRTUAL_WRITE,
    /* Delete key/value recorded as tombstone in the virtual store. */
    IBX_REG_VIRTUAL_DELETE,
    /* Enumerate merges virtual and host views. */
    IBX_REG_VIRTUAL_ENUM,
    /* Write/delete through a read-only explicit mapping. */
    IBX_REG_DENY_READ_ONLY,
    /* Unsupported/other-user hive or root-only destructive operation. */
    IBX_REG_DENY_SYSTEM,
    /* Unmapped write when virtualization is disabled. */
    IBX_REG_DENY_UNMAPPED
} IbxRegRoute;

typedef struct {
    IbxRegStr key;
    /* 0 = read-only, 1 = read-write. */
    ibx_u32 access;
} IbxRegMapping;

typedef struct {
    /*
     * Base key under which virtual keys/tombstones live, e.g.
     * L"HKCU\\Software\\IsoboxVirtualMachine".
     */
    IbxRegStr virtual_base;
    const IbxRegMapping *mappings;
    ibx_u32 mapping_count;
    ibx_u32 registry_enabled;
} IbxRegVirtConfig;

#define IBX_REG_MAX_MAPPINGS 4096u

IbxRegRoute ibx_reg_route_path(const IbxRegVirtConfig *config,
                               IbxRegStr host_key, IbxRegAccess access);

/*
 * Build the virtual key path:
 *   <virtual_base>\Keys\<HKLM|HKCR>\<rest>
 * or, when tombstone != 0:
 *   <virtual_base>\.tombstones\<HKLM|HKCR>\<rest>
 * Returns 1 on success and writes the UTF-16 length into *out_len.
 */
int ibx_reg_build_virtual_path(const IbxRegVirtConfig *config,
                               IbxRegStr host_key, int tombstone,
                               ibx_wchar *out, ibx_u32 cap,
                               ibx_u32 *out_len);

#endif
