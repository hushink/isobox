#ifndef ISOBOX_SID_UTIL_H
#define ISOBOX_SID_UTIL_H

/*
 * Pure C SID string -> binary SID parser shared by the driver and host tests.
 * Parses canonical SID strings such as L"S-1-5-21-1-2-3-1001" into the
 * Windows binary SID layout (revision, sub-authority count, 6-byte big-endian
 * identifier authority, little-endian 32-bit sub-authorities).
 */

#include "policy_wire.h"

typedef unsigned short ibx_wchar;
typedef unsigned long long ibx_u64;

#define IBX_SID_MAX_BYTES 68u

/* Returns 1 on success and writes the SID byte count into *out_size. */
int ibx_sid_parse(const ibx_wchar *text, ibx_u32 len, ibx_u8 *out,
                  ibx_u32 cap, ibx_u32 *out_size);

#endif
