/*
 * isobox-fs.sys: optional kernel minifilter prototype.
 *
 * P1 scope: register/unregister as a minifilter, expose the ACL-restricted
 * control device \\.\IsoboxControl and store/remove per-box policy payloads
 * sent by the elevated helper. File virtualization callbacks will be added in
 * the next milestone; the pre-create callback is a pass-through placeholder.
 */

#include <fltKernel.h>
#include <wdmsec.h>

#include "policy_wire.h"
#include "sid_util.h"

#define ISOBOX_POOL_TAG 'xbFI' /* "IFbx" in memory; distinct driver pool tag */
#define ISOBOX_DEVICE_NAME L"\\Device\\IsoboxControl"
#define ISOBOX_SYMLINK_NAME L"\\DosDevices\\IsoboxControl"
#define ISOBOX_FILTER_ALTITUDE L"370000"

/* Must match src/driver.rs CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801/0x802,
 * METHOD_BUFFERED, FILE_WRITE_DATA). */
#define IOCTL_ISOBOX_SET_BOX_POLICY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_ISOBOX_REMOVE_BOX \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_WRITE_DATA)

/* Compile-time contract with crates/isobox/src/driver.rs. */
typedef char ibx_check_ioctl_set[(IOCTL_ISOBOX_SET_BOX_POLICY == 0x0022A004u) ? 1 : -1];
typedef char ibx_check_ioctl_remove[(IOCTL_ISOBOX_REMOVE_BOX == 0x0022A008u) ? 1 : -1];

static const GUID g_IsoboxDeviceClassGuid = {
    0x7c3e2f10,
    0x5b4a,
    0x4c8d,
    {0x9e, 0x21, 0x3a, 0xb4, 0x5c, 0x6d, 0x7e, 0x8f}
};

typedef struct _ISOBOX_MAPPING {
    ULONG Access;
    UNICODE_STRING Path;
} ISOBOX_MAPPING;

typedef struct _ISOBOX_REGISTRY_MAPPING {
    ULONG Access;
    UNICODE_STRING Key;
} ISOBOX_REGISTRY_MAPPING;

typedef struct _ISOBOX_BOX_POLICY {
    LIST_ENTRY Link;
    LONG RefCount;
    ULONG Flags;
    UCHAR SidBytes[IBX_SID_MAX_BYTES];
    ULONG SidSize;
    UNICODE_STRING Sid;
    UNICODE_STRING BoxId;
    UNICODE_STRING BoxDir;
    UNICODE_STRING ProfileDir;
    ULONG MappingCount;
    ISOBOX_MAPPING *Mappings;
    ULONG RegistryMappingCount;
    ISOBOX_REGISTRY_MAPPING *RegistryMappings;
} ISOBOX_BOX_POLICY;

static PFLT_FILTER g_Filter;
static PDEVICE_OBJECT g_ControlDevice;
static LIST_ENTRY g_PolicyList;
static KSPIN_LOCK g_PolicyLock;

static VOID FreeUnicodeString(UNICODE_STRING *s) {
    if (s->Buffer != NULL) {
        ExFreePoolWithTag(s->Buffer, ISOBOX_POOL_TAG);
        s->Buffer = NULL;
    }
    s->Length = 0;
    s->MaximumLength = 0;
}

static VOID FreeBoxPolicy(ISOBOX_BOX_POLICY *policy) {
    ULONG i;
    if (policy == NULL) {
        return;
    }
    FreeUnicodeString(&policy->Sid);
    FreeUnicodeString(&policy->BoxId);
    FreeUnicodeString(&policy->BoxDir);
    FreeUnicodeString(&policy->ProfileDir);
    if (policy->Mappings != NULL) {
        for (i = 0; i < policy->MappingCount; ++i) {
            FreeUnicodeString(&policy->Mappings[i].Path);
        }
        ExFreePoolWithTag(policy->Mappings, ISOBOX_POOL_TAG);
    }
    if (policy->RegistryMappings != NULL) {
        for (i = 0; i < policy->RegistryMappingCount; ++i) {
            FreeUnicodeString(&policy->RegistryMappings[i].Key);
        }
        ExFreePoolWithTag(policy->RegistryMappings, ISOBOX_POOL_TAG);
    }
    ExFreePoolWithTag(policy, ISOBOX_POOL_TAG);
}

static NTSTATUS CopyWireString(const ibx_u8 *bytes, ibx_u32 byte_len,
                               UNICODE_STRING *out) {
    WCHAR *buffer;
    if (bytes == NULL || out == NULL || byte_len == 0 ||
        (byte_len & 1u) != 0 || byte_len > 0xFFFCu) {
        return STATUS_INVALID_PARAMETER;
    }
    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)byte_len + 2,
                             ISOBOX_POOL_TAG);
    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(buffer, bytes, byte_len);
    buffer[byte_len / 2] = L'\0';
    out->Buffer = buffer;
    out->Length = (USHORT)byte_len;
    out->MaximumLength = (USHORT)(byte_len + 2);
    return STATUS_SUCCESS;
}

/*
 * Convert a DOS path ("C:\...") into the NT volume form returned by
 * FltGetFileNameInformation ("\Device\HarddiskVolumeX\..."). Must be called
 * at PASSIVE_LEVEL with g_Filter registered.
 */
static NTSTATUS ConvertDosPathToNt(const ibx_u8 *bytes, ibx_u32 byte_len,
                                   UNICODE_STRING *out) {
    const WCHAR *units = (const WCHAR *)bytes;
    WCHAR drive_name[3];
    UNICODE_STRING drive;
    PFLT_VOLUME volume = NULL;
    UNICODE_STRING volume_name;
    ULONG needed = 0;
    NTSTATUS status;
    USHORT rest_bytes;
    USHORT total;
    WCHAR *buffer;

    if (bytes == NULL || out == NULL || byte_len < 6 || (byte_len & 1u) != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!((units[0] >= L'A' && units[0] <= L'Z') ||
          (units[0] >= L'a' && units[0] <= L'z')) ||
        units[1] != L':' || units[2] != L'\\') {
        return STATUS_INVALID_PARAMETER;
    }
    drive_name[0] = units[0];
    drive_name[1] = L':';
    drive_name[2] = L'\0';
    RtlInitUnicodeString(&drive, drive_name);
    status = FltGetVolumeFromName(g_Filter, &drive, &volume);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    RtlZeroMemory(&volume_name, sizeof(volume_name));
    needed = 0;
    status = FltGetVolumeName(volume, &volume_name, &needed);
    if (needed == 0 || needed > 0xFFF0u) {
        FltObjectDereference(volume);
        return STATUS_INVALID_PARAMETER;
    }
    buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)needed + 2,
                             ISOBOX_POOL_TAG);
    if (buffer == NULL) {
        FltObjectDereference(volume);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(buffer, (SIZE_T)needed + 2);
    volume_name.Buffer = buffer;
    volume_name.Length = 0;
    volume_name.MaximumLength = (USHORT)needed;
    status = FltGetVolumeName(volume, &volume_name, &needed);
    FltObjectDereference(volume);
    if (!NT_SUCCESS(status) || volume_name.Length == 0) {
        ExFreePoolWithTag(buffer, ISOBOX_POOL_TAG);
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }
    while (volume_name.Length >= sizeof(WCHAR) &&
           volume_name.Buffer[volume_name.Length / sizeof(WCHAR) - 1] ==
               L'\\') {
        volume_name.Length -= sizeof(WCHAR);
    }
    rest_bytes = (USHORT)(byte_len - 2 * sizeof(WCHAR));
    if ((ULONG)volume_name.Length + rest_bytes > 0xFFFCu) {
        ExFreePoolWithTag(buffer, ISOBOX_POOL_TAG);
        return STATUS_INVALID_PARAMETER;
    }
    total = (USHORT)(volume_name.Length + rest_bytes);
    out->Buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)total + 2,
                                  ISOBOX_POOL_TAG);
    if (out->Buffer == NULL) {
        ExFreePoolWithTag(buffer, ISOBOX_POOL_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(out->Buffer, volume_name.Buffer, volume_name.Length);
    RtlCopyMemory((PUCHAR)out->Buffer + volume_name.Length, bytes + 4,
                  rest_bytes);
    out->Buffer[total / sizeof(WCHAR)] = L'\0';
    out->Length = total;
    out->MaximumLength = (USHORT)(total + 2);
    ExFreePoolWithTag(buffer, ISOBOX_POOL_TAG);
    return STATUS_SUCCESS;
}

static NTSTATUS CopyDosPathAsNt(const ibx_u8 *bytes, ibx_u32 byte_len,
                                UNICODE_STRING *out) {
    RtlZeroMemory(out, sizeof(*out));
    return ConvertDosPathToNt(bytes, byte_len, out);
}

static int SidEquals(const UCHAR *a, ULONG a_size, const UCHAR *b,
                     ULONG b_size) {
    if (a_size != b_size || a_size == 0 || a_size > IBX_SID_MAX_BYTES) {
        return 0;
    }
    return RtlCompareMemory(a, b, b_size) == b_size;
}

static int UnicodePathWithin(const UNICODE_STRING *prefix,
                             const UNICODE_STRING *path) {
    USHORT prefix_len;
    UNICODE_STRING p;
    UNICODE_STRING q;
    if (prefix == NULL || path == NULL || prefix->Buffer == NULL ||
        path->Buffer == NULL) {
        return 0;
    }
    prefix_len = prefix->Length;
    while (prefix_len >= sizeof(WCHAR) &&
           prefix->Buffer[prefix_len / sizeof(WCHAR) - 1] == L'\\') {
        prefix_len -= sizeof(WCHAR);
    }
    if (prefix_len == 0 || path->Length < prefix_len) {
        return 0;
    }
    p = *prefix;
    p.Length = prefix_len;
    q.Buffer = path->Buffer;
    q.Length = prefix_len;
    q.MaximumLength = prefix_len;
    if (RtlCompareUnicodeString(&p, &q, TRUE) != 0) {
        return 0;
    }
    if (path->Length == prefix_len) {
        return 1;
    }
    return path->Buffer[prefix_len / sizeof(WCHAR)] == L'\\';
}

static NTSTATUS QueryCurrentProcessSid(UCHAR *out, ULONG *out_size) {
    PEPROCESS process;
    PACCESS_TOKEN token;
    PVOID info = NULL;
    NTSTATUS status;
    PTOKEN_USER user;
    UCHAR count;
    UCHAR sid_len;

    if (out == NULL || out_size == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    process = PsGetCurrentProcess();
    token = PsReferencePrimaryToken(process);
    if (token == NULL) {
        return STATUS_UNSUCCESSFUL;
    }
    status = SeQueryInformationToken(token, TokenUser, &info);
    PsDereferencePrimaryToken(token);
    if (!NT_SUCCESS(status) || info == NULL) {
        if (info != NULL) {
            ExFreePool(info);
        }
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }
    user = (PTOKEN_USER)info;
    count = ((PUCHAR)user->User.Sid)[1];
    sid_len = (UCHAR)(8u + 4u * (ULONG)count);
    if (sid_len > IBX_SID_MAX_BYTES) {
        ExFreePool(info);
        return STATUS_INVALID_SID;
    }
    RtlCopyMemory(out, user->User.Sid, sid_len);
    *out_size = sid_len;
    ExFreePool(info);
    return STATUS_SUCCESS;
}

static NTSTATUS BuildBoxPolicy(const ibx_u8 *buf, ibx_u32 len,
                               ISOBOX_BOX_POLICY **out) {
    IbxBoxPolicyWire view;
    ISOBOX_BOX_POLICY *policy;
    NTSTATUS status;
    const ibx_u8 *cursor;
    const ibx_u8 *end;
    ULONG i;

    *out = NULL;
    if (!ibx_parse_box_policy(buf, len, &view)) {
        return STATUS_INVALID_PARAMETER;
    }
    policy = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*policy),
                             ISOBOX_POOL_TAG);
    if (policy == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(policy, sizeof(*policy));
    InitializeListHead(&policy->Link);
    policy->RefCount = 1;
    policy->Flags = view.flags;

    {
        ibx_u32 sid_binary_size = 0;
        if (!ibx_sid_parse((const ibx_wchar *)view.sid, view.sid_bytes / 2u,
                           policy->SidBytes, sizeof(policy->SidBytes),
                           &sid_binary_size)) {
            status = STATUS_INVALID_PARAMETER;
            goto fail;
        }
        policy->SidSize = sid_binary_size;
    }
    status = CopyWireString(view.sid, view.sid_bytes, &policy->Sid);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }
    status = CopyWireString(view.box_id, view.box_id_bytes, &policy->BoxId);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }
    status = CopyDosPathAsNt(view.box_dir, view.box_dir_bytes,
                             &policy->BoxDir);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }
    status = CopyDosPathAsNt(view.profile_dir, view.profile_dir_bytes,
                             &policy->ProfileDir);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }

    if (view.mapping_count > 0) {
        policy->Mappings = ExAllocatePool2(
            POOL_FLAG_NON_PAGED,
            (SIZE_T)view.mapping_count * sizeof(ISOBOX_MAPPING),
            ISOBOX_POOL_TAG);
        if (policy->Mappings == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto fail;
        }
        RtlZeroMemory(policy->Mappings,
                      (SIZE_T)view.mapping_count * sizeof(ISOBOX_MAPPING));
        policy->MappingCount = view.mapping_count;
        cursor = view.mappings;
        end = view.mappings + view.mappings_bytes;
        for (i = 0; i < view.mapping_count; ++i) {
            ibx_u32 access;
            const ibx_u8 *path;
            ibx_u32 path_bytes;
            if (!ibx_wire_next_mapping(&cursor, end, &access, &path,
                                       &path_bytes)) {
                status = STATUS_INVALID_PARAMETER;
                goto fail;
            }
            policy->Mappings[i].Access = access;
            status = CopyDosPathAsNt(path, path_bytes,
                                     &policy->Mappings[i].Path);
            if (!NT_SUCCESS(status)) {
                goto fail;
            }
        }
    }

    if (view.registry_mapping_count > 0) {
        policy->RegistryMappings = ExAllocatePool2(
            POOL_FLAG_NON_PAGED,
            (SIZE_T)view.registry_mapping_count * sizeof(ISOBOX_REGISTRY_MAPPING),
            ISOBOX_POOL_TAG);
        if (policy->RegistryMappings == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto fail;
        }
        RtlZeroMemory(
            policy->RegistryMappings,
            (SIZE_T)view.registry_mapping_count *
                sizeof(ISOBOX_REGISTRY_MAPPING));
        policy->RegistryMappingCount = view.registry_mapping_count;
        cursor = view.registry_mappings;
        end = view.registry_mappings + view.registry_mappings_bytes;
        for (i = 0; i < view.registry_mapping_count; ++i) {
            ibx_u32 access;
            const ibx_u8 *path;
            ibx_u32 path_bytes;
            if (!ibx_wire_next_mapping(&cursor, end, &access, &path,
                                       &path_bytes)) {
                status = STATUS_INVALID_PARAMETER;
                goto fail;
            }
            policy->RegistryMappings[i].Access = access;
            status = CopyWireString(path, path_bytes,
                                    &policy->RegistryMappings[i].Key);
            if (!NT_SUCCESS(status)) {
                goto fail;
            }
        }
    }

    *out = policy;
    return STATUS_SUCCESS;

fail:
    FreeBoxPolicy(policy);
    return status;
}

static VOID ReleasePolicy(ISOBOX_BOX_POLICY *policy) {
    if (policy == NULL) {
        return;
    }
    if (InterlockedDecrement(&policy->RefCount) == 0) {
        FreeBoxPolicy(policy);
    }
}

static ISOBOX_BOX_POLICY *LookupPolicyBySid(const UCHAR *sid, ULONG sid_size) {
    KIRQL old_irql;
    LIST_ENTRY *entry;
    ISOBOX_BOX_POLICY *found = NULL;

    KeAcquireSpinLock(&g_PolicyLock, &old_irql);
    for (entry = g_PolicyList.Flink; entry != &g_PolicyList;
         entry = entry->Flink) {
        ISOBOX_BOX_POLICY *iter =
            CONTAINING_RECORD(entry, ISOBOX_BOX_POLICY, Link);
        if (SidEquals(iter->SidBytes, iter->SidSize, sid, sid_size)) {
            InterlockedIncrement(&iter->RefCount);
            found = iter;
            break;
        }
    }
    KeReleaseSpinLock(&g_PolicyLock, old_irql);
    return found;
}

static VOID InsertOrReplacePolicy(ISOBOX_BOX_POLICY *new_policy) {
    KIRQL old_irql;
    LIST_ENTRY *entry;
    ISOBOX_BOX_POLICY *existing = NULL;

    KeAcquireSpinLock(&g_PolicyLock, &old_irql);
    for (entry = g_PolicyList.Flink; entry != &g_PolicyList;
         entry = entry->Flink) {
        ISOBOX_BOX_POLICY *iter =
            CONTAINING_RECORD(entry, ISOBOX_BOX_POLICY, Link);
        if (iter->BoxId.Length == new_policy->BoxId.Length &&
            RtlCompareMemory(iter->BoxId.Buffer, new_policy->BoxId.Buffer,
                             iter->BoxId.Length) == iter->BoxId.Length) {
            existing = iter;
            break;
        }
    }
    if (existing != NULL) {
        RemoveEntryList(&existing->Link);
    }
    InsertTailList(&g_PolicyList, &new_policy->Link);
    KeReleaseSpinLock(&g_PolicyLock, old_irql);

    if (existing != NULL) {
        ReleasePolicy(existing);
    }
}

static NTSTATUS HandleSetBoxPolicy(const ibx_u8 *buf, ibx_u32 len) {
    ISOBOX_BOX_POLICY *policy = NULL;
    NTSTATUS status = BuildBoxPolicy(buf, len, &policy);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    /*
     * The deny strategy is enforced by the pre-create callback below. The
     * virtualize strategy still requires path redirection/overlay callbacks;
     * reject it for now so it cannot silently pass writes through to the host.
     */
    if ((policy->Flags & IBX_WIRE_FLAG_FILES) != 0 &&
        (policy->Flags & IBX_WIRE_FLAG_DENY_WRITES) == 0) {
        ReleasePolicy(policy);
        return STATUS_NOT_SUPPORTED;
    }
    InsertOrReplacePolicy(policy);
    return STATUS_SUCCESS;
}

static NTSTATUS HandleRemoveBox(const ibx_u8 *buf, ibx_u32 len) {
    const ibx_u8 *box_id;
    ibx_u32 box_id_bytes;
    KIRQL old_irql;
    LIST_ENTRY *entry;
    ISOBOX_BOX_POLICY *found = NULL;

    if (!ibx_parse_remove_box(buf, len, &box_id, &box_id_bytes)) {
        return STATUS_INVALID_PARAMETER;
    }
    KeAcquireSpinLock(&g_PolicyLock, &old_irql);
    for (entry = g_PolicyList.Flink; entry != &g_PolicyList;
         entry = entry->Flink) {
        ISOBOX_BOX_POLICY *iter =
            CONTAINING_RECORD(entry, ISOBOX_BOX_POLICY, Link);
        if (iter->BoxId.Length == (USHORT)box_id_bytes &&
            RtlCompareMemory(iter->BoxId.Buffer, box_id, box_id_bytes) ==
                box_id_bytes) {
            found = iter;
            RemoveEntryList(&iter->Link);
            break;
        }
    }
    KeReleaseSpinLock(&g_PolicyLock, old_irql);

    if (found != NULL) {
        ReleasePolicy(found);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS IsoboxDispatchPassThrough(PDEVICE_OBJECT DeviceObject,
                                          PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS IsoboxDispatchDeviceControl(PDEVICE_OBJECT DeviceObject,
                                            PIRP Irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status;
    ULONG in_len = stack->Parameters.DeviceIoControl.InputBufferLength;
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (buffer == NULL || in_len == 0) {
        status = STATUS_INVALID_PARAMETER;
    } else {
        switch (stack->Parameters.DeviceIoControl.IoControlCode) {
        case IOCTL_ISOBOX_SET_BOX_POLICY:
            status = HandleSetBoxPolicy((const ibx_u8 *)buffer,
                                        (ibx_u32)in_len);
            break;
        case IOCTL_ISOBOX_REMOVE_BOX:
            status = HandleRemoveBox((const ibx_u8 *)buffer, (ibx_u32)in_len);
            break;
        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
    }
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID DeleteControlDevice(VOID) {
    UNICODE_STRING symlink_name;
    if (g_ControlDevice == NULL) {
        return;
    }
    RtlInitUnicodeString(&symlink_name, ISOBOX_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symlink_name);
    IoDeleteDevice(g_ControlDevice);
    g_ControlDevice = NULL;
}

static NTSTATUS CreateControlDevice(PDRIVER_OBJECT DriverObject) {
    UNICODE_STRING device_name;
    UNICODE_STRING symlink_name;
    UNICODE_STRING sddl;
    NTSTATUS status;

    RtlInitUnicodeString(&device_name, ISOBOX_DEVICE_NAME);
    RtlInitUnicodeString(&symlink_name, ISOBOX_SYMLINK_NAME);
    RtlInitUnicodeString(&sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

    status = IoCreateDeviceSecure(DriverObject, 0, &device_name,
                                  FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                                  FALSE, &sddl, &g_IsoboxDeviceClassGuid,
                                  &g_ControlDevice);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    g_ControlDevice->Flags |= DO_BUFFERED_IO;

    status = IoCreateSymbolicLink(&symlink_name, &device_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_ControlDevice);
        g_ControlDevice = NULL;
        return status;
    }
    return STATUS_SUCCESS;
}

static VOID ClearPolicies(VOID) {
    while (!IsListEmpty(&g_PolicyList)) {
        LIST_ENTRY *entry = RemoveHeadList(&g_PolicyList);
        ISOBOX_BOX_POLICY *policy =
            CONTAINING_RECORD(entry, ISOBOX_BOX_POLICY, Link);
        ReleasePolicy(policy);
    }
}

static int IsWriteLikeCreate(PFLT_CALLBACK_DATA Data) {
    ACCESS_MASK desired = 0;
    ULONG options;
    ULONG disposition;
    ULONG create_options;

    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        desired = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }
    options = Data->Iopb->Parameters.Create.Options;
    disposition = (options >> 24) & 0xFFu;
    create_options = options & 0x00FFFFFFu;
    if ((desired & 0x520D0006u) != 0) {
        /* FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC |
         * WRITE_OWNER | MAXIMUM_ALLOWED | GENERIC_WRITE | GENERIC_ALL */
        return 1;
    }
    if ((create_options & 0x00001000u) != 0) { /* FILE_DELETE_ON_CLOSE */
        return 1;
    }
    switch (disposition) {
    case 0: /* FILE_SUPERSEDE */
    case 2: /* FILE_CREATE */
    case 3: /* FILE_OPEN_IF */
    case 4: /* FILE_OVERWRITE */
    case 5: /* FILE_OVERWRITE_IF */
        return 1;
    default:
        return 0;
    }
}

static int WriteAllowedByDenyPolicy(const ISOBOX_BOX_POLICY *policy,
                                    const UNICODE_STRING *path) {
    ULONG i;
    if (UnicodePathWithin(&policy->ProfileDir, path)) {
        return 1;
    }
    if (UnicodePathWithin(&policy->BoxDir, path)) {
        return 0;
    }
    for (i = 0; i < policy->MappingCount; ++i) {
        if (UnicodePathWithin(&policy->Mappings[i].Path, path)) {
            return policy->Mappings[i].Access == 1u;
        }
    }
    return 0;
}

static FLT_PREOP_CALLBACK_STATUS IsoboxPreCreate(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !IsWriteLikeCreate(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    {
        UCHAR sid_bytes[IBX_SID_MAX_BYTES];
        ULONG sid_size = 0;
        ISOBOX_BOX_POLICY *policy;
        PFLT_FILE_NAME_INFORMATION name_info = NULL;
        NTSTATUS status;

        status = QueryCurrentProcessSid(sid_bytes, &sid_size);
        if (!NT_SUCCESS(status)) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        policy = LookupPolicyBySid(sid_bytes, sid_size);
        if (policy == NULL) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        if ((policy->Flags & IBX_WIRE_FLAG_FILES) == 0 ||
            (policy->Flags & IBX_WIRE_FLAG_DENY_WRITES) == 0) {
            ReleasePolicy(policy);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        status = FltGetFileNameInformation(
            Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &name_info);
        if (!NT_SUCCESS(status) || name_info == NULL) {
            ReleasePolicy(policy);
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        status = FltParseFileNameInformation(name_info);
        if (NT_SUCCESS(status) &&
            WriteAllowedByDenyPolicy(policy, &name_info->Name)) {
            FltReleaseFileNameInformation(name_info);
            ReleasePolicy(policy);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        FltReleaseFileNameInformation(name_info);
        ReleasePolicy(policy);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
}

static const FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    {IRP_MJ_CREATE, 0, IsoboxPreCreate, NULL, NULL},
    {IRP_MJ_OPERATION_END}
};

static NTSTATUS IsoboxUnload(FLT_FILTER_UNLOAD_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Flags);
    if (g_Filter != NULL) {
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
    }
    DeleteControlDevice();
    ClearPolicies();
    return STATUS_SUCCESS;
}

static const FLT_REGISTRATION g_Registration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_Callbacks,
    IsoboxUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject,
                     PUNICODE_STRING RegistryPath) {
    NTSTATUS status;
    UNICODE_STRING altitude;

    UNREFERENCED_PARAMETER(RegistryPath);

    InitializeListHead(&g_PolicyList);
    KeInitializeSpinLock(&g_PolicyLock);

    DriverObject->MajorFunction[IRP_MJ_CREATE] = IsoboxDispatchPassThrough;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = IsoboxDispatchPassThrough;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = IsoboxDispatchPassThrough;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] =
        IsoboxDispatchDeviceControl;

    RtlInitUnicodeString(&altitude, ISOBOX_FILTER_ALTITUDE);
    status = FltRegisterFilter(DriverObject, &g_Registration, &g_Filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = CreateControlDevice(DriverObject);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
        return status;
    }

    status = FltStartFiltering(g_Filter);
    if (!NT_SUCCESS(status)) {
        DeleteControlDevice();
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
        return status;
    }

    return STATUS_SUCCESS;
}
