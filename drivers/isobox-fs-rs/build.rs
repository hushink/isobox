use wdk_build::BuilderExt;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = wdk_build::Config::from_env_auto()?;
    config.configure_binary_build()?;

    let bindings = bindgen::Builder::wdk_default(&config)?
        .header_contents(
            "flt_wrapper.h",
            "#define NDIS630 1\n#include <fltKernel.h>\n#include <wdmsec.h>\n#include <ndis.h>\n#include <fwpmk.h>\n#include <fwpsk.h>\n",
        )
        .allowlist_function("FwpsCalloutRegister0")
        .allowlist_function("FwpsCalloutUnregisterByKey0")
        .allowlist_function("FwpsCalloutUnregisterById0")
        .allowlist_function("FwpmEngineOpen0")
        .allowlist_function("FwpmEngineClose0")
        .allowlist_function("FwpmCalloutAdd0")
        .allowlist_function("FwpmCalloutDeleteByKey0")
        .allowlist_function("FwpmFilterAdd0")
        .allowlist_function("FwpmFilterDeleteByKey0")
        .allowlist_type("FWPS_CALLOUT0")
        .allowlist_type("FWPS_CALLOUT_CLASSIFY_FN0")
        .allowlist_type("FWPS_CALLOUT_NOTIFY_FN0")
        .allowlist_type("FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0")
        .allowlist_type("FWPS_INCOMING_VALUES0")
        .allowlist_type("FWPS_INCOMING_VALUE0")
        .allowlist_type("FWPS_INCOMING_METADATA_VALUES0")
        .allowlist_type("FWPS_FILTER0")
        .allowlist_type("FWPS_CLASSIFY_OUT0")
        .allowlist_type("FWPS_CLASSIFY_ACTION")
        .allowlist_type("FWP_VALUE0")
        .allowlist_type("FWP_CONDITION_VALUE0")
        .allowlist_type("FWPM_SESSION0")
        .allowlist_type("FWPM_CALLOUT0")
        .allowlist_type("FWPM_FILTER0")
        .allowlist_type("FWPM_FILTER_CONDITION0")
        .allowlist_type("FWPM_ACTION0")
        .allowlist_type("FWPM_DISPLAY_DATA0")
        .allowlist_type("FWP_BYTE_ARRAY16")
        .allowlist_type("FWP_BYTE_BLOB")
        .allowlist_type("SEC_WINNT_AUTH_IDENTITY_W")
        .allowlist_type("GUID")
        .allowlist_function("FltRegisterFilter")
        .allowlist_function("FltUnregisterFilter")
        .allowlist_function("FltStartFiltering")
        .allowlist_function("FltGetFileNameInformation")
        .allowlist_function("FltParseFileNameInformation")
        .allowlist_function("FltReleaseFileNameInformation")
        .allowlist_function("FltGetVolumeFromName")
        .allowlist_function("FltGetVolumeFromFileObject")
        .allowlist_function("FltGetVolumeName")
        .allowlist_function("FltGetVolumeInstanceFromName")
        .allowlist_function("FltCheckAndGrowNameControl")
        .allowlist_function("FltObjectDereference")
        .allowlist_function("FltSetCallbackDataDirty")
        .allowlist_function("FltCreateFileEx2")
        .allowlist_function("IoGetTransactionParameterBlock")
        .allowlist_function("FltClose")
        .allowlist_function("FltGetFileNameInformationUnsafe")
        .allowlist_function("FltQueryDirectoryFile")
        .allowlist_function("FltReadFile")
        .allowlist_function("FltQueryInformationFile")
        .allowlist_function("FltWriteFile")
        .allowlist_function("FltFsControlFile")
        .allowlist_function("FltSetInformationFile")
        .allowlist_function("ObReferenceObjectByHandle")
        .allowlist_var("IoFileObjectType")
        .allowlist_function("ObDereferenceObject")
        .allowlist_function("ObfDereferenceObject")
        .allowlist_function("IoReplaceFileObjectName")
        .allowlist_function("WdmlibIoCreateDeviceSecure")
        .allowlist_type("FLT_REGISTRATION")
        .allowlist_type("FLT_OPERATION_REGISTRATION")
        .allowlist_type("FLT_FILTER_UNLOAD_FLAGS")
        .allowlist_type("FLT_PREOP_CALLBACK_STATUS")
        .allowlist_type("FLT_POSTOP_CALLBACK_STATUS")
        .allowlist_type("FLT_PRE_OPERATION_CALLBACK")
        .allowlist_type("FLT_POST_OPERATION_CALLBACK")
        .allowlist_type("FLT_FILTER_UNLOAD_CALLBACK")
        .allowlist_type("FLT_CALLBACK_DATA")
        .allowlist_type("FLT_IO_PARAMETER_BLOCK")
        .allowlist_type("FLT_FILE_NAME_INFORMATION")
        .allowlist_type("FLT_FILE_NAME_OPTIONS")
        .allowlist_type("FLT_FILTER")
        .allowlist_type("FLT_RELATED_OBJECTS")
        .allowlist_type("FLT_INSTANCE")
        .allowlist_type("FLT_VOLUME")
        .allowlist_type("OBJECT_ATTRIBUTES")
        .generate()?;

    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    bindings.write_to_file(out.join("flt_bindings.rs"))?;

    println!("cargo:rustc-link-lib=static=fltMgr");
    println!("cargo:rustc-link-lib=static=wdmsec");
    println!("cargo:rustc-link-lib=static=fwpkclnt");
    Ok(())
}
