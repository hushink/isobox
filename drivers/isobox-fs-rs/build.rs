use wdk_build::BuilderExt;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = wdk_build::Config::from_env_auto()?;
    config.configure_binary_build()?;

    let bindings = bindgen::Builder::wdk_default(&config)?
        .header_contents(
            "flt_wrapper.h",
            "#include <fltKernel.h>\n#include <wdmsec.h>\n",
        )
        .allowlist_function("FltRegisterFilter")
        .allowlist_function("FltUnregisterFilter")
        .allowlist_function("FltStartFiltering")
        .allowlist_function("FltGetFileNameInformation")
        .allowlist_function("FltParseFileNameInformation")
        .allowlist_function("FltReleaseFileNameInformation")
        .allowlist_function("FltGetVolumeFromName")
        .allowlist_function("FltGetVolumeName")
        .allowlist_function("FltGetVolumeInstanceFromName")
        .allowlist_function("FltObjectDereference")
        .allowlist_function("FltSetCallbackDataDirty")
        .allowlist_function("FltCreateFileEx2")
        .allowlist_function("FltClose")
        .allowlist_function("FltGetFileNameInformationUnsafe")
        .allowlist_function("FltQueryDirectoryFile")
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
    Ok(())
}
