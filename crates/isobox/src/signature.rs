//! Authenticode signature verification for sandboxed/untrusted executables.

use std::fmt;
use std::fs;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT, HWND,
    TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN,
    TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows::Win32::Security::WinTrust::{
    CRYPT_PROVIDER_CERT, CRYPT_PROVIDER_SGNR, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrustEx,
};
use windows::core::PCWSTR;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SignatureStatus {
    Valid,
    Unsigned,
    Untrusted,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSignature {
    pub path: PathBuf,
    pub status: SignatureStatus,
    pub signer: Option<String>,
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

#[derive(Debug)]
pub enum SignatureError {
    NotFound(PathBuf),
    NotFile(PathBuf),
    ProcessUnavailable(u32),
    Io(io::Error),
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureError::NotFound(path) => {
                write!(f, "signature target not found: {}", path.display())
            }
            SignatureError::NotFile(path) => {
                write!(f, "signature target is not a file: {}", path.display())
            }
            SignatureError::ProcessUnavailable(pid) => {
                write!(f, "process image path unavailable for pid {pid}")
            }
            SignatureError::Io(e) => write!(f, "signature target i/o: {e}"),
        }
    }
}

impl std::error::Error for SignatureError {}

impl From<io::Error> for SignatureError {
    fn from(e: io::Error) -> Self {
        SignatureError::Io(e)
    }
}

/// Verify the Authenticode signature of `path` using WinVerifyTrust without
/// network URL retrieval or revocation checks.
pub fn verify_signature(path: &Path) -> Result<ProcessSignature, SignatureError> {
    let meta = fs::metadata(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            SignatureError::NotFound(path.to_path_buf())
        } else {
            SignatureError::Io(e)
        }
    })?;
    if !meta.is_file() {
        return Err(SignatureError::NotFile(path.to_path_buf()));
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: Default::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let code = unsafe { WinVerifyTrustEx(HWND::default(), &mut action, &mut data) };
    let (signer, issuer) = unsafe { read_signer(&data) };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrustEx(HWND::default(), &mut action, &mut data);
    }
    let (status, failure_code, failure_reason) = classify_code(code);
    Ok(ProcessSignature {
        path: path.to_path_buf(),
        status,
        signer,
        issuer,
        failure_code,
        failure_reason,
    })
}

/// Resolve a process PID to its executable path and verify its signature.
pub fn verify_process_signature(pid: u32) -> Result<ProcessSignature, SignatureError> {
    let path =
        crate::platform::process::exe_path(pid).ok_or(SignatureError::ProcessUnavailable(pid))?;
    verify_signature(&path)
}

fn classify_code(code: i32) -> (SignatureStatus, Option<u32>, Option<String>) {
    if code == 0 {
        return (SignatureStatus::Valid, None, None);
    }
    let raw = code as u32;
    let known = |value: windows::core::HRESULT| raw == value.0 as u32;
    let (status, reason) = if known(TRUST_E_NOSIGNATURE) {
        (SignatureStatus::Unsigned, "no signature")
    } else if known(TRUST_E_SUBJECT_FORM_UNKNOWN) {
        (SignatureStatus::Unsigned, "unknown signature subject form")
    } else if known(TRUST_E_PROVIDER_UNKNOWN) {
        (SignatureStatus::Unsigned, "signature provider unknown")
    } else if known(CERT_E_UNTRUSTEDROOT) {
        (
            SignatureStatus::Untrusted,
            "certificate chain has untrusted root",
        )
    } else if known(CERT_E_CHAINING) {
        (
            SignatureStatus::Untrusted,
            "certificate chain building failed",
        )
    } else if known(CERT_E_EXPIRED) {
        (SignatureStatus::Untrusted, "certificate expired")
    } else if known(CERT_E_REVOKED) {
        (SignatureStatus::Untrusted, "certificate revoked")
    } else if known(TRUST_E_BAD_DIGEST) {
        (SignatureStatus::Invalid, "signature digest mismatch")
    } else {
        (SignatureStatus::Invalid, "WinVerifyTrust failed")
    };
    let message = if reason == "WinVerifyTrust failed" {
        format!("{reason}: 0x{raw:08x}")
    } else {
        reason.to_string()
    };
    (status, Some(raw), Some(message))
}

unsafe fn read_signer(data: &WINTRUST_DATA) -> (Option<String>, Option<String>) {
    if data.hWVTStateData.0.is_null() {
        return (None, None);
    }
    let provider_data = unsafe { WTHelperProvDataFromStateData(data.hWVTStateData) };
    if provider_data.is_null() {
        return (None, None);
    }
    let signer: *mut CRYPT_PROVIDER_SGNR =
        unsafe { WTHelperGetProvSignerFromChain(provider_data, 0, false, 0) };
    if signer.is_null() {
        return (None, None);
    }
    let provider_cert: *mut CRYPT_PROVIDER_CERT =
        unsafe { WTHelperGetProvCertFromChain(signer, 0) };
    if provider_cert.is_null() {
        return (None, None);
    }
    let context = unsafe { (*provider_cert).pCert };
    if context.is_null() {
        return (None, None);
    }
    let signer_name = unsafe { cert_name(context, 0) };
    let issuer_name = unsafe { cert_name(context, CERT_NAME_ISSUER_FLAG) };
    (signer_name, issuer_name)
}

unsafe fn cert_name(context: *const CERT_CONTEXT, flags: u32) -> Option<String> {
    let required =
        unsafe { CertGetNameStringW(context, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, None, None) };
    if required <= 1 {
        return None;
    }
    let mut buffer = vec![0u16; required as usize];
    let written = unsafe {
        CertGetNameStringW(
            context,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            flags,
            None,
            Some(&mut buffer),
        )
    };
    if written == 0 {
        return None;
    }
    let end = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..end]))
}
