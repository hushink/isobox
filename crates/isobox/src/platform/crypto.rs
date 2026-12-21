use std::ptr;

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom, CRYPT_INTEGER_BLOB, CryptProtectData,
    CryptUnprotectData,
};
use windows::core::PCWSTR;

use super::PlatformError;

const PASSWORD_LEN: usize = 32;
const PASSWORD_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Random 32-char password guaranteed to contain upper, lower and digit
/// (meets default Windows password complexity policies).
pub fn generate_password() -> Result<String, PlatformError> {
    let mut chars = Vec::with_capacity(PASSWORD_LEN);
    chars.push(pick(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ")?);
    chars.push(pick(b"abcdefghijklmnopqrstuvwxyz")?);
    chars.push(pick(b"0123456789")?);
    while chars.len() < PASSWORD_LEN {
        chars.push(pick(PASSWORD_ALPHABET)?);
    }
    // Fisher-Yates shuffle so the forced category chars land at random positions.
    let mut bytes = [0u8; 4];
    for i in (1..chars.len()).rev() {
        rand_fill(&mut bytes)?;
        let j = (u32::from_le_bytes(bytes) as usize) % (i + 1);
        chars.swap(i, j);
    }
    Ok(String::from_utf8(chars).expect("alphabet is ascii"))
}

/// Random 32 lowercase hex chars for the helper pipe nonce.
pub fn generate_nonce() -> Result<String, PlatformError> {
    let mut bytes = [0u8; 16];
    rand_fill(&mut bytes)?;
    Ok(hex_encode(&bytes))
}

/// Encrypt a secret for the current Windows user (DPAPI CurrentUser scope).
pub fn protect_secret(plain: &[u8]) -> Result<Vec<u8>, PlatformError> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    unsafe {
        CryptProtectData(&input, PCWSTR::null(), None, None, None, 0, &mut output)?;
    }
    Ok(take_blob(output))
}

/// Decrypt a secret protected by [`protect_secret`] for the current user.
pub fn unprotect_secret(blob: &[u8]) -> Result<Vec<u8>, PlatformError> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: blob.len() as u32,
        pbData: blob.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    unsafe {
        CryptUnprotectData(&input, None, None, None, None, 0, &mut output)?;
    }
    Ok(take_blob(output))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, PlatformError> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(PlatformError::InvalidHex);
    }
    if !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(PlatformError::InvalidHex);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or(PlatformError::InvalidHex)?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or(PlatformError::InvalidHex)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn pick(alphabet: &[u8]) -> Result<u8, PlatformError> {
    // Rejection sampling keeps the distribution uniform.
    let limit = 256u16 - (256u16 % alphabet.len() as u16);
    let mut byte = [0u8; 1];
    loop {
        rand_fill(&mut byte)?;
        if u16::from(byte[0]) < limit {
            return Ok(alphabet[usize::from(byte[0]) % alphabet.len()]);
        }
    }
}

/// Fill `buf` with OS cryptographically secure random bytes.
pub fn random_bytes(buf: &mut [u8]) -> Result<(), PlatformError> {
    rand_fill(buf)
}

fn rand_fill(buf: &mut [u8]) -> Result<(), PlatformError> {
    let status = unsafe { BCryptGenRandom(None, buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status.0 < 0 {
        return Err(PlatformError::Random(status.0));
    }
    Ok(())
}

fn take_blob(blob: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    if blob.pbData.is_null() || blob.cbData == 0 {
        return Vec::new();
    }
    let data = unsafe { std::slice::from_raw_parts(blob.pbData, blob.cbData as usize) }.to_vec();
    unsafe {
        LocalFree(Some(HLOCAL(blob.pbData as *mut core::ffi::c_void)));
    }
    data
}
