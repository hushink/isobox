//! Windows platform primitives (v1 is Windows-only).

pub mod crypto;
pub mod env;
pub mod job;
pub mod net;
pub mod pipe;
pub mod process;
pub mod session;

use std::fmt;

#[derive(Debug)]
pub enum PlatformError {
    Windows(windows::core::Error),
    Io(std::io::Error),
    Timeout,
    InvalidPipeName(String),
    LineTooLong,
    InvalidUtf8,
    Random(i32),
    InvalidHex,
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlatformError::Windows(e) => write!(f, "windows api error: {e}"),
            PlatformError::Io(e) => write!(f, "i/o error: {e}"),
            PlatformError::Timeout => f.write_str("timed out waiting for helper to connect"),
            PlatformError::InvalidPipeName(n) => write!(f, "invalid pipe name: {n}"),
            PlatformError::LineTooLong => f.write_str("pipe line exceeds maximum length"),
            PlatformError::InvalidUtf8 => f.write_str("pipe line is not valid utf-8"),
            PlatformError::Random(code) => write!(f, "BCryptGenRandom failed: 0x{code:08x}"),
            PlatformError::InvalidHex => f.write_str("invalid lowercase hex string"),
        }
    }
}

impl std::error::Error for PlatformError {}

impl From<windows::core::Error> for PlatformError {
    fn from(e: windows::core::Error) -> Self {
        PlatformError::Windows(e)
    }
}

impl From<std::io::Error> for PlatformError {
    fn from(e: std::io::Error) -> Self {
        PlatformError::Io(e)
    }
}
