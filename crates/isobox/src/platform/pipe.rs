use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, LocalFree, WAIT_OBJECT_0,
    WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeServerProcessId, PIPE_READMODE_BYTE,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

use super::PlatformError;

const PIPE_PREFIX: &str = r"\\.\pipe\";

/// One end of a single-session helper pipe. Byte-mode, newline-delimited text.
#[derive(Debug)]
pub struct Connection {
    reader: BufReader<File>,
}

impl Connection {
    pub fn write_line(&mut self, line: &str) -> Result<(), PlatformError> {
        let file = self.reader.get_mut();
        file.write_all(line.as_bytes())?;
        file.flush()?;
        Ok(())
    }

    /// Read a single newline-terminated line, rejecting lines longer than
    /// `max_len` bytes (excluding the newline).
    pub fn read_line(&mut self, max_len: usize) -> Result<String, PlatformError> {
        let mut buf = Vec::new();
        loop {
            let available = self.reader.fill_buf()?;
            if available.is_empty() {
                return Err(PlatformError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "pipe closed before newline",
                )));
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                buf.extend_from_slice(&available[..pos]);
                self.reader.consume(pos + 1);
                if buf.len() > max_len {
                    return Err(PlatformError::LineTooLong);
                }
                break;
            }
            let len = available.len();
            buf.extend_from_slice(available);
            self.reader.consume(len);
            if buf.len() > max_len {
                return Err(PlatformError::LineTooLong);
            }
        }
        String::from_utf8(buf).map_err(|_| PlatformError::InvalidUtf8)
    }

    /// PID of the process that created the server end of this pipe.
    pub fn server_pid(&self) -> Result<u32, PlatformError> {
        let mut pid = 0u32;
        unsafe {
            GetNamedPipeServerProcessId(
                HANDLE(self.reader.get_ref().as_raw_handle() as _),
                &mut pid,
            )?;
        }
        Ok(pid)
    }
}

/// Create the named pipe (DACL: current user only) and wait up to `timeout`
/// for one client (the elevated helper) to connect.
pub fn listen_once(pipe_name: &str, timeout: Duration) -> Result<Connection, PlatformError> {
    validate_pipe_name(pipe_name)?;
    let sid = current_user_sid_string()?;
    let sddl = format!("D:P(A;;GA;;;{sid})");
    let sd = security_descriptor_from_sddl(&sddl)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    let wide = to_wide(pipe_name);
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            0,
            4096,
            0,
            Some(&sa),
        )
    };
    unsafe {
        LocalFree(Some(HLOCAL(sd.0)));
    }
    if handle.is_invalid() {
        return Err(windows::core::Error::from_thread().into());
    }

    let event = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
        Ok(h) => h,
        Err(e) => {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(e.into());
        }
    };
    let mut overlapped = OVERLAPPED {
        hEvent: event,
        ..Default::default()
    };
    let timeout_ms = u32::try_from(timeout.as_millis())
        .unwrap_or(u32::MAX)
        .max(1);

    let mut pending = false;
    match unsafe { ConnectNamedPipe(handle, Some(&mut overlapped)) } {
        Ok(()) => {}
        Err(e) => match WIN32_ERROR::from_error(&e) {
            Some(code) if code == ERROR_PIPE_CONNECTED => {}
            Some(code) if code == ERROR_IO_PENDING => pending = true,
            _ => {
                unsafe {
                    let _ = CloseHandle(event);
                    let _ = CloseHandle(handle);
                }
                return Err(e.into());
            }
        },
    }

    if pending {
        if unsafe { WaitForSingleObject(event, timeout_ms) } != WAIT_OBJECT_0 {
            unsafe {
                let _ = CancelIoEx(handle, Some(&overlapped));
                let _ = CloseHandle(event);
                let _ = CloseHandle(handle);
            }
            return Err(PlatformError::Timeout);
        }
        let mut transferred = 0u32;
        if let Err(e) = unsafe { GetOverlappedResult(handle, &overlapped, &mut transferred, false) }
        {
            unsafe {
                let _ = CloseHandle(event);
                let _ = CloseHandle(handle);
            }
            return Err(e.into());
        }
    }
    unsafe {
        let _ = CloseHandle(event);
    }

    let file = unsafe { File::from_raw_handle(handle.0 as RawHandle) };
    Ok(Connection {
        reader: BufReader::new(file),
    })
}

/// Connect to a pipe created with [`listen_once`], retrying until `timeout`.
pub fn connect(pipe_name: &str, timeout: Duration) -> Result<Connection, PlatformError> {
    validate_pipe_name(pipe_name)?;
    let deadline = Instant::now() + timeout;
    loop {
        match OpenOptions::new().read(true).write(true).open(pipe_name) {
            Ok(file) => {
                return Ok(Connection {
                    reader: BufReader::new(file),
                });
            }
            Err(e) if Instant::now() >= deadline => return Err(e.into()),
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn validate_pipe_name(name: &str) -> Result<(), PlatformError> {
    let Some(rest) = name.strip_prefix(PIPE_PREFIX) else {
        return Err(PlatformError::InvalidPipeName(name.to_owned()));
    };
    let valid = !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(PlatformError::InvalidPipeName(name.to_owned()))
    }
}

fn current_user_sid_string() -> Result<String, PlatformError> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let result = token_user_sid_string(token);
        let _ = CloseHandle(token);
        result
    }
}

pub(crate) fn token_user_sid_string(token: HANDLE) -> Result<String, PlatformError> {
    unsafe {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            return Err(windows::core::Error::from_thread().into());
        }
        let words = (needed as usize).div_ceil(size_of::<usize>());
        let mut buf = vec![0usize; words];
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )?;
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_str = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut sid_str)?;
        let text = sid_str.to_string().map_err(|_| PlatformError::InvalidUtf8);
        LocalFree(Some(HLOCAL(sid_str.0 as *mut c_void)));
        text
    }
}

fn security_descriptor_from_sddl(sddl: &str) -> Result<PSECURITY_DESCRIPTOR, PlatformError> {
    let wide = to_wide(sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
    }
    Ok(sd)
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
