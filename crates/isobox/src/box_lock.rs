use std::fmt;
use std::fs::{File, OpenOptions, TryLockError};

use crate::id::BoxId;
use crate::layout::Layout;

/// Exclusive per-box ownership held for the lifetime of an active session.
/// Backed by an OS file lock, so a crashed owner releases it automatically.
pub struct BoxLock {
    file: File,
}

impl BoxLock {
    pub fn acquire(layout: &Layout, id: &BoxId) -> Result<BoxLock, BoxLockError> {
        if !layout.meta_path(id).is_file() {
            return Err(BoxLockError::BoxNotFound(id.clone()));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(layout.lock_path(id))?;
        match file.try_lock() {
            Ok(()) => Ok(BoxLock { file }),
            Err(TryLockError::WouldBlock) => Err(BoxLockError::AlreadyLocked(id.clone())),
            Err(TryLockError::Error(e)) => Err(BoxLockError::Io(e)),
        }
    }
}

impl Drop for BoxLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[derive(Debug)]
pub enum BoxLockError {
    BoxNotFound(BoxId),
    AlreadyLocked(BoxId),
    Io(std::io::Error),
}

impl fmt::Display for BoxLockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BoxLockError::BoxNotFound(id) => write!(f, "box not found: {id}"),
            BoxLockError::AlreadyLocked(id) => write!(f, "box already has an active session: {id}"),
            BoxLockError::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for BoxLockError {}

impl From<std::io::Error> for BoxLockError {
    fn from(e: std::io::Error) -> Self {
        BoxLockError::Io(e)
    }
}
