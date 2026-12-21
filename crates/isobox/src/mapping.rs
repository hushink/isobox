use std::collections::BTreeSet;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use crate::policy::{Mapping, MappingAccess, Policy};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MappingError {
    NotAbsolute(PathBuf),
    ParentDir(PathBuf),
    DriveRoot(PathBuf),
    Duplicate(PathBuf),
    ExePathNotAbsolute(PathBuf),
}

impl fmt::Display for MappingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MappingError::NotAbsolute(p) => {
                write!(f, "mapping path is not absolute: {}", p.display())
            }
            MappingError::ParentDir(p) => {
                write!(f, "mapping path must not contain `..`: {}", p.display())
            }
            MappingError::DriveRoot(p) => {
                write!(f, "mapping a drive root is not allowed: {}", p.display())
            }
            MappingError::Duplicate(p) => write!(f, "duplicate mapping for path: {}", p.display()),
            MappingError::ExePathNotAbsolute(p) => {
                write!(f, "executable path is not absolute: {}", p.display())
            }
        }
    }
}

impl std::error::Error for MappingError {}

pub fn validate_host_path(path: &Path) -> Result<(), MappingError> {
    if !path.is_absolute() {
        return Err(MappingError::NotAbsolute(path.to_path_buf()));
    }
    if path.components().any(|c| c == Component::ParentDir) {
        return Err(MappingError::ParentDir(path.to_path_buf()));
    }
    if !path.components().any(|c| matches!(c, Component::Normal(_))) {
        return Err(MappingError::DriveRoot(path.to_path_buf()));
    }
    Ok(())
}

pub fn validate_mappings(mappings: &[Mapping]) -> Result<(), MappingError> {
    let mut seen = BTreeSet::new();
    for m in mappings {
        validate_host_path(&m.host_path)?;
        if !seen.insert(path_key(&m.host_path)) {
            return Err(MappingError::Duplicate(m.host_path.clone()));
        }
    }
    Ok(())
}

/// Policy mappings plus, when enabled, a read-only mapping of the executable's
/// parent directory (unless an existing mapping already covers it).
pub fn effective_mappings(policy: &Policy, exe_path: &Path) -> Result<Vec<Mapping>, MappingError> {
    if !exe_path.is_absolute() {
        return Err(MappingError::ExePathNotAbsolute(exe_path.to_path_buf()));
    }
    let mut out = policy.mappings.clone();
    if policy.auto_read_only_exe_dir {
        if let Some(dir) = exe_path.parent() {
            let covered = out.iter().any(|m| is_same_or_ancestor(&m.host_path, dir));
            if !covered && validate_host_path(dir).is_ok() {
                out.push(Mapping {
                    host_path: dir.to_path_buf(),
                    access: MappingAccess::ReadOnly,
                });
            }
        }
    }
    Ok(out)
}

// Windows paths are case-insensitive and may carry a trailing separator.
fn path_key(p: &Path) -> String {
    p.to_string_lossy()
        .to_lowercase()
        .trim_end_matches(|c| c == '\\' || c == '/')
        .to_owned()
}

pub(crate) fn same_host_path(a: &Path, b: &Path) -> bool {
    path_key(a) == path_key(b)
}

fn is_same_or_ancestor(ancestor: &Path, path: &Path) -> bool {
    let a = path_key(ancestor);
    let p = path_key(path);
    p == a || p.starts_with(&format!("{a}\\")) || p.starts_with(&format!("{a}/"))
}
