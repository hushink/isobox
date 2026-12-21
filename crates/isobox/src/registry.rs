use std::collections::BTreeSet;
use std::fmt;

use crate::policy::RegistryMapping;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryMappingError {
    Empty,
    InvalidRoot(String),
    EmptyComponent(String),
    ControlChar(String),
    Duplicate(String),
}

impl fmt::Display for RegistryMappingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryMappingError::Empty => f.write_str("registry key must not be empty"),
            RegistryMappingError::InvalidRoot(key) => {
                write!(f, "registry key must be under HKLM\\: {key:?}")
            }
            RegistryMappingError::EmptyComponent(key) => {
                write!(f, "registry key has an empty component: {key:?}")
            }
            RegistryMappingError::ControlChar(key) => {
                write!(f, "registry key contains a control character: {key:?}")
            }
            RegistryMappingError::Duplicate(key) => {
                write!(f, "duplicate registry key mapping: {key:?}")
            }
        }
    }
}

impl std::error::Error for RegistryMappingError {}

/// Validate an explicit registry mapping key and return the subkey below
/// HKLM. Only `HKLM` / `HKEY_LOCAL_MACHINE` roots are supported because
/// HKCU in a sandbox belongs to the sandbox account's own hive.
pub fn parse_hklm_subkey(key: &str) -> Result<&str, RegistryMappingError> {
    if key.is_empty() {
        return Err(RegistryMappingError::Empty);
    }
    if key.chars().any(char::is_control) {
        return Err(RegistryMappingError::ControlChar(key.to_owned()));
    }
    let Some((root, subkey)) = key.split_once('\\') else {
        return Err(RegistryMappingError::InvalidRoot(key.to_owned()));
    };
    if !root.eq_ignore_ascii_case("HKLM") && !root.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE") {
        return Err(RegistryMappingError::InvalidRoot(key.to_owned()));
    }
    if subkey.is_empty()
        || subkey.starts_with('\\')
        || subkey.ends_with('\\')
        || subkey.contains("\\\\")
    {
        return Err(RegistryMappingError::EmptyComponent(key.to_owned()));
    }
    Ok(subkey)
}

pub fn validate_registry_key(key: &str) -> Result<(), RegistryMappingError> {
    parse_hklm_subkey(key).map(|_| ())
}

fn registry_key_id(key: &str) -> String {
    match parse_hklm_subkey(key) {
        Ok(subkey) => format!("hklm\\{}", subkey.to_lowercase()),
        Err(_) => key.to_lowercase(),
    }
}

pub fn same_registry_key(a: &str, b: &str) -> bool {
    registry_key_id(a) == registry_key_id(b)
}

pub fn validate_registry_mappings(
    mappings: &[RegistryMapping],
) -> Result<(), RegistryMappingError> {
    let mut seen = BTreeSet::new();
    for mapping in mappings {
        validate_registry_key(&mapping.key)?;
        if !seen.insert(registry_key_id(&mapping.key)) {
            return Err(RegistryMappingError::Duplicate(mapping.key.clone()));
        }
    }
    Ok(())
}
