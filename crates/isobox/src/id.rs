use std::fmt;
use std::hash::{BuildHasher, Hasher};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Internal ASCII identifier of a sandbox box, also used as the sandbox
/// account name and the on-disk directory name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BoxId(String);

impl Serialize for BoxId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BoxId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        BoxId::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl BoxId {
    /// Generate a random id: `ibx_` followed by 12 lowercase hex digits.
    pub fn generate() -> Self {
        // RandomState is seeded from OS entropy; avoids an extra dependency.
        let h = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        BoxId(format!("ibx_{:012x}", h & 0xFFFF_FFFF_FFFF))
    }

    pub fn parse(s: &str) -> Result<Self, IdError> {
        let Some(hex) = s.strip_prefix("ibx_") else {
            return Err(IdError);
        };
        let canonical =
            hex.len() == 12 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if canonical {
            Ok(BoxId(s.to_owned()))
        } else {
            Err(IdError)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BoxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdError;

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("box id must be `ibx_` followed by 12 lowercase hex digits")
    }
}

impl std::error::Error for IdError {}
