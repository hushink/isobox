//! Pre-create deny-policy decision helpers (pure, host-tested).

/// FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER |
/// MAXIMUM_ALLOWED | GENERIC_WRITE | GENERIC_ALL
pub const WRITE_LIKE_ACCESS_MASK: u32 = 0x520D_0006;
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
const DELETE_ACCESS: u32 = 0x0001_0000;

pub fn classify_create_access(desired_access: u32, options: u32) -> crate::virt::Access {
    let create_options = options & 0x00FF_FFFF;
    if desired_access & DELETE_ACCESS != 0 || create_options & FILE_DELETE_ON_CLOSE != 0 {
        return crate::virt::Access::Delete;
    }
    if is_write_like_create(desired_access, options) {
        return crate::virt::Access::Write;
    }
    crate::virt::Access::Read
}

pub fn is_write_like_create(desired_access: u32, options: u32) -> bool {
    if desired_access & WRITE_LIKE_ACCESS_MASK != 0 {
        return true;
    }
    let create_options = options & 0x00FF_FFFF;
    if create_options & FILE_DELETE_ON_CLOSE != 0 {
        return true;
    }
    let disposition = (options >> 24) & 0xFF;
    matches!(disposition, 0 | 2 | 3 | 4 | 5)
}

#[derive(Debug, Clone, Copy)]
pub struct DenyMapping<'a> {
    pub path: &'a [u16],
    pub access: u32,
}

fn fold(c: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&c) {
        c - (b'a' as u16) + (b'A' as u16)
    } else {
        c
    }
}

/// Component-boundary, ASCII case-insensitive containment for NT paths.
///
/// shortcut: non-ASCII code units compare ordinally; box/profile paths are
/// ASCII and mapping mismatches fail closed.
pub fn path_within(prefix: &[u16], path: &[u16]) -> bool {
    if prefix.is_empty() {
        return false;
    }
    let mut prefix_len = prefix.len();
    while prefix_len > 0 && prefix[prefix_len - 1] == b'\\' as u16 {
        prefix_len -= 1;
    }
    if prefix_len == 0 || path.len() < prefix_len {
        return false;
    }
    for i in 0..prefix_len {
        if fold(prefix[i]) != fold(path[i]) {
            return false;
        }
    }
    if path.len() == prefix_len {
        return true;
    }
    path[prefix_len] == b'\\' as u16
}

pub fn write_allowed_by_deny_policy(
    profile_dir: &[u16],
    box_dir: &[u16],
    mappings: &[DenyMapping],
    path: &[u16],
) -> bool {
    if path_within(profile_dir, path) {
        return true;
    }
    if path_within(box_dir, path) {
        return false;
    }
    for mapping in mappings {
        if path_within(mapping.path, path) {
            return mapping.access == 1;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn classifies_write_like_creates() {
        // Disposition 0 is FILE_SUPERSEDE, so options = 0 is write-like.
        assert!(is_write_like_create(0, 0));
        assert!(!is_write_like_create(0x0010_0000, 1 << 24)); // FILE_OPEN, read-only access
        assert!(is_write_like_create(0x0000_0002, 0)); // FILE_WRITE_DATA
        assert!(is_write_like_create(0x0000_0004, 0)); // FILE_APPEND_DATA
        assert!(is_write_like_create(0x0001_0000, 0)); // DELETE
        assert!(is_write_like_create(0x0004_0000, 0)); // WRITE_DAC
        assert!(is_write_like_create(0x0008_0000, 0)); // WRITE_OWNER
        assert!(is_write_like_create(0x0200_0000, 0)); // MAXIMUM_ALLOWED
        assert!(is_write_like_create(0x4000_0000, 0)); // GENERIC_WRITE
        assert!(is_write_like_create(0x1000_0000, 0)); // GENERIC_ALL
        assert!(is_write_like_create(0, 0x1000)); // FILE_DELETE_ON_CLOSE
        for disposition in [0u32, 2, 3, 4, 5] {
            assert!(is_write_like_create(0, disposition << 24), "disposition {disposition}");
        }
        for disposition in [1u32, 6, 255] {
            assert!(!is_write_like_create(0, disposition << 24), "disposition {disposition}");
        }
        assert!(is_write_like_create(0, (1 << 24) | 0x1000));
        assert!(!is_write_like_create(0, 1 << 24));
    }

    #[test]
    fn deny_policy_allows_profile_and_rw_mappings_only() {
        let profile = w(r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\profile");
        let box_dir_w = w(r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab");
        let rw = w(r"\Device\HarddiskVolume3\Data\RW");
        let ro = w(r"\Device\HarddiskVolume3\Data\RO");
        let mappings = [
            DenyMapping { path: &rw, access: 1 },
            DenyMapping { path: &ro, access: 0 },
        ];
        let allowed = |path: &str| {
            let p = w(path);
            write_allowed_by_deny_policy(&profile, &box_dir_w, &mappings, &p)
        };

        assert!(allowed(r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\profile\a.txt"));
        assert!(allowed(r"\DEVICE\HARDDISKVOLUME3\ISOBOX\BOXES\IBX_0123456789AB\PROFILE\A.TXT"));
        assert!(allowed(r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\profile"));
        assert!(!allowed(r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\policy.toml"));
        assert!(!allowed(r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\profile2\x"));
        assert!(allowed(r"\Device\HarddiskVolume3\Data\RW\out.txt"));
        assert!(allowed(r"\Device\HarddiskVolume3\data\rw\sub\out.txt"));
        assert!(!allowed(r"\Device\HarddiskVolume3\Data\RO\in.txt"));
        assert!(!allowed(r"\Device\HarddiskVolume3\Data\RW2\x"));
        assert!(!allowed(r"\Device\HarddiskVolume3\Users\host\a.txt"));

        let profile_slash = w(r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\profile\");
        let p = w(r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\profile\a.txt");
        assert!(path_within(&profile_slash, &p));
        assert!(!path_within(&profile_slash, &w(r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\profile2")));
        assert!(path_within(&profile_slash, &profile_slash));
        assert!(!path_within(&w(""), &p));
    }

    #[test]
    fn classifies_virtualize_create_access() {
        use crate::virt::Access;
        let file_open = 1u32 << 24;
        let create_always = 5u32 << 24;
        assert_eq!(classify_create_access(0x0010_0000, file_open), Access::Read);
        assert_eq!(classify_create_access(0, file_open), Access::Read);
        assert_eq!(classify_create_access(0x0001_0000, file_open), Access::Delete);
        assert_eq!(
            classify_create_access(0x0001_0000 | 0x0010_0000, file_open),
            Access::Delete
        );
        assert_eq!(classify_create_access(0, file_open | 0x1000), Access::Delete);
        assert_eq!(
            classify_create_access(0x4000_0000, create_always | 0x1000),
            Access::Delete
        );
        assert_eq!(classify_create_access(0x4000_0000, create_always), Access::Write);
        assert_eq!(classify_create_access(0, 0), Access::Write);
        assert_eq!(classify_create_access(0x0000_0002, file_open), Access::Write);
    }
}
