//! File-virtualization routing core (shared by the minifilter and host tests).

pub const VIRT_MAX_MAPPINGS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Delete,
    Enum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Invalid,
    Box,
    Host,
    VirtualRead,
    VirtualWrite,
    VirtualDelete,
    VirtualEnum,
    DenyReadOnly,
    DenyBoxInternal,
    DenySystemCritical,
    DenyUnmapped,
}

#[derive(Debug, Clone, Copy)]
pub struct VirtMapping<'a> {
    pub path: &'a [u16],
    pub access: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct VirtConfig<'a> {
    pub box_dir: &'a [u16],
    pub profile_dir: &'a [u16],
    pub system_drive: &'a [u16],
    pub mappings: &'a [VirtMapping<'a>],
    pub files_enabled: bool,
    pub deny_writes: bool,
}

fn is_sep(c: u16) -> bool {
    c == b'\\' as u16 || c == b'/' as u16
}

fn fold_char(c: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&c) {
        c - (b'a' as u16) + (b'A' as u16)
    } else if is_sep(c) {
        b'\\' as u16
    } else {
        c
    }
}

fn path_is_drive_letter(c: u16) -> bool {
    (b'A' as u16..=b'Z' as u16).contains(&c) || (b'a' as u16..=b'z' as u16).contains(&c)
}

/// Validates a DOS path and trims trailing separators (except the drive root).
fn make_path_view(raw: &[u16]) -> Option<&[u16]> {
    let mut len = raw.len();
    if len < 3
        || !path_is_drive_letter(raw[0])
        || raw[1] != b':' as u16
        || !is_sep(raw[2])
    {
        return None;
    }
    while len > 3 && is_sep(raw[len - 1]) {
        len -= 1;
    }
    let raw = &raw[..len];
    if raw.contains(&0) {
        return None;
    }
    let mut comp_start = 3usize;
    let mut i = 3usize;
    while i <= len {
        if i == len || is_sep(raw[i]) {
            let comp_len = i - comp_start;
            if comp_len == 0 {
                if !(i == len && len == 3) {
                    return None;
                }
            } else if (comp_len == 1 && raw[comp_start] == b'.' as u16)
                || (comp_len == 2
                    && raw[comp_start] == b'.' as u16
                    && raw[comp_start + 1] == b'.' as u16)
            {
                return None;
            }
            comp_start = i + 1;
        }
        i += 1;
    }
    Some(raw)
}

/// True when `path` equals `prefix` or lies beneath it at a component boundary.
pub fn path_within(prefix: &[u16], path: &[u16]) -> bool {
    if prefix.is_empty() || path.len() < prefix.len() {
        return false;
    }
    for i in 0..prefix.len() {
        if fold_char(prefix[i]) != fold_char(path[i]) {
            return false;
        }
    }
    if path.len() == prefix.len() {
        return true;
    }
    if prefix.len() == 3 && is_sep(prefix[2]) {
        return !is_sep(path[prefix.len()]);
    }
    is_sep(path[prefix.len()])
}

fn same_drive(prefix: &[u16], path: &[u16]) -> bool {
    fold_char(prefix[0]) == fold_char(path[0])
}

fn in_windows_dir(config: &VirtConfig, path: &[u16]) -> bool {
    if config.system_drive.len() != 2
        || !path_is_drive_letter(config.system_drive[0])
        || config.system_drive[1] != b':' as u16
    {
        return false;
    }
    if !same_drive(config.system_drive, path) {
        return false;
    }
    let mut prefix = [0u16; 10];
    prefix[0] = path[0];
    prefix[1] = b':' as u16;
    for (i, b) in b"\\Windows".iter().enumerate() {
        prefix[2 + i] = *b as u16;
    }
    path_within(&prefix, path)
}

pub fn route_path(config: &VirtConfig, host_path: &[u16], access: Access) -> Route {
    let Some(path) = make_path_view(host_path) else {
        return Route::Invalid;
    };
    let Some(profile) = make_path_view(config.profile_dir) else {
        return Route::Invalid;
    };
    let Some(box_dir) = make_path_view(config.box_dir) else {
        return Route::Invalid;
    };

    if path_within(profile, path) {
        return Route::Box;
    }
    if path_within(box_dir, path) {
        return Route::DenyBoxInternal;
    }
    if config.mappings.len() > VIRT_MAX_MAPPINGS {
        return Route::Invalid;
    }
    for mapping in config.mappings {
        let Some(mapping_path) = make_path_view(mapping.path) else {
            continue;
        };
        if path_within(mapping_path, path) {
            if matches!(access, Access::Read | Access::Enum) {
                return Route::Host;
            }
            if mapping.access == 1 {
                return Route::Host;
            }
            return Route::DenyReadOnly;
        }
    }

    if access == Access::Read {
        if config.files_enabled && !config.deny_writes {
            return Route::VirtualRead;
        }
        return Route::Host;
    }
    if access == Access::Enum {
        if config.files_enabled && !config.deny_writes {
            return Route::VirtualEnum;
        }
        return Route::Host;
    }

    if path.len() == 3 {
        return Route::DenySystemCritical;
    }
    if config.files_enabled && !config.deny_writes {
        return if access == Access::Delete {
            Route::VirtualDelete
        } else {
            Route::VirtualWrite
        };
    }
    if in_windows_dir(config, path) {
        return Route::DenySystemCritical;
    }
    Route::DenyUnmapped
}

pub fn build_virtual_path(
    config: &VirtConfig,
    host_path: &[u16],
    tombstone: bool,
    out: &mut [u16],
) -> Option<usize> {
    let path = make_path_view(host_path)?;
    let box_dir = make_path_view(config.box_dir)?;
    const VIRT: &[u8] = b"\\virtual";
    const TOMBS: &[u8] = b"\\.tombstones";
    if box_dir.len() + VIRT.len() + if tombstone { TOMBS.len() } else { 0 } + 2 > out.len() {
        return None;
    }
    let mut pos = 0usize;
    for &c in box_dir {
        out[pos] = if is_sep(c) { b'\\' as u16 } else { c };
        pos += 1;
    }
    for &b in VIRT {
        out[pos] = b as u16;
        pos += 1;
    }
    if tombstone {
        for &b in TOMBS {
            out[pos] = b as u16;
            pos += 1;
        }
    }
    if pos + 1 > out.len() {
        return None;
    }
    out[pos] = b'\\' as u16;
    pos += 1;
    if pos + 1 > out.len() {
        return None;
    }
    out[pos] = fold_char(path[0]);
    pos += 1;
    let rest_start = 3usize;
    if path.len() > rest_start {
        let rest_len = path.len() - rest_start;
        if pos + 1 + rest_len > out.len() {
            return None;
        }
        out[pos] = b'\\' as u16;
        pos += 1;
        for &c in &path[rest_start..] {
            out[pos] = if is_sep(c) { b'\\' as u16 } else { c };
            pos += 1;
        }
    }
    Some(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn text(v: &[u16]) -> String {
        String::from_utf16(v).unwrap()
    }

    #[test]
    fn routes_profile_mappings_and_virtual_roots() {
        let rw = w(r"C:\Data\RW");
        let ro = w(r"C:\Data\RO");
        let shared = w(r"C:\Users\host\Shared");
        let mappings = [
            VirtMapping { path: &rw, access: 1 },
            VirtMapping { path: &ro, access: 0 },
            VirtMapping { path: &shared, access: 1 },
        ];
        let box_dir_w = w(r"C:\isobox\boxes\ibx_0123456789ab");
        let profile = w(r"C:\isobox\boxes\ibx_0123456789ab\profile");
        let sys = w("C:");
        let cfg = VirtConfig {
            box_dir: &box_dir_w,
            profile_dir: &profile,
            system_drive: &sys,
            mappings: &mappings,
            files_enabled: true,
            deny_writes: false,
        };
        let route = |path: &str, access: Access| {
            let p = w(path);
            route_path(&cfg, &p, access)
        };

        assert_eq!(route(r"C:\isobox\boxes\ibx_0123456789ab\profile\a.txt", Access::Read), Route::Box);
        assert_eq!(route(r"C:\ISOBOX\BOXES\ibx_0123456789ab\PROFILE\a.txt", Access::Write), Route::Box);
        assert_eq!(route(r"C:\isobox\boxes\ibx_0123456789ab\policy.toml", Access::Read), Route::DenyBoxInternal);
        assert_eq!(route(r"C:\isobox\boxes\ibx_0123456789ab\policy.toml", Access::Write), Route::DenyBoxInternal);

        assert_eq!(route(r"C:\Data\RW\out.txt", Access::Write), Route::Host);
        assert_eq!(route(r"C:\Data\RW\out.txt", Access::Read), Route::Host);
        assert_eq!(route(r"C:\Data\RO\in.txt", Access::Read), Route::Host);
        assert_eq!(route(r"C:\Data\RO\in.txt", Access::Write), Route::DenyReadOnly);
        assert_eq!(route(r"C:\Data\RO\in.txt", Access::Delete), Route::DenyReadOnly);
        assert_eq!(route(r"C:\Data\RO\in.txt", Access::Enum), Route::Host);
        assert_eq!(route(r"C:\Data\RW2\out.txt", Access::Write), Route::VirtualWrite);
        assert_eq!(route(r"C:\Users\host\Shared\x.txt", Access::Write), Route::Host);
        assert_eq!(route(r"C:\Users\host\Shared\x.txt", Access::Read), Route::Host);
        assert_eq!(route(r"C:\Users\host\Shared\sub\x.txt", Access::Enum), Route::Host);

        assert_eq!(route(r"C:\Users\host\Documents\a.txt", Access::Write), Route::VirtualWrite);
        assert_eq!(route("c:/users/HOST/documents/a.txt", Access::Write), Route::VirtualWrite);
        assert_eq!(route(r"C:\Users\host\Documents\a.txt", Access::Delete), Route::VirtualDelete);
        assert_eq!(route(r"C:\Users\host\Documents\a.txt", Access::Read), Route::VirtualRead);
        assert_eq!(route(r"C:\Users\host\Documents", Access::Enum), Route::VirtualEnum);
        assert_eq!(route(r"C:\ProgramData\App\cfg", Access::Write), Route::VirtualWrite);
        assert_eq!(route(r"C:\Program Files\App\cfg", Access::Write), Route::VirtualWrite);
        assert_eq!(route(r"C:\PROGRAM FILES (X86)\App\cfg", Access::Write), Route::VirtualWrite);
        assert_eq!(route(r"C:\Users", Access::Write), Route::VirtualWrite);
        assert_eq!(route(r"C:\Windows\System32\x.dll", Access::Write), Route::VirtualWrite);
        assert_eq!(route(r"C:\WINDOWS\x.dll", Access::Delete), Route::VirtualDelete);
        assert_eq!(route(r"C:\Windows\System32\x.dll", Access::Read), Route::VirtualRead);
        assert_eq!(route(r"C:\Windows\System32", Access::Enum), Route::VirtualEnum);
        assert_eq!(route(r"D:\Users\host\x", Access::Write), Route::VirtualWrite);
        assert_eq!(route(r"D:\Users\host\x", Access::Read), Route::VirtualRead);
        assert_eq!(route(r"C:\other\x", Access::Write), Route::VirtualWrite);
        assert_eq!(route(r"C:\other\x", Access::Read), Route::VirtualRead);
        assert_eq!(route(r"C:\Windows.old\x", Access::Write), Route::VirtualWrite);
        assert_eq!(route(r"C:\Program Files2\x", Access::Write), Route::VirtualWrite);
        assert_eq!(route(r"C:\", Access::Write), Route::DenySystemCritical);

        assert_eq!(route(r"C:\Users\..\Windows\x", Access::Read), Route::Invalid);
        assert_eq!(route(r"C:\Users\.\x", Access::Write), Route::Invalid);
        assert_eq!(route(r"C:\\Users\\x", Access::Write), Route::Invalid);
        assert_eq!(route(r"Users\x", Access::Write), Route::Invalid);
        assert_eq!(route(r"\Users\x", Access::Write), Route::Invalid);
        assert_eq!(route("", Access::Write), Route::Invalid);

        let host = w("c:/Users/host/a.txt");
        let mut out = [0u16; 512];
        let n = build_virtual_path(&cfg, &host, false, &mut out).unwrap();
        assert_eq!(text(&out[..n]), r"C:\isobox\boxes\ibx_0123456789ab\virtual\C\Users\host\a.txt");
        let n = build_virtual_path(&cfg, &host, true, &mut out).unwrap();
        assert_eq!(
            text(&out[..n]),
            r"C:\isobox\boxes\ibx_0123456789ab\virtual\.tombstones\C\Users\host\a.txt"
        );
        let mut small = [0u16; 20];
        assert!(build_virtual_path(&cfg, &host, false, &mut small).is_none());
        let relative = w(r"relative\x");
        assert!(build_virtual_path(&cfg, &relative, false, &mut out).is_none());

        let mut disabled = cfg;
        disabled.files_enabled = false;
        let p = w(r"C:\Users\host\a.txt");
        assert_eq!(route_path(&disabled, &p, Access::Write), Route::DenyUnmapped);
        assert_eq!(route_path(&disabled, &p, Access::Read), Route::Host);
        let prof = w(r"C:\isobox\boxes\ibx_0123456789ab\profile\a");
        assert_eq!(route_path(&disabled, &prof, Access::Write), Route::Box);

        let mut deny = cfg;
        deny.deny_writes = true;
        assert_eq!(route_path(&deny, &p, Access::Write), Route::DenyUnmapped);
        assert_eq!(route_path(&deny, &p, Access::Delete), Route::DenyUnmapped);
        assert_eq!(route_path(&deny, &p, Access::Read), Route::Host);
        let home = w(r"C:\Users\host");
        assert_eq!(route_path(&deny, &home, Access::Enum), Route::Host);
        let sys_file = w(r"C:\Windows\System32\x");
        assert_eq!(route_path(&deny, &sys_file, Access::Write), Route::DenySystemCritical);
        let rw_file = w(r"C:\Data\RW\x");
        assert_eq!(route_path(&deny, &rw_file, Access::Write), Route::Host);
        let ro_file = w(r"C:\Data\RO\x");
        assert_eq!(route_path(&deny, &ro_file, Access::Write), Route::DenyReadOnly);
        assert_eq!(route_path(&deny, &prof, Access::Write), Route::Box);
    }
}
