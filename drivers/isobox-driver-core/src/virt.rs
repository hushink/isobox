//! File-virtualization routing core (shared by the minifilter and host tests).

use alloc::vec::Vec;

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

fn normalize_nt_path(raw: &[u16]) -> Option<&[u16]> {
    if raw.is_empty() || !is_sep(raw[0]) || raw.contains(&0) {
        return None;
    }
    let mut len = raw.len();
    while len > 1 && is_sep(raw[len - 1]) {
        len -= 1;
    }
    let raw = &raw[..len];
    if len == 1 {
        return Some(raw);
    }
    let mut comp_start = 1usize;
    let mut i = 1usize;
    while i <= len {
        if i == len || is_sep(raw[i]) {
            if i == comp_start {
                return None;
            }
            let comp = &raw[comp_start..i];
            if comp == [b'.' as u16] || comp == [b'.' as u16, b'.' as u16] {
                return None;
            }
            comp_start = i + 1;
        }
        i += 1;
    }
    Some(raw)
}

fn nt_starts_with_volume(name: &[u16], volume: &[u16]) -> bool {
    if volume.len() < 2 || name.len() < volume.len() {
        return false;
    }
    for i in 0..volume.len() {
        if fold_char(name[i]) != fold_char(volume[i]) {
            return false;
        }
    }
    name.len() == volume.len() || is_sep(name[volume.len()])
}

pub fn nt_path_to_dos(name: &[u16], volume: &[u16], drive_letter: u8) -> Option<Vec<u16>> {
    let drive = fold_char(drive_letter as u16);
    if !path_is_drive_letter(drive) {
        return None;
    }
    let volume = normalize_nt_path(volume)?;
    let name = normalize_nt_path(name)?;
    if !nt_starts_with_volume(name, volume) {
        return None;
    }
    let mut out = Vec::with_capacity(name.len() - volume.len() + 3);
    out.push(drive);
    out.push(b':' as u16);
    if name.len() == volume.len() {
        out.push(b'\\' as u16);
    } else {
        for &c in &name[volume.len()..] {
            out.push(if is_sep(c) { b'\\' as u16 } else { c });
        }
    }
    Some(out)
}

pub fn dos_path_to_nt(dos_path: &[u16], volume: &[u16]) -> Option<Vec<u16>> {
    let volume = normalize_nt_path(volume)?;
    if volume.len() < 2
        || dos_path.len() < 3
        || !path_is_drive_letter(dos_path[0])
        || dos_path[1] != b':' as u16
        || !is_sep(dos_path[2])
    {
        return None;
    }
    let mut len = dos_path.len();
    while len > 3 && is_sep(dos_path[len - 1]) {
        len -= 1;
    }
    let path = &dos_path[..len];
    if path.contains(&0) {
        return None;
    }
    let mut comp_start = 3usize;
    let mut i = 3usize;
    while i <= len {
        if i == len || is_sep(path[i]) {
            let comp_len = i - comp_start;
            if comp_len == 0 {
                if !(i == len && len == 3) {
                    return None;
                }
            } else if (comp_len == 1 && path[comp_start] == b'.' as u16)
                || (comp_len == 2
                    && path[comp_start] == b'.' as u16
                    && path[comp_start + 1] == b'.' as u16)
            {
                return None;
            }
            comp_start = i + 1;
        }
        i += 1;
    }
    let mut out = Vec::with_capacity(volume.len() + len);
    out.extend_from_slice(volume);
    if len > 3 {
        for &c in &path[2..] {
            out.push(if is_sep(c) { b'\\' as u16 } else { c });
        }
    }
    Some(out)
}

fn starts_with_ascii_ci(raw: &[u16], prefix: &[u8]) -> bool {
    if raw.len() < prefix.len() {
        return false;
    }
    for (i, &b) in prefix.iter().enumerate() {
        if fold_char(raw[i]) != fold_char(b as u16) {
            return false;
        }
    }
    true
}

pub fn opened_dos_path(raw: &[u16]) -> Option<&[u16]> {
    if starts_with_ascii_ci(raw, b"\\??\\") {
        let rest = &raw[4..];
        if rest.len() >= 3
            && path_is_drive_letter(rest[0])
            && rest[1] == b':' as u16
            && is_sep(rest[2])
        {
            return Some(rest);
        }
        return None;
    }
    if starts_with_ascii_ci(raw, b"\\DosDevices\\") {
        let rest = &raw[12..];
        if rest.len() >= 3
            && path_is_drive_letter(rest[0])
            && rest[1] == b':' as u16
            && is_sep(rest[2])
        {
            return Some(rest);
        }
        return None;
    }
    if raw.len() >= 3
        && path_is_drive_letter(raw[0])
        && raw[1] == b':' as u16
        && is_sep(raw[2])
    {
        Some(raw)
    } else {
        None
    }
}

/// Map a native virtual-store path (`<box_dir>\virtual\<Drive>\...`) back to
/// the corresponding DOS host path. Returns `None` outside the virtual root
/// or when the first component is not a drive letter (e.g. `.tombstones`).
pub fn virtual_path_to_dos(virtual_root: &[u16], nt_path: &[u16]) -> Option<Vec<u16>> {
    let root = normalize_nt_path(virtual_root)?;
    let path = normalize_nt_path(nt_path)?;
    if !nt_starts_with_volume(path, root) || path.len() <= root.len() {
        return None;
    }
    let rest = &path[root.len()..];
    if rest.is_empty() || !is_sep(rest[0]) {
        return None;
    }
    let rest = &rest[1..];
    if rest.is_empty() || !path_is_drive_letter(rest[0]) {
        return None;
    }
    let mut out = Vec::with_capacity(rest.len() + 3);
    out.push(fold_char(rest[0]));
    out.push(b':' as u16);
    out.push(b'\\' as u16);
    if rest.len() > 1 {
        if !is_sep(rest[1]) {
            return None;
        }
        let rel = &rest[2..];
        if rel.is_empty() || is_sep(rel[0]) {
            return None;
        }
        for &c in rel {
            out.push(if is_sep(c) { b'\\' as u16 } else { c });
        }
    }
    make_path_view(&out)?;
    Some(out)
}

pub fn build_virtual_path_nt(
    box_dir: &[u16],
    drive_letter: u8,
    volume: &[u16],
    host_name: &[u16],
    tombstone: bool,
    out: &mut [u16],
) -> Option<usize> {
    let box_dir = normalize_nt_path(box_dir)?;
    let volume = normalize_nt_path(volume)?;
    let host_name = normalize_nt_path(host_name)?;
    if !nt_starts_with_volume(host_name, volume) {
        return None;
    }
    let drive = fold_char(drive_letter as u16);
    if !path_is_drive_letter(drive) {
        return None;
    }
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
    out[pos] = drive;
    pos += 1;
    let rest = &host_name[volume.len()..];
    if !rest.is_empty() {
        if pos + rest.len() > out.len() {
            return None;
        }
        for &c in rest {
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

    #[test]
    fn maps_virtual_store_paths_back_to_dos_paths() {
        let root = w(r"\Device\HarddiskVolume3\boxes\ibx_0123456789ab\virtual");
        assert_eq!(
            text(&virtual_path_to_dos(
                &root,
                &w(r"\Device\HarddiskVolume3\boxes\ibx_0123456789ab\virtual\C\dir\file.txt")
            )
            .unwrap()),
            r"C:\dir\file.txt"
        );
        assert_eq!(
            text(&virtual_path_to_dos(
                &root,
                &w(r"\device\harddiskvolume3\BOXES\IBX_0123456789AB\VIRTUAL\d")
            )
            .unwrap()),
            r"D:\"
        );
        assert!(virtual_path_to_dos(
            &root,
            &w(r"\Device\HarddiskVolume3\boxes\ibx_0123456789ab\virtual\.tombstones\C\x")
        )
        .is_none());
        assert!(virtual_path_to_dos(
            &root,
            &w(r"\Device\HarddiskVolume3\boxes\ibx_0123456789ab\virtual\C\..\x")
        )
        .is_none());
        assert!(virtual_path_to_dos(
            &root,
            &w(r"\Device\HarddiskVolume3\boxes\ibx_0123456789ab\other\C\file.txt")
        )
        .is_none());
        assert!(virtual_path_to_dos(
            &root,
            &w(r"\Device\HarddiskVolume3\boxes\ibx_0123456789ab\virtual\C\\file.txt")
        )
        .is_none());
        assert!(virtual_path_to_dos(
            &root,
            &w(r"\Device\HarddiskVolume3\boxes\ibx_0123456789ab\virtual")
        )
        .is_none());
    }

    #[test]
    fn converts_nt_paths_to_dos_for_routing() {
        let vol = w(r"\Device\HarddiskVolume3");
        let host = w(r"\Device\HarddiskVolume3\Users\host\a.txt");
        assert_eq!(
            nt_path_to_dos(&host, &vol, b'c'),
            Some(w(r"C:\Users\host\a.txt"))
        );
        let host_lower = w(r"\device\harddiskvolume3\Windows\a.dll");
        assert_eq!(
            nt_path_to_dos(&host_lower, &vol, b'C'),
            Some(w(r"C:\Windows\a.dll"))
        );
        assert_eq!(
            nt_path_to_dos(&vol, &w(r"\Device\HarddiskVolume3\"), b'C'),
            Some(w(r"C:\"))
        );
        assert_eq!(
            nt_path_to_dos(
                &w(r"\Device\HarddiskVolume3\Users\"),
                &w(r"\Device\HarddiskVolume3\"),
                b'C'
            ),
            Some(w(r"C:\Users"))
        );
        assert_eq!(
            nt_path_to_dos(&w(r"\Device\HarddiskVolume30\Users"), &vol, b'C'),
            None
        );
        assert_eq!(nt_path_to_dos(&w(r"\Device\HarddiskVolume3"), &vol, b'1'), None);
        assert_eq!(nt_path_to_dos(&w(r"Users\a"), &vol, b'C'), None);
        assert_eq!(nt_path_to_dos(&w(r"\Device\HarddiskVolume3\Users\..\x"), &vol, b'C'), None);
        assert_eq!(nt_path_to_dos(&w(r"\Device\HarddiskVolume3\Users\\x"), &vol, b'C'), None);
        assert_eq!(nt_path_to_dos(&host, &w(""), b'C'), None);
    }

    #[test]
    fn converts_opened_dos_paths_to_nt() {
        let vol = w(r"\Device\HarddiskVolume3");
        assert_eq!(
            dos_path_to_nt(&w(r"C:\Users\host\a.txt"), &vol),
            Some(w(r"\Device\HarddiskVolume3\Users\host\a.txt"))
        );
        assert_eq!(
            dos_path_to_nt(&w("c:/Users/host/a.txt"), &w(r"\Device\HarddiskVolume3\")),
            Some(w(r"\Device\HarddiskVolume3\Users\host\a.txt"))
        );
        assert_eq!(
            dos_path_to_nt(&w(r"C:\"), &vol),
            Some(w(r"\Device\HarddiskVolume3"))
        );
        assert_eq!(dos_path_to_nt(&w(r"relative\x"), &vol), None);
        assert_eq!(dos_path_to_nt(&w(r"1:\x"), &vol), None);
        assert_eq!(dos_path_to_nt(&w(r"C:\x"), &w("")), None);
        assert_eq!(dos_path_to_nt(&w(r"C:\x"), &w(r"relative")), None);
        assert_eq!(dos_path_to_nt(&w(r"C:\Users\..\x"), &vol), None);
    }

    #[test]
    fn strips_opened_dos_device_prefixes() {
        let c = w(r"C:\Users\host\a.txt");
        assert_eq!(opened_dos_path(&w(r"\??\C:\Users\host\a.txt")), Some(c.as_slice()));
        assert_eq!(opened_dos_path(&w(r"\DosDevices\C:\Users\host\a.txt")), Some(c.as_slice()));
        assert_eq!(opened_dos_path(&w(r"\dosdevices\c:\Users\host\a.txt")), Some(w(r"c:\Users\host\a.txt").as_slice()));
        assert_eq!(opened_dos_path(&c), Some(c.as_slice()));
        assert_eq!(opened_dos_path(&w(r"\Device\HarddiskVolume3\Users")), None);
        assert_eq!(opened_dos_path(&w(r"\??\relative")), None);
        assert_eq!(opened_dos_path(&w("")), None);
    }

    #[test]
    fn builds_virtual_nt_paths() {
        let box_nt = w(r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab");
        let vol = w(r"\Device\HarddiskVolume3");
        let host = w(r"\Device\HarddiskVolume3\Users\host\a.txt");
        let mut out = [0u16; 512];
        let n = build_virtual_path_nt(&box_nt, b'c', &vol, &host, false, &mut out).unwrap();
        assert_eq!(
            text(&out[..n]),
            r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\virtual\C\Users\host\a.txt"
        );
        let n = build_virtual_path_nt(&box_nt, b'c', &vol, &host, true, &mut out).unwrap();
        assert_eq!(
            text(&out[..n]),
            r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\virtual\.tombstones\C\Users\host\a.txt"
        );
        let vol4 = w(r"\Device\HarddiskVolume4");
        let host4 = w(r"\Device\HarddiskVolume4\Users\host\b.txt");
        let n = build_virtual_path_nt(&box_nt, b'd', &vol4, &host4, false, &mut out).unwrap();
        assert_eq!(
            text(&out[..n]),
            r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\virtual\D\Users\host\b.txt"
        );
        let n = build_virtual_path_nt(&box_nt, b'C', &vol, &vol, false, &mut out).unwrap();
        assert_eq!(
            text(&out[..n]),
            r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\virtual\C"
        );
        let box_slash = w(r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\");
        let host_slash = w(r"\device\harddiskvolume3\Users\host\");
        let n = build_virtual_path_nt(&box_slash, b'C', &vol, &host_slash, false, &mut out).unwrap();
        assert_eq!(
            text(&out[..n]),
            r"\Device\HarddiskVolume3\isobox\boxes\ibx_0123456789ab\virtual\C\Users\host"
        );
        let mut small = [0u16; 20];
        assert!(build_virtual_path_nt(&box_nt, b'C', &vol, &host, false, &mut small).is_none());
        assert!(build_virtual_path_nt(&box_nt, b'C', &vol, &host4, false, &mut out).is_none());
        assert!(build_virtual_path_nt(&box_nt, b'1', &vol, &host, false, &mut out).is_none());
        assert!(build_virtual_path_nt(&w(""), b'C', &vol, &host, false, &mut out).is_none());
        assert!(build_virtual_path_nt(&box_nt, b'C', &vol, &w(r"\Device\HarddiskVolume3\Users\..\x"), false, &mut out).is_none());
        assert!(build_virtual_path_nt(&box_nt, b'C', &vol, &w(r"\Device\HarddiskVolume3\Users\\x"), false, &mut out).is_none());
        assert!(build_virtual_path_nt(&box_nt, b'C', &w(""), &host, false, &mut out).is_none());
    }
}
