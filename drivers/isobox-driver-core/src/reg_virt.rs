//! Registry-virtualization routing core (shared by the driver and host tests).

pub const REG_MAX_MAPPINGS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegAccess {
    Read,
    Write,
    Delete,
    Enum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegRoute {
    Invalid,
    OwnHive,
    Host,
    VirtualRead,
    VirtualWrite,
    VirtualDelete,
    VirtualEnum,
    DenyReadOnly,
    DenySystem,
    DenyUnmapped,
}

#[derive(Debug, Clone, Copy)]
pub struct RegMapping<'a> {
    pub key: &'a [u16],
    pub access: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct RegVirtConfig<'a> {
    pub virtual_base: &'a [u16],
    pub mappings: &'a [RegMapping<'a>],
    pub registry_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegRoot {
    Hklm,
    Hkcu,
    Hkcr,
    Hku,
    Hkcc,
}

#[derive(Debug, Clone, Copy)]
struct RegPathView<'a> {
    root: RegRoot,
    data: &'a [u16],
    len: usize,
    rest_offset: usize,
}

fn reg_fold(c: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&c) {
        c - (b'a' as u16) + (b'A' as u16)
    } else {
        c
    }
}

fn alias_matches(data: &[u16], alias: &[u8]) -> bool {
    if data.len() < alias.len() {
        return false;
    }
    for (i, &b) in alias.iter().enumerate() {
        if reg_fold(data[i]) != reg_fold(b as u16) {
            return false;
        }
    }
    data.len() == alias.len() || data[alias.len()] == b'\\' as u16
}

fn parse_root(raw: &[u16]) -> Option<(RegRoot, usize)> {
    const ALIASES: &[(&[u8], RegRoot)] = &[
        (b"HKLM", RegRoot::Hklm),
        (b"HKEY_LOCAL_MACHINE", RegRoot::Hklm),
        (b"HKCU", RegRoot::Hkcu),
        (b"HKEY_CURRENT_USER", RegRoot::Hkcu),
        (b"HKCR", RegRoot::Hkcr),
        (b"HKEY_CLASSES_ROOT", RegRoot::Hkcr),
        (b"HKU", RegRoot::Hku),
        (b"HKEY_USERS", RegRoot::Hku),
        (b"HKCC", RegRoot::Hkcc),
        (b"HKEY_CURRENT_CONFIG", RegRoot::Hkcc),
    ];
    for &(alias, root) in ALIASES {
        if alias_matches(raw, alias) {
            return Some((root, alias.len()));
        }
    }
    None
}

fn make_reg_path_view(raw: &[u16]) -> Option<RegPathView<'_>> {
    let mut len = raw.len();
    if len == 0 {
        return None;
    }
    while len > 0 && raw[len - 1] == b'\\' as u16 {
        len -= 1;
    }
    if len == 0 {
        return None;
    }
    for &c in &raw[..len] {
        if c == 0 || c < 0x20 {
            return None;
        }
    }
    let raw = &raw[..len];
    let (root, rest_offset) = parse_root(raw)?;
    if rest_offset >= len {
        return Some(RegPathView { root, data: raw, len, rest_offset });
    }
    if raw[rest_offset] != b'\\' as u16 {
        return None;
    }
    let mut comp_start = rest_offset + 1;
    let mut i = comp_start;
    while i <= len {
        if i == len || raw[i] == b'\\' as u16 {
            if i == comp_start {
                return None;
            }
            comp_start = i + 1;
        }
        i += 1;
    }
    Some(RegPathView { root, data: raw, len, rest_offset })
}

fn reg_path_within(prefix: &RegPathView, path: &RegPathView) -> bool {
    if prefix.root != path.root || prefix.len > path.len {
        return false;
    }
    for i in 0..prefix.len {
        if reg_fold(prefix.data[i]) != reg_fold(path.data[i]) {
            return false;
        }
    }
    if path.len == prefix.len {
        return true;
    }
    path.data[prefix.len] == b'\\' as u16
}

pub fn route_path(config: &RegVirtConfig, host_key: &[u16], access: RegAccess) -> RegRoute {
    let Some(path) = make_reg_path_view(host_key) else {
        return RegRoute::Invalid;
    };
    if config.mappings.len() > REG_MAX_MAPPINGS {
        return RegRoute::Invalid;
    }
    for mapping in config.mappings {
        let Some(mapping_path) = make_reg_path_view(mapping.key) else {
            continue;
        };
        if reg_path_within(&mapping_path, &path) {
            if matches!(access, RegAccess::Read | RegAccess::Enum) {
                return RegRoute::Host;
            }
            return if mapping.access == 1 {
                RegRoute::Host
            } else {
                RegRoute::DenyReadOnly
            };
        }
    }

    if path.root == RegRoot::Hkcu {
        return RegRoute::OwnHive;
    }
    if matches!(path.root, RegRoot::Hklm | RegRoot::Hkcr) {
        if path.len == path.rest_offset {
            return if matches!(access, RegAccess::Read | RegAccess::Enum) {
                RegRoute::Host
            } else {
                RegRoute::DenySystem
            };
        }
        if !config.registry_enabled {
            return if matches!(access, RegAccess::Read | RegAccess::Enum) {
                RegRoute::Host
            } else {
                RegRoute::DenyUnmapped
            };
        }
        return match access {
            RegAccess::Read => RegRoute::VirtualRead,
            RegAccess::Write => RegRoute::VirtualWrite,
            RegAccess::Delete => RegRoute::VirtualDelete,
            RegAccess::Enum => RegRoute::VirtualEnum,
        };
    }
    if matches!(access, RegAccess::Read | RegAccess::Enum) {
        return RegRoute::Host;
    }
    RegRoute::DenySystem
}

fn append_segment(out: &mut [u16], pos: &mut usize, text: &[u16]) -> bool {
    if *pos + text.len() > out.len() {
        return false;
    }
    for &c in text {
        out[*pos] = if c == b'/' as u16 { b'\\' as u16 } else { c };
        *pos += 1;
    }
    true
}

pub fn build_virtual_path(
    config: &RegVirtConfig,
    host_key: &[u16],
    tombstone: bool,
    out: &mut [u16],
) -> Option<usize> {
    let path = make_reg_path_view(host_key)?;
    if config.virtual_base.is_empty()
        || !matches!(path.root, RegRoot::Hklm | RegRoot::Hkcr)
    {
        return None;
    }
    let mut base_len = config.virtual_base.len();
    while base_len > 0 && config.virtual_base[base_len - 1] == b'\\' as u16 {
        base_len -= 1;
    }
    if base_len == 0 {
        return None;
    }
    let mut pos = 0usize;
    if !append_segment(out, &mut pos, &config.virtual_base[..base_len]) {
        return None;
    }
    let segment: &[u8] = if tombstone {
        b"\\.tombstones"
    } else {
        b"\\Keys"
    };
    let segment_wide: [u16; 12] = {
        let mut buf = [0u16; 12];
        for (i, &b) in segment.iter().enumerate() {
            buf[i] = b as u16;
        }
        buf
    };
    if !append_segment(out, &mut pos, &segment_wide[..segment.len()]) {
        return None;
    }
    let token: &[u8] = if path.root == RegRoot::Hklm { b"HKLM" } else { b"HKCR" };
    let token_wide = [
        b'\\' as u16,
        token[0] as u16,
        token[1] as u16,
        token[2] as u16,
        token[3] as u16,
    ];
    if !append_segment(out, &mut pos, &token_wide) {
        return None;
    }
    if path.rest_offset < path.len {
        if !append_segment(out, &mut pos, &path.data[path.rest_offset..path.len]) {
            return None;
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
    fn routes_hive_mappings_and_virtual_keys() {
        let ro = w(r"HKLM\SOFTWARE\App\RO");
        let rw = w(r"HKLM\SOFTWARE\App\RW");
        let mappings = [
            RegMapping { key: &ro, access: 0 },
            RegMapping { key: &rw, access: 1 },
        ];
        let base = w(r"HKCU\Software\IsoboxVirtualMachine");
        let cfg = RegVirtConfig {
            virtual_base: &base,
            mappings: &mappings,
            registry_enabled: true,
        };
        let route = |key: &str, access: RegAccess| {
            let k = w(key);
            route_path(&cfg, &k, access)
        };

        assert_eq!(route(r"HKCU\Software\Vendor", RegAccess::Write), RegRoute::OwnHive);
        assert_eq!(route(r"HKEY_CURRENT_USER\Software\Vendor", RegAccess::Read), RegRoute::OwnHive);

        assert_eq!(route(r"HKLM\SOFTWARE\App\RO", RegAccess::Read), RegRoute::Host);
        assert_eq!(route(r"HKLM\SOFTWARE\App\RO", RegAccess::Enum), RegRoute::Host);
        assert_eq!(route(r"HKLM\SOFTWARE\App\RO\Sub", RegAccess::Write), RegRoute::DenyReadOnly);
        assert_eq!(route(r"HKLM\SOFTWARE\App\RO\Sub", RegAccess::Delete), RegRoute::DenyReadOnly);
        assert_eq!(route(r"HKLM\SOFTWARE\App\RW\Sub", RegAccess::Write), RegRoute::Host);
        assert_eq!(route(r"HKLM\SOFTWARE\App\RW\Sub", RegAccess::Delete), RegRoute::Host);
        assert_eq!(route(r"HKLM\SOFTWARE\App\RW2", RegAccess::Write), RegRoute::VirtualWrite);
        assert_eq!(route(r"hklm\software\app\rw", RegAccess::Write), RegRoute::Host);

        assert_eq!(route(r"HKLM\SOFTWARE\Vendor\App", RegAccess::Read), RegRoute::VirtualRead);
        assert_eq!(route(r"HKLM\SOFTWARE\Vendor\App", RegAccess::Write), RegRoute::VirtualWrite);
        assert_eq!(route(r"HKLM\SOFTWARE\Vendor\App", RegAccess::Delete), RegRoute::VirtualDelete);
        assert_eq!(route(r"HKLM\SOFTWARE\Vendor\App", RegAccess::Enum), RegRoute::VirtualEnum);
        assert_eq!(route(r"HKCR\Vendor.File\shell", RegAccess::Write), RegRoute::VirtualWrite);
        assert_eq!(route(r"HKLM\SOFTWARE\.NETFramework", RegAccess::Write), RegRoute::VirtualWrite);

        assert_eq!(route("HKLM", RegAccess::Write), RegRoute::DenySystem);
        assert_eq!(route("HKCR", RegAccess::Delete), RegRoute::DenySystem);
        assert_eq!(route(r"HKU\S-1-5-21-1\Software\X", RegAccess::Write), RegRoute::DenySystem);
        assert_eq!(route(r"HKU\S-1-5-21-1\Software\X", RegAccess::Read), RegRoute::Host);
        assert_eq!(route(r"HKCC\System\CurrentControlSet", RegAccess::Write), RegRoute::DenySystem);

        assert_eq!(route(r"HKLM\", RegAccess::Read), RegRoute::Host);
        assert_eq!(route(r"HKLM\\SOFTWARE", RegAccess::Write), RegRoute::Invalid);
        assert_eq!(route(r"HKLM\SOFTWARE\", RegAccess::Write), RegRoute::VirtualWrite);
        assert_eq!(route(r"SOFTWARE\App", RegAccess::Write), RegRoute::Invalid);
        assert_eq!(route("", RegAccess::Write), RegRoute::Invalid);
        assert_eq!(route("HKLM\\SOFTWARE\\Bad\nKey", RegAccess::Write), RegRoute::Invalid);

        let mut disabled = cfg;
        disabled.registry_enabled = false;
        let vendor = w(r"HKLM\SOFTWARE\Vendor");
        assert_eq!(route_path(&disabled, &vendor, RegAccess::Read), RegRoute::Host);
        assert_eq!(route_path(&disabled, &vendor, RegAccess::Write), RegRoute::DenyUnmapped);

        let box_base = w(r"HKCU\Software\IVM\Box1");
        let base_cfg = RegVirtConfig { virtual_base: &box_base, ..cfg };
        let mut out = [0u16; 512];
        let key = w(r"HKLM\SOFTWARE\Vendor\App");
        let n = build_virtual_path(&base_cfg, &key, false, &mut out).unwrap();
        assert_eq!(text(&out[..n]), r"HKCU\Software\IVM\Box1\Keys\HKLM\SOFTWARE\Vendor\App");
        let hkcr = w(r"HKCR\Vendor.File");
        let n = build_virtual_path(&base_cfg, &hkcr, true, &mut out).unwrap();
        assert_eq!(text(&out[..n]), r"HKCU\Software\IVM\Box1\.tombstones\HKCR\Vendor.File");
        let mut small = [0u16; 20];
        let software = w(r"HKLM\SOFTWARE");
        assert!(build_virtual_path(&base_cfg, &software, false, &mut small).is_none());
        let hkcu = w(r"HKCU\Software");
        assert!(build_virtual_path(&base_cfg, &hkcu, false, &mut out).is_none());
        let bogus = w("bogus");
        assert!(build_virtual_path(&base_cfg, &bogus, false, &mut out).is_none());
    }
}
